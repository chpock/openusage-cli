//! Persistent QuickJS sessions confined to one owning OS thread.
//!
//! Callers exchange only owned Rust values. Runtime and Context stay in the worker,
//! while account routing and output normalization reuse the canonical runtime helpers.

use crate::config::AuthSource;
use crate::plugin_engine::host_api;
use crate::plugin_engine::manifest::LoadedPlugin;
use crate::plugin_engine::override_lifecycle::{self, JsError, LifecycleStage};
use crate::plugin_engine::process_io::HelperJobs;
use crate::plugin_engine::runtime::{self, AccountRef, ProbeResult, ValidatedDescriptor};
use crate::restart_watcher::FileSubscription;
use rquickjs::{Context, Ctx, Object, Persistent, Runtime, Value};
use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use tokio::sync::{mpsc, oneshot, watch};

pub use crate::plugin_engine::runtime::AccountRoutingKey;

/// A source for Unix time in milliseconds shared by JS test hooks and native nowIso updates.
pub type UnixMillisClock = Arc<dyn Fn() -> i64 + Send + Sync + 'static>;

/// Sandbox-only setup callback, invoked through override_lifecycle before plugin evaluation.
pub type BeforePluginHook =
    Arc<dyn for<'js> Fn(&Ctx<'js>) -> Result<(), String> + Send + Sync + 'static>;

/// Sandbox-only observer called in the actual instance context after each lifecycle/invocation.
pub type AfterInvocationHook = Arc<
    dyn for<'js> Fn(&Ctx<'js>, &InvocationObservation) -> Result<(), String>
        + Send
        + Sync
        + 'static,
>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstanceRole {
    Bootstrap,
    Coordinator,
    Account,
    Legacy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvocationStage {
    Initialization,
    CoordinatorDiscovery,
    AccountHydration,
    AccountProbe,
    LegacyProbe,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InvocationOutcome {
    Succeeded,
    Failed(String),
}

/// Metadata supplied to a sandbox observer while the corresponding JS context is still alive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvocationObservation {
    pub provider_id: String,
    pub role: InstanceRole,
    pub routing_key: Option<AccountRoutingKey>,
    pub stage: InvocationStage,
    pub outcome: InvocationOutcome,
}

/// Test construction options. These hooks never become JavaScript host API methods.
pub struct SandboxExecutorOptions {
    root: PathBuf,
    inline_overrides: HashMap<String, String>,
    before_plugin: Option<BeforePluginHook>,
    after_invocation: Option<AfterInvocationHook>,
    now_ms: Option<UnixMillisClock>,
}

impl SandboxExecutorOptions {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            inline_overrides: HashMap::new(),
            before_plugin: None,
            after_invocation: None,
            now_ms: None,
        }
    }

    /// An explicit inline override wins over a file override for this sandbox session.
    pub fn with_inline_override(
        mut self,
        plugin_id: impl Into<String>,
        script: impl Into<String>,
    ) -> Self {
        self.inline_overrides
            .insert(plugin_id.into(), script.into());
        self
    }

    pub fn with_before_plugin(mut self, hook: BeforePluginHook) -> Self {
        self.before_plugin = Some(hook);
        self
    }

    pub fn with_after_invocation(mut self, hook: AfterInvocationHook) -> Self {
        self.after_invocation = Some(hook);
        self
    }

    /// The same clock is used for native ctx.nowIso updates on every invocation.
    pub fn with_now_ms(mut self, clock: UnixMillisClock) -> Self {
        self.now_ms = Some(clock);
        self
    }
}

/// Owned immutable construction configuration for one executor/session.
pub struct PluginExecutorConfig {
    app_data_dir: PathBuf,
    app_version: String,
    plugin_overrides_dir: Option<PathBuf>,
    sandbox: Option<SandboxExecutorOptions>,
}

impl PluginExecutorConfig {
    pub fn new(app_data_dir: impl Into<PathBuf>, app_version: impl Into<String>) -> Self {
        Self {
            app_data_dir: app_data_dir.into(),
            app_version: app_version.into(),
            plugin_overrides_dir: None,
            sandbox: None,
        }
    }

    pub fn with_plugin_overrides_dir(mut self, path: Option<PathBuf>) -> Self {
        self.plugin_overrides_dir = path;
        self
    }

    pub fn with_sandbox(mut self, sandbox: SandboxExecutorOptions) -> Self {
        self.sandbox = Some(sandbox);
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecutorFailure {
    WorkerPanicked,
    UnexpectedOwnerExit,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecutorError {
    Closed,
    WorkerFailed(ExecutorFailure),
    SandboxHook(String),
}

impl std::fmt::Display for ExecutorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Closed => write!(f, "plugin executor is closed"),
            Self::WorkerFailed(failure) => write!(f, "plugin executor failed: {failure:?}"),
            Self::SandboxHook(message) => write!(f, "sandbox test hook failed: {message}"),
        }
    }
}

impl std::error::Error for ExecutorError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutorSpawnError {
    message: String,
}

impl std::fmt::Display for ExecutorSpawnError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "failed to start plugin executor: {}", self.message)
    }
}

impl std::error::Error for ExecutorSpawnError {}

#[derive(Debug, Clone, Default)]
pub struct InstanceStats {
    pub runtime_creations: u64,
    pub runtime_retirements: u64,
    pub successful_initializations: u64,
    pub initialization_failures: u64,
    pub discovery_calls: u64,
    pub preparation_calls: u64,
    pub probe_calls: u64,
    pub current_runtime_memory_bytes: Option<u64>,
}

impl InstanceStats {
    fn merge(&mut self, other: Self) {
        self.runtime_creations += other.runtime_creations;
        self.runtime_retirements += other.runtime_retirements;
        self.successful_initializations += other.successful_initializations;
        self.initialization_failures += other.initialization_failures;
        self.discovery_calls += other.discovery_calls;
        self.preparation_calls += other.preparation_calls;
        self.probe_calls += other.probe_calls;
    }
}

#[derive(Debug, Clone, Default)]
pub struct ProviderRuntimeStats {
    /// Initialization failures before the provider's legacy/discovery mode is known.
    pub bootstrap: InstanceStats,
    pub coordinator: InstanceStats,
    pub legacy: InstanceStats,
    pub accounts: HashMap<AccountRoutingKey, InstanceStats>,
    pub retired_accounts: InstanceStats,
    pub active_runtime_memory_bytes: u64,
}

#[derive(Debug, Clone, Default)]
pub struct ExecutorStats {
    pub providers: HashMap<String, ProviderRuntimeStats>,
}

/// Cloneable handle. Dropping the last handle closes the bounded command channel;
/// idle QuickJS state is then destroyed by its owner thread.
#[derive(Clone)]
pub struct PluginExecutor {
    command_tx: mpsc::Sender<Command>,
    failure_rx: watch::Receiver<Option<ExecutorFailure>>,
    status: Arc<AtomicU8>,
    helpers: HelperJobs,
}

impl PluginExecutor {
    pub fn spawn(config: PluginExecutorConfig) -> Result<Self, ExecutorSpawnError> {
        let (command_tx, command_rx) = mpsc::channel(1);
        let (failure_tx, failure_rx) = watch::channel(None);
        let status = Arc::new(AtomicU8::new(0));
        let worker_status = Arc::clone(&status);
        let (startup_tx, startup_rx) = std::sync::mpsc::sync_channel(1);

        let thread = thread::Builder::new()
            .name("openusage-plugin-executor".to_string())
            .spawn(move || {
                let mut receiver = command_rx;
                let result = catch_unwind(AssertUnwindSafe(|| {
                    let mut worker = Worker::new(config);
                    if startup_tx.send(Ok(HelperJobs::current())).is_err() {
                        return;
                    }
                    worker.run(&mut receiver, &worker_status);
                }));
                if result.is_err() {
                    worker_status.store(2, Ordering::Release);
                    failure_tx.send_replace(Some(ExecutorFailure::WorkerPanicked));
                    let _ = startup_tx.send(Err(
                        "plugin executor owner panicked during startup".to_string()
                    ));
                    receiver.close();
                    while let Ok(command) = receiver.try_recv() {
                        reject_command(
                            command,
                            ExecutorError::WorkerFailed(ExecutorFailure::WorkerPanicked),
                        );
                    }
                }
            })
            .map_err(|error| ExecutorSpawnError {
                message: error.to_string(),
            })?;

        match startup_rx.recv() {
            Ok(Ok(helpers)) => {
                drop(thread);
                Ok(Self {
                    command_tx,
                    failure_rx,
                    status,
                    helpers,
                })
            }
            Ok(Err(message)) => {
                drop(thread);
                Err(ExecutorSpawnError { message })
            }
            Err(error) => {
                drop(thread);
                Err(ExecutorSpawnError {
                    message: error.to_string(),
                })
            }
        }
    }

    /// Run one serialized provider refresh. JS exceptions are returned as normal account/provider outputs.
    /// Plugin code and overrides are fixed for the session; daemon code changes require a process restart.
    pub async fn refresh(
        &self,
        plugin: LoadedPlugin,
        auth_sources: Vec<AuthSource>,
    ) -> Result<ProbeResult, ExecutorError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.command_tx
            .send(Command::Refresh {
                plugin: Box::new(plugin),
                auth_sources,
                reply: reply_tx,
            })
            .await
            .map_err(|_| self.channel_error())?;
        self.receive_reply(reply_rx).await
    }

    /// Snapshot actual owner-thread counters and current QuickJS heap totals.
    pub async fn stats(&self) -> Result<ExecutorStats, ExecutorError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.command_tx
            .send(Command::Stats { reply: reply_tx })
            .await
            .map_err(|_| self.channel_error())?;
        self.receive_reply(reply_rx).await
    }

    /// Close the owner, disposing all runtimes on that thread before acknowledging.
    pub async fn close(&self) -> Result<(), ExecutorError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.command_tx
            .send(Command::Close { reply: reply_tx })
            .await
            .map_err(|_| self.channel_error())?;
        self.receive_reply(reply_rx).await
    }

    pub(crate) fn terminate_helpers(&self) {
        self.helpers.terminate();
    }

    /// Independent terminal worker notification; it does not depend on another refresh call.
    pub fn failure_receiver(&self) -> watch::Receiver<Option<ExecutorFailure>> {
        self.failure_rx.clone()
    }

    async fn receive_reply<T>(
        &self,
        reply: oneshot::Receiver<Result<T, ExecutorError>>,
    ) -> Result<T, ExecutorError> {
        match reply.await {
            Ok(result) => result,
            Err(_) => {
                // Unwinding drops the in-flight reply before catch_unwind publishes
                // the panic. Only the owner can publish a failure or drop the sender.
                let _ = self.failure_rx.clone().changed().await;
                Err(self.channel_error())
            }
        }
    }

    fn channel_error(&self) -> ExecutorError {
        match self.status.load(Ordering::Acquire) {
            1 => ExecutorError::Closed,
            2 => ExecutorError::WorkerFailed(
                self.failure_rx
                    .borrow()
                    .clone()
                    .unwrap_or(ExecutorFailure::UnexpectedOwnerExit),
            ),
            _ => ExecutorError::WorkerFailed(ExecutorFailure::UnexpectedOwnerExit),
        }
    }
}

/// Blocking adapter used only by the existing synchronous one-shot query helpers.
pub(crate) fn run_once_blocking(
    config: PluginExecutorConfig,
    plugin: &LoadedPlugin,
    auth_sources: &[AuthSource],
) -> ProbeResult {
    let plugin = plugin.clone();
    let auth_sources = auth_sources.to_vec();
    let fallback_plugin = plugin.clone();
    let (result_tx, result_rx) = std::sync::mpsc::sync_channel(1);
    let thread = thread::Builder::new()
        .name("openusage-one-shot-waiter".to_string())
        .spawn(move || {
            let result = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime.block_on(async move {
                    let executor =
                        PluginExecutor::spawn(config).map_err(|error| error.to_string())?;
                    let result = executor.refresh(plugin, auth_sources).await;
                    let close_result = executor.close().await;
                    match (result, close_result) {
                        (Ok(result), Ok(())) => Ok(result),
                        (Err(error), _) | (Ok(_), Err(error)) => Err(error.to_string()),
                    }
                }),
                Err(error) => Err(error.to_string()),
            };
            let _ = result_tx.send(result);
        });

    match thread {
        Ok(thread) => {
            drop(thread);
            result_rx
                .recv()
                .unwrap_or_else(|error| Err(error.to_string()))
                .unwrap_or_else(|message| ProbeResult {
                    outputs: vec![runtime::error_output(&fallback_plugin, message)],
                    subscriptions: Vec::new(),
                })
        }
        Err(error) => ProbeResult {
            outputs: vec![runtime::error_output(
                &fallback_plugin,
                format!("runtime error: {error}"),
            )],
            subscriptions: Vec::new(),
        },
    }
}

enum Command {
    Refresh {
        plugin: Box<LoadedPlugin>,
        auth_sources: Vec<AuthSource>,
        reply: oneshot::Sender<Result<ProbeResult, ExecutorError>>,
    },
    Stats {
        reply: oneshot::Sender<Result<ExecutorStats, ExecutorError>>,
    },
    Close {
        reply: oneshot::Sender<Result<(), ExecutorError>>,
    },
}

fn reject_command(command: Command, error: ExecutorError) {
    match command {
        Command::Refresh { reply, .. } => {
            let _ = reply.send(Err(error));
        }
        Command::Stats { reply } => {
            let _ = reply.send(Err(error));
        }
        Command::Close { reply } => {
            let _ = reply.send(Err(error));
        }
    }
}

struct Worker {
    config: PluginExecutorConfig,
    providers: HashMap<String, ProviderSession>,
}

impl Worker {
    fn new(config: PluginExecutorConfig) -> Self {
        Self {
            config,
            providers: HashMap::new(),
        }
    }

    fn run(&mut self, receiver: &mut mpsc::Receiver<Command>, status: &AtomicU8) {
        while let Some(command) = receiver.blocking_recv() {
            match command {
                Command::Refresh {
                    plugin,
                    auth_sources,
                    reply,
                } => {
                    let result =
                        refresh_provider(&self.config, &mut self.providers, *plugin, &auth_sources);
                    let _ = reply.send(result);
                }
                Command::Stats { reply } => {
                    let _ = reply.send(Ok(snapshot_stats(&self.providers)));
                }
                Command::Close { reply } => {
                    status.store(1, Ordering::Release);
                    receiver.close();
                    while let Ok(command) = receiver.try_recv() {
                        reject_command(command, ExecutorError::Closed);
                    }
                    self.providers.clear();
                    let _ = reply.send(Ok(()));
                    return;
                }
            }
        }
        self.providers.clear();
        status.store(1, Ordering::Release);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PluginMode {
    Discovery,
    Legacy,
}

struct ProviderSession {
    plugin: LoadedPlugin,
    override_source: Option<String>,
    mode: Option<PluginMode>,
    coordinator: Option<PluginInstance>,
    legacy: Option<PluginInstance>,
    accounts: HashMap<AccountRoutingKey, PluginInstance>,
    legacy_baseline: Vec<FileSubscription>,
    stats: ProviderRuntimeStats,
}

impl ProviderSession {
    fn new(plugin: LoadedPlugin, override_source: Option<String>) -> Self {
        Self {
            plugin,
            override_source,
            mode: None,
            coordinator: None,
            legacy: None,
            accounts: HashMap::new(),
            legacy_baseline: Vec::new(),
            stats: ProviderRuntimeStats::default(),
        }
    }
}

struct PluginInstance {
    // Drop Context before Runtime; both remain confined to the executor owner thread.
    context: Context,
    runtime: Runtime,
    collector: Arc<Mutex<Vec<FileSubscription>>>,
    initialization_subscriptions: Vec<FileSubscription>,
    mode: PluginMode,
    preparation_ref: Option<String>,
    claustrum: Option<super::claustrum_host::ContextState>,
    initial_round: bool,
}

struct InitializationFailure {
    message: String,
    subscriptions: Vec<FileSubscription>,
    sandbox_hook_error: Option<String>,
}

fn refresh_provider(
    config: &PluginExecutorConfig,
    providers: &mut HashMap<String, ProviderSession>,
    plugin: LoadedPlugin,
    auth_sources: &[AuthSource],
) -> Result<ProbeResult, ExecutorError> {
    let provider_id = plugin.manifest.id.clone();
    if !providers.contains_key(&provider_id) {
        let inline = config
            .sandbox
            .as_ref()
            .and_then(|sandbox| sandbox.inline_overrides.get(&provider_id))
            .map(String::as_str);
        let override_source = match runtime::load_plugin_override_source(
            &plugin,
            config.plugin_overrides_dir.as_deref(),
            inline,
        ) {
            Ok(source) => source,
            Err(message) => {
                return Ok(ProbeResult {
                    outputs: vec![runtime::error_output(
                        &plugin,
                        format!("plugin override failed: {message}"),
                    )],
                    subscriptions: Vec::new(),
                });
            }
        };
        providers.insert(
            provider_id.clone(),
            ProviderSession::new(plugin.clone(), override_source),
        );
    }

    let session = providers
        .get_mut(&provider_id)
        .expect("provider session inserted above");
    session.plugin = plugin;

    if session.mode.is_none() {
        let mut bootstrap_stats = InstanceStats::default();
        let initialized = initialize_instance(
            config,
            &session.plugin,
            session.override_source.as_deref(),
            InstanceRole::Bootstrap,
            None,
            &mut bootstrap_stats,
        );
        match initialized {
            Ok(instance) => {
                session.mode = Some(instance.mode);
                match instance.mode {
                    PluginMode::Discovery => {
                        session.stats.coordinator.merge(bootstrap_stats);
                        session.coordinator = Some(instance);
                    }
                    PluginMode::Legacy => {
                        session.stats.legacy.merge(bootstrap_stats);
                        session.legacy = Some(instance);
                    }
                }
            }
            Err(failure) => {
                session.stats.bootstrap.merge(bootstrap_stats);
                if let Some(message) = failure.sandbox_hook_error {
                    return Err(ExecutorError::SandboxHook(message));
                }
                return Ok(ProbeResult {
                    outputs: vec![runtime::error_output(&session.plugin, failure.message)],
                    subscriptions: failure.subscriptions,
                });
            }
        }
    }

    match session.mode.expect("initialized above") {
        PluginMode::Discovery => refresh_discovery_provider(config, session, auth_sources),
        PluginMode::Legacy => refresh_legacy_provider(config, session, auth_sources),
    }
}

fn refresh_legacy_provider(
    config: &PluginExecutorConfig,
    session: &mut ProviderSession,
    auth_sources: &[AuthSource],
) -> Result<ProbeResult, ExecutorError> {
    let enabled = auth_sources.contains(&AuthSource::Native);
    let mut round_subscriptions = Vec::new();
    if session.legacy.is_none() {
        if !enabled {
            merge_subscriptions(
                &mut round_subscriptions,
                resample_subscriptions(config, &session.legacy_baseline),
            );
            return Ok(ProbeResult {
                outputs: Vec::new(),
                subscriptions: round_subscriptions,
            });
        }

        let stats = &mut session.stats.legacy;
        match initialize_instance(
            config,
            &session.plugin,
            session.override_source.as_deref(),
            InstanceRole::Legacy,
            None,
            stats,
        ) {
            Ok(instance) => {
                if instance.mode != PluginMode::Legacy {
                    stats.runtime_retirements += 1;
                    merge_subscriptions(&mut round_subscriptions, instance.current_subscriptions());
                    return Ok(ProbeResult {
                        outputs: vec![runtime::error_output(
                            &session.plugin,
                            "legacy plugin mode changed within a persistent session".to_string(),
                        )],
                        subscriptions: round_subscriptions,
                    });
                }
                session.legacy = Some(instance);
            }
            Err(failure) => {
                merge_subscriptions(&mut round_subscriptions, failure.subscriptions);
                if let Some(message) = failure.sandbox_hook_error {
                    return Err(ExecutorError::SandboxHook(message));
                }
                return Ok(ProbeResult {
                    outputs: vec![runtime::error_output(&session.plugin, failure.message)],
                    subscriptions: round_subscriptions,
                });
            }
        }
    }

    let mut instance = session.legacy.take().expect("created or retained above");
    let setup = begin_instance_round(config, &mut instance);
    if let Err(message) = setup {
        let observed = observe_only(
            config,
            &instance,
            observation(
                &session.plugin,
                InstanceRole::Legacy,
                None,
                InvocationStage::LegacyProbe,
                InvocationOutcome::Failed(message.clone()),
            ),
        );
        merge_subscriptions(&mut round_subscriptions, instance.current_subscriptions());
        session.stats.legacy.runtime_retirements += 1;
        drop(instance);
        observed?;
        return Ok(ProbeResult {
            outputs: if enabled {
                vec![runtime::error_output(&session.plugin, message)]
            } else {
                Vec::new()
            },
            subscriptions: round_subscriptions,
        });
    }

    session.legacy_baseline = instance.initialization_subscriptions.clone();
    if !enabled {
        merge_subscriptions(&mut round_subscriptions, instance.current_subscriptions());
        session.stats.legacy.runtime_retirements += 1;
        drop(instance);
        return Ok(ProbeResult {
            outputs: Vec::new(),
            subscriptions: round_subscriptions,
        });
    }

    let result = invoke_observed(
        config,
        &instance,
        observation(
            &session.plugin,
            InstanceRole::Legacy,
            None,
            InvocationStage::LegacyProbe,
            InvocationOutcome::Succeeded,
        ),
        |ctx| {
            session.stats.legacy.probe_calls += 1;
            invoke_probe(ctx, &AccountRef::default_account())
        },
        |ctx, value| decode_probe(ctx, &session.plugin, None, value),
    );
    merge_subscriptions(&mut round_subscriptions, instance.current_subscriptions());
    match result {
        Ok(output) => {
            session.legacy = Some(instance);
            Ok(ProbeResult {
                outputs: vec![output],
                subscriptions: round_subscriptions,
            })
        }
        Err(InvocationFailure::Plugin(message)) => {
            session.stats.legacy.runtime_retirements += 1;
            drop(instance);
            Ok(ProbeResult {
                outputs: vec![runtime::error_output(&session.plugin, message)],
                subscriptions: round_subscriptions,
            })
        }
        Err(InvocationFailure::Hook(message)) => {
            session.stats.legacy.runtime_retirements += 1;
            drop(instance);
            Err(ExecutorError::SandboxHook(message))
        }
    }
}

fn resample_subscriptions(
    config: &PluginExecutorConfig,
    subscriptions: &[FileSubscription],
) -> Vec<FileSubscription> {
    let collector = Arc::new(Mutex::new(Vec::new()));
    if let Err(message) = host_api::redeclare_file_subscriptions(
        subscriptions,
        &collector,
        config
            .sandbox
            .as_ref()
            .map(|sandbox| sandbox.root.as_path()),
    ) {
        log::warn!("failed to re-declare plugin file subscriptions: {message}");
    }
    std::mem::take(&mut *collector.lock().unwrap())
}

fn refresh_discovery_provider(
    config: &PluginExecutorConfig,
    session: &mut ProviderSession,
    auth_sources: &[AuthSource],
) -> Result<ProbeResult, ExecutorError> {
    let mut subscriptions = Vec::new();
    for instance in session.accounts.values() {
        if let Some(claustrum) = &instance.claustrum {
            claustrum.clear_authority();
        }
    }
    if session.coordinator.is_none() {
        let stats = &mut session.stats.coordinator;
        match initialize_instance(
            config,
            &session.plugin,
            session.override_source.as_deref(),
            InstanceRole::Coordinator,
            None,
            stats,
        ) {
            Ok(instance) if instance.mode == PluginMode::Discovery => {
                session.coordinator = Some(instance);
            }
            Ok(instance) => {
                stats.runtime_retirements += 1;
                subscriptions.extend(instance.current_subscriptions());
                drop(instance);
                return Ok(ProbeResult {
                    outputs: vec![runtime::error_output(
                        &session.plugin,
                        "provider discovery mode changed within a persistent session".to_string(),
                    )],
                    subscriptions,
                });
            }
            Err(failure) => {
                subscriptions.extend(failure.subscriptions);
                if let Some(message) = failure.sandbox_hook_error {
                    return Err(ExecutorError::SandboxHook(message));
                }
                return Ok(ProbeResult {
                    outputs: vec![runtime::error_output(&session.plugin, failure.message)],
                    subscriptions,
                });
            }
        }
    }

    let mut coordinator = session
        .coordinator
        .take()
        .expect("coordinator initialized above");
    if let Err(message) = begin_instance_round(config, &mut coordinator) {
        let observed = observe_only(
            config,
            &coordinator,
            observation(
                &session.plugin,
                InstanceRole::Coordinator,
                None,
                InvocationStage::CoordinatorDiscovery,
                InvocationOutcome::Failed(message.clone()),
            ),
        );
        subscriptions.extend(coordinator.current_subscriptions());
        session.stats.coordinator.runtime_retirements += 1;
        drop(coordinator);
        observed?;
        return Ok(ProbeResult {
            outputs: vec![runtime::error_output(&session.plugin, message)],
            subscriptions,
        });
    }
    let plugin = session.plugin.clone();
    let discovery = invoke_observed(
        config,
        &coordinator,
        observation(
            &plugin,
            InstanceRole::Coordinator,
            None,
            InvocationStage::CoordinatorDiscovery,
            InvocationOutcome::Succeeded,
        ),
        |ctx| {
            session.stats.coordinator.discovery_calls += 1;
            invoke_discovery(ctx, LifecycleStage::Discovery)
        },
        |_, value| decode_discovery(&plugin, value),
    );
    subscriptions.extend(coordinator.current_subscriptions());
    let claustrum_snapshot = coordinator
        .claustrum
        .as_ref()
        .and_then(|state| state.snapshot());
    let descriptors = match discovery {
        Ok(descriptors) => {
            session.coordinator = Some(coordinator);
            descriptors
        }
        Err(InvocationFailure::Plugin(message)) => {
            session.stats.coordinator.runtime_retirements += 1;
            drop(coordinator);
            return Ok(ProbeResult {
                outputs: vec![runtime::error_output(
                    &plugin,
                    format!("discoverAccounts failed: {message}"),
                )],
                subscriptions,
            });
        }
        Err(InvocationFailure::Hook(message)) => {
            session.stats.coordinator.runtime_retirements += 1;
            drop(coordinator);
            return Err(ExecutorError::SandboxHook(message));
        }
    };

    let enabled_count = descriptors
        .iter()
        .filter(|entry| runtime::discovery_account_enabled(&entry.descriptor, auth_sources))
        .count();
    let active_keys = descriptors
        .iter()
        .filter(|entry| runtime::discovery_account_enabled(&entry.descriptor, auth_sources))
        .map(|entry| entry.routing_key.clone())
        .collect::<HashSet<_>>();
    let claustrum_failure = claustrum_snapshot
        .as_ref()
        .and_then(|snapshot| snapshot.failure());
    let keep_dormant = |key: &AccountRoutingKey| {
        key.origin == "claustrum"
            && auth_sources.contains(&AuthSource::Claustrum)
            && claustrum_failure.is_some()
    };
    let removed_keys = session
        .accounts
        .keys()
        .filter(|key| !active_keys.contains(*key) && !keep_dormant(key))
        .cloned()
        .collect::<Vec<_>>();
    for key in removed_keys {
        if let Some(instance) = session.accounts.remove(&key) {
            session
                .stats
                .accounts
                .entry(key)
                .or_default()
                .runtime_retirements += 1;
            drop(instance);
        }
    }

    let obsolete_stats = session
        .stats
        .accounts
        .keys()
        .filter(|key| !active_keys.contains(*key) && !session.accounts.contains_key(*key))
        .cloned()
        .collect::<Vec<_>>();
    for key in obsolete_stats {
        if let Some(stats) = session.stats.accounts.remove(&key) {
            session.stats.retired_accounts.merge(stats);
        }
    }
    for (key, instance) in &session.accounts {
        if keep_dormant(key) {
            merge_subscriptions(
                &mut subscriptions,
                resample_subscriptions(config, &instance.current_subscriptions()),
            );
        }
    }

    let mut source_error_published = false;
    let mut outputs = Vec::with_capacity(enabled_count);
    for (index, entry) in descriptors.iter().enumerate() {
        if !runtime::discovery_account_enabled(&entry.descriptor, auth_sources) {
            continue;
        }
        let plugin = session.plugin.clone();
        let key = entry.routing_key.clone();
        let output_account = entry.output_account.clone();
        if entry.descriptor.origin == "claustrum"
            && let Some(message) = claustrum_failure
        {
            if !source_error_published {
                outputs.push((
                    index,
                    runtime::error_output_with_account(
                        &plugin,
                        format!("Claustrum discovery failed: {message}"),
                        &output_account,
                    ),
                ));
                source_error_published = true;
            }
            continue;
        }
        let mut instance = session.accounts.remove(&key);
        let stats = session.stats.accounts.entry(key.clone()).or_default();
        if instance
            .as_ref()
            .is_some_and(|instance| instance.preparation_ref != entry.descriptor.preparation_ref)
        {
            stats.runtime_retirements += 1;
            drop(instance.take());
        }

        if instance.is_none() {
            match initialize_instance(
                config,
                &plugin,
                session.override_source.as_deref(),
                InstanceRole::Account,
                Some(key.clone()),
                stats,
            ) {
                Ok(created) => instance = Some(created),
                Err(failure) => {
                    merge_subscriptions(&mut subscriptions, failure.subscriptions);
                    if let Some(message) = failure.sandbox_hook_error {
                        return Err(ExecutorError::SandboxHook(message));
                    }
                    outputs.push((
                        index,
                        runtime::error_output_with_account(
                            &plugin,
                            failure.message,
                            &output_account,
                        ),
                    ));
                    continue;
                }
            }
        }

        let mut instance = instance.expect("initialized above");
        instance.preparation_ref = entry.descriptor.preparation_ref.clone();
        if instance.mode != PluginMode::Discovery {
            stats.runtime_retirements += 1;
            merge_subscriptions(&mut subscriptions, instance.current_subscriptions());
            outputs.push((
                index,
                runtime::error_output_with_account(
                    &plugin,
                    "account instance does not provide discoverAccounts".to_string(),
                    &output_account,
                ),
            ));
            drop(instance);
            continue;
        }

        if let Err(message) = begin_instance_round(config, &mut instance) {
            let observed = observe_only(
                config,
                &instance,
                observation(
                    &plugin,
                    InstanceRole::Account,
                    Some(key.clone()),
                    InvocationStage::AccountHydration,
                    InvocationOutcome::Failed(message.clone()),
                ),
            );
            merge_subscriptions(&mut subscriptions, instance.current_subscriptions());
            stats.runtime_retirements += 1;
            outputs.push((
                index,
                runtime::error_output_with_account(&plugin, message, &output_account),
            ));
            drop(instance);
            observed?;
            continue;
        }

        let prepared = Cell::new(false);
        let hydration = invoke_observed(
            config,
            &instance,
            observation(
                &plugin,
                InstanceRole::Account,
                Some(key.clone()),
                InvocationStage::AccountHydration,
                InvocationOutcome::Succeeded,
            ),
            |ctx| {
                let object: Object = ctx
                    .globals()
                    .get("__openusage_plugin")
                    .map_err(|_| "missing __openusage_plugin".to_string())?;
                let declared = object
                    .contains_key("prepareAccount")
                    .map_err(|_| runtime::extract_error_string(ctx))?;
                if declared {
                    prepared.set(true);
                    stats.preparation_calls += 1;
                    if entry.descriptor.origin == "claustrum"
                        && let (Some(state), Some(snapshot)) =
                            (&instance.claustrum, &claustrum_snapshot)
                    {
                        state.prepare_selected(
                            snapshot,
                            entry.descriptor.preparation_ref.as_deref(),
                        )?;
                    }
                    invoke_preparation(ctx, entry, object)
                } else {
                    stats.discovery_calls += 1;
                    invoke_discovery(ctx, LifecycleStage::AccountHydration)
                }
            },
            |ctx, value| {
                let local = if prepared.get() {
                    if value.is_array() {
                        return Err("prepareAccount must return an account descriptor".into());
                    }
                    let array = rquickjs::Array::new(ctx.clone())
                        .map_err(|_| runtime::extract_error_string(ctx))?;
                    array
                        .set(0, value)
                        .map_err(|_| runtime::extract_error_string(ctx))?;
                    runtime::validate_discovery_accounts(&plugin.manifest.id, &array)?
                        .pop()
                        .expect("one descriptor was validated")
                } else {
                    decode_discovery(&plugin, value)?
                        .into_iter()
                        .find(|local| {
                            local.routing_key == key
                                && local.descriptor.preparation_ref
                                    == entry.descriptor.preparation_ref
                        })
                        .ok_or_else(|| {
                            "account routing identity is missing from account-local discovery"
                                .to_string()
                        })?
                };
                if local.routing_key != key
                    || local.descriptor.preparation_ref != entry.descriptor.preparation_ref
                {
                    return Err(
                        "prepared account does not match the selected routing/source identity"
                            .into(),
                    );
                }
                Ok(local)
            },
        );
        let local_binding = match hydration {
            Ok(binding) => binding,
            Err(InvocationFailure::Plugin(message)) => {
                merge_subscriptions(&mut subscriptions, instance.current_subscriptions());
                stats.runtime_retirements += 1;
                outputs.push((
                    index,
                    runtime::error_output_with_account(
                        &plugin,
                        format!("account discovery failed: {message}"),
                        &output_account,
                    ),
                ));
                drop(instance);
                continue;
            }
            Err(InvocationFailure::Hook(message)) => {
                merge_subscriptions(&mut subscriptions, instance.current_subscriptions());
                stats.runtime_retirements += 1;
                drop(instance);
                return Err(ExecutorError::SandboxHook(message));
            }
        };

        let probe_account = AccountRef {
            id: local_binding.descriptor.probe_id,
            origin: local_binding.descriptor.origin,
            is_active: local_binding.descriptor.is_active,
            name: None,
        };
        let probe = invoke_observed(
            config,
            &instance,
            observation(
                &plugin,
                InstanceRole::Account,
                Some(key.clone()),
                InvocationStage::AccountProbe,
                InvocationOutcome::Succeeded,
            ),
            |ctx| {
                stats.probe_calls += 1;
                invoke_probe(ctx, &probe_account)
            },
            |ctx, value| decode_probe(ctx, &plugin, Some(&output_account), value),
        );
        merge_subscriptions(&mut subscriptions, instance.current_subscriptions());
        match probe {
            Ok(output) => {
                outputs.push((index, output));
                session.accounts.insert(key, instance);
            }
            Err(InvocationFailure::Plugin(message)) => {
                stats.runtime_retirements += 1;
                outputs.push((
                    index,
                    runtime::error_output_with_account(&plugin, message, &output_account),
                ));
                drop(instance);
            }
            Err(InvocationFailure::Hook(message)) => {
                stats.runtime_retirements += 1;
                drop(instance);
                return Err(ExecutorError::SandboxHook(message));
            }
        }
    }

    let outputs = outputs
        .into_iter()
        .filter(|(index, output)| {
            !descriptors.get(*index).is_some_and(|entry| {
                runtime::should_suppress_discovery_error(&entry.descriptor, output, enabled_count)
            })
        })
        .map(|(_, output)| output)
        .collect();
    Ok(ProbeResult {
        outputs,
        subscriptions,
    })
}

fn initialize_instance(
    config: &PluginExecutorConfig,
    plugin: &LoadedPlugin,
    override_source: Option<&str>,
    role: InstanceRole,
    routing_key: Option<AccountRoutingKey>,
    stats: &mut InstanceStats,
) -> Result<PluginInstance, InitializationFailure> {
    let collector = Arc::new(Mutex::new(Vec::new()));
    let runtime = match Runtime::new() {
        Ok(runtime) => runtime,
        Err(error) => {
            stats.initialization_failures += 1;
            return Err(InitializationFailure {
                message: format!("runtime creation failed: {error}"),
                subscriptions: Vec::new(),
                sandbox_hook_error: None,
            });
        }
    };
    stats.runtime_creations += 1;

    let context = match Context::full(&runtime) {
        Ok(context) => context,
        Err(error) => {
            stats.initialization_failures += 1;
            stats.runtime_retirements += 1;
            return Err(InitializationFailure {
                message: format!("context creation failed: {error}"),
                subscriptions: Vec::new(),
                sandbox_hook_error: None,
            });
        }
    };
    let plugin_id = plugin.manifest.id.clone();
    let sandbox_root = config
        .sandbox
        .as_ref()
        .map(|sandbox| sandbox.root.as_path());
    let now_ms = config
        .sandbox
        .as_ref()
        .and_then(|sandbox| sandbox.now_ms.clone());
    let mut init_result = context.with(|ctx| {
        let host_api::HostBindings { claustrum, cursor } = host_api::inject_host_api_for_executor(
            &ctx,
            &plugin_id,
            &config.app_data_dir,
            &config.app_version,
            Arc::clone(&collector),
            sandbox_root,
            now_ms,
        )
        .map_err(|_| ("host API injection failed".to_string(), None))?;
        host_api::patch_http_wrapper(&ctx)
            .map_err(|_| ("HTTP wrapper patch failed".to_string(), None))?;
        host_api::patch_ls_wrapper(&ctx)
            .map_err(|_| ("ls wrapper patch failed".to_string(), None))?;
        host_api::patch_ccusage_wrapper(&ctx)
            .map_err(|_| ("ccusage wrapper patch failed".to_string(), None))?;
        host_api::inject_utils(&ctx).map_err(|_| ("utils injection failed".to_string(), None))?;

        let before_hook = config
            .sandbox
            .as_ref()
            .and_then(|sandbox| sandbox.before_plugin.as_ref());
        let before_plugin = |ctx: &Ctx<'_>| {
            if let Some(hook) = before_hook {
                hook(ctx).map_err(|message| JsError::new(LifecycleStage::Harness, message))
            } else {
                Ok(())
            }
        };
        let lifecycle = override_lifecycle::run_with_host(
            &ctx,
            &plugin_id,
            &plugin.entry_script,
            override_source,
            Some(&before_plugin),
            None,
            Some(cursor),
        )
        .map_err(|error| {
            let sandbox_hook_error = match &error {
                override_lifecycle::OverrideLifecycleError::Hook(js_error)
                    if js_error.stage == LifecycleStage::Harness =>
                {
                    Some(js_error.message.clone())
                }
                _ => None,
            };
            (lifecycle_error_message(&error), sandbox_hook_error)
        })?;
        if !lifecycle.patched_functions.is_empty() {
            log::info!(
                "[plugin:{}] AST patch applied: {}",
                plugin_id,
                lifecycle.patched_functions.join(",")
            );
        }

        let globals = ctx.globals();
        let plugin_object: Object = globals
            .get("__openusage_plugin")
            .map_err(|_| ("missing __openusage_plugin".to_string(), None))?;
        let probe: Value = plugin_object.get("probe").map_err(|_| {
            let message = runtime::extract_error_string(&ctx);
            (format!("failed to read probe(): {message}"), None)
        })?;
        if !probe.is_function() {
            return Err(("missing probe()".to_string(), None));
        }
        let discovery: Value = plugin_object.get("discoverAccounts").map_err(|_| {
            let message = runtime::extract_error_string(&ctx);
            (
                format!("discoverAccounts accessor threw an exception: {message}"),
                None,
            )
        })?;
        if discovery.is_function() {
            Ok((PluginMode::Discovery, claustrum))
        } else if discovery.is_null() || discovery.is_undefined() {
            Ok((PluginMode::Legacy, claustrum))
        } else {
            Err((
                "discoverAccounts must be a function or absent".to_string(),
                None,
            ))
        }
    });

    if init_result.is_ok()
        && let Err(message) = drain_ready_jobs(&runtime)
    {
        init_result = Err((format!("ready job failed: {message}"), None));
    }

    let init_outcome = match &init_result {
        Ok(_) => InvocationOutcome::Succeeded,
        Err((message, _)) => InvocationOutcome::Failed(message.clone()),
    };
    let observation = InvocationObservation {
        provider_id: plugin_id,
        role,
        routing_key,
        stage: InvocationStage::Initialization,
        outcome: init_outcome,
    };
    let observer_result = context.with(|ctx| observe_context(config, &ctx, &observation));

    match (init_result, observer_result) {
        (Ok((mode, claustrum)), Ok(())) => {
            stats.successful_initializations += 1;
            let initialization_subscriptions = collector.lock().unwrap().clone();
            Ok(PluginInstance {
                context,
                runtime,
                collector,
                initialization_subscriptions,
                mode,
                preparation_ref: None,
                claustrum,
                initial_round: true,
            })
        }
        (Ok(_), Err(message)) => {
            stats.initialization_failures += 1;
            stats.runtime_retirements += 1;
            Err(InitializationFailure {
                message: format!("sandbox observation hook failed: {message}"),
                subscriptions: current_subscriptions(&collector),
                sandbox_hook_error: Some(message),
            })
        }
        (Err((message, init_hook_error)), observer_result) => {
            stats.initialization_failures += 1;
            stats.runtime_retirements += 1;
            let observer_error = observer_result.err();
            let sandbox_hook_error = observer_error.or(init_hook_error);
            let message = sandbox_hook_error
                .as_ref()
                .map(|hook_error| format!("sandbox hook failed: {hook_error}"))
                .unwrap_or(message);
            Err(InitializationFailure {
                message,
                subscriptions: current_subscriptions(&collector),
                sandbox_hook_error,
            })
        }
    }
}

fn lifecycle_error_message(error: &override_lifecycle::OverrideLifecycleError) -> String {
    use override_lifecycle::OverrideLifecycleError as Error;
    match error {
        Error::Transform(error) => format!("script transform failed: {error}"),
        Error::PluginEval(error) => format!("script eval failed: {error}"),
        Error::OverrideApiInject(error)
        | Error::OverrideEval(error)
        | Error::OverrideManifest(error) => format!("plugin override failed: {error}"),
        Error::Hook(error) => format!("lifecycle hook error: {error}"),
    }
}

impl PluginInstance {
    fn current_subscriptions(&self) -> Vec<FileSubscription> {
        current_subscriptions(&self.collector)
    }
}

fn current_subscriptions(collector: &Arc<Mutex<Vec<FileSubscription>>>) -> Vec<FileSubscription> {
    collector.lock().unwrap().clone()
}

fn begin_instance_round(
    config: &PluginExecutorConfig,
    instance: &mut PluginInstance,
) -> Result<(), String> {
    if let Some(claustrum) = &instance.claustrum {
        claustrum.reset_round();
    }
    // Initialization and the first invocation belong to the same provider refresh.
    if !std::mem::take(&mut instance.initial_round) {
        instance.collector.lock().unwrap().clear();
    }
    host_api::redeclare_file_subscriptions(
        &instance.initialization_subscriptions,
        &instance.collector,
        config
            .sandbox
            .as_ref()
            .map(|sandbox| sandbox.root.as_path()),
    )
}

fn merge_subscriptions(
    destination: &mut Vec<FileSubscription>,
    subscriptions: impl IntoIterator<Item = FileSubscription>,
) {
    for subscription in subscriptions {
        if !destination
            .iter()
            .any(|existing| existing.path == subscription.path)
        {
            destination.push(subscription);
        }
    }
}

fn observation(
    plugin: &LoadedPlugin,
    role: InstanceRole,
    routing_key: Option<AccountRoutingKey>,
    stage: InvocationStage,
    outcome: InvocationOutcome,
) -> InvocationObservation {
    InvocationObservation {
        provider_id: plugin.manifest.id.clone(),
        role,
        routing_key,
        stage,
        outcome,
    }
}

fn observe_context(
    config: &PluginExecutorConfig,
    ctx: &Ctx<'_>,
    observation: &InvocationObservation,
) -> Result<(), String> {
    if let Some(hook) = config
        .sandbox
        .as_ref()
        .and_then(|sandbox| sandbox.after_invocation.as_ref())
    {
        hook(ctx, observation)?;
    }
    Ok(())
}

fn observe_only(
    config: &PluginExecutorConfig,
    instance: &PluginInstance,
    observation: InvocationObservation,
) -> Result<(), ExecutorError> {
    instance
        .context
        .with(|ctx| observe_context(config, &ctx, &observation))
        .map_err(ExecutorError::SandboxHook)
}

enum InvocationFailure {
    Plugin(String),
    Hook(String),
}

fn invoke_observed<T>(
    config: &PluginExecutorConfig,
    instance: &PluginInstance,
    mut observation: InvocationObservation,
    invoke: impl for<'js> FnOnce(&Ctx<'js>) -> Result<Persistent<Value<'static>>, String>,
    decode: impl for<'js> FnOnce(&Ctx<'js>, Value<'js>) -> Result<T, String>,
) -> Result<T, InvocationFailure> {
    let pending = instance.context.with(|ctx| {
        host_api::update_now_iso(
            &ctx,
            config
                .sandbox
                .as_ref()
                .and_then(|sandbox| sandbox.now_ms.as_ref()),
        )
        .map_err(|error| format!("failed to update nowIso: {error}"))
        .and_then(|()| invoke(&ctx))
    });
    let pending = pending.and_then(|pending| {
        drain_ready_jobs(&instance.runtime)
            .map_err(|error| format!("ready job failed: {error}"))?;
        Ok(pending)
    });

    let result = instance.context.with(|ctx| {
        pending.and_then(|pending| {
            let value = pending
                .restore(&ctx)
                .map_err(|error| format!("failed to restore invocation result: {error}"))?;
            decode(&ctx, value)
        })
    });
    let result = result.and_then(|decoded| {
        // Property access during decoding can enqueue jobs or throw through getters.
        drain_ready_jobs(&instance.runtime)
            .map_err(|error| format!("ready job failed: {error}"))?;
        Ok(decoded)
    });
    observation.outcome = match &result {
        Ok(_) => InvocationOutcome::Succeeded,
        Err(message) => InvocationOutcome::Failed(message.clone()),
    };
    let observer_result = instance
        .context
        .with(|ctx| observe_context(config, &ctx, &observation));
    if let Err(message) = observer_result {
        return Err(InvocationFailure::Hook(message));
    }
    result.map_err(InvocationFailure::Plugin)
}

fn invoke_discovery<'js>(
    ctx: &Ctx<'js>,
    stage: LifecycleStage,
) -> Result<Persistent<Value<'static>>, String> {
    let globals = ctx.globals();
    let plugin_object: Object = globals
        .get("__openusage_plugin")
        .map_err(|_| "missing __openusage_plugin".to_string())?;
    let discovery: Value = plugin_object.get("discoverAccounts").map_err(|_| {
        format!(
            "discoverAccounts accessor failed: {}",
            runtime::extract_error_string(ctx)
        )
    })?;
    let discovery = discovery
        .into_function()
        .ok_or_else(|| "discoverAccounts must be a function".to_string())?;
    let base_context: Value = globals
        .get("__openusage_ctx")
        .map_err(|_| "missing __openusage_ctx".to_string())?;
    let value = discovery
        .call((base_context,))
        .map_err(|_| runtime::extract_error_string(ctx))?;
    let value = override_lifecycle::resolve_sync_or_promise(ctx, value, stage)
        .map_err(|error| error.message)?;
    Ok(Persistent::save(ctx, value))
}

fn decode_discovery<'js>(
    plugin: &LoadedPlugin,
    value: Value<'js>,
) -> Result<Vec<ValidatedDescriptor>, String> {
    let accounts = value
        .into_array()
        .ok_or_else(|| "discoverAccounts must return an array".to_string())?;
    runtime::validate_discovery_accounts(&plugin.manifest.id, &accounts)
}

fn invoke_preparation<'js>(
    ctx: &Ctx<'js>,
    entry: &ValidatedDescriptor,
    plugin_object: Object<'js>,
) -> Result<Persistent<Value<'static>>, String> {
    let prepare: Value = plugin_object
        .get("prepareAccount")
        .map_err(|_| runtime::extract_error_string(ctx))?;
    let prepare = prepare
        .into_function()
        .ok_or_else(|| "prepareAccount must be a function when declared".to_string())?;
    let descriptor = &entry.descriptor;
    let payload = Object::new(ctx.clone()).map_err(|_| runtime::extract_error_string(ctx))?;
    let populate = || -> rquickjs::Result<()> {
        payload.set("id", descriptor.probe_id.as_str())?;
        payload.set("origin", descriptor.origin.as_str())?;
        payload.set("originNamespace", descriptor.origin_namespace.as_str())?;
        payload.set("sourceRef", descriptor.source_ref.as_deref())?;
        payload.set("stableSubjectKey", descriptor.stable_subject_key.as_deref())?;
        payload.set("preparationRef", descriptor.preparation_ref.as_deref())?;
        payload.set("name", descriptor.name.as_deref())?;
        payload.set("isActive", descriptor.is_active)?;
        payload.set(
            "errorPolicy",
            match descriptor.error_policy {
                runtime::ErrorPolicy::None => None,
                runtime::ErrorPolicy::HideIfOtherAccount => Some("hide-if-other-account"),
            },
        )
    };
    populate().map_err(|_| runtime::extract_error_string(ctx))?;
    let base_context: Value = ctx
        .globals()
        .get("__openusage_ctx")
        .map_err(|_| "missing __openusage_ctx".to_string())?;
    let probe_account = AccountRef {
        id: descriptor.probe_id.clone(),
        origin: descriptor.origin.clone(),
        is_active: descriptor.is_active,
        name: None,
    };
    let account_context = runtime::create_account_context(ctx, &probe_account, &base_context)?;
    let value = prepare
        .call((
            rquickjs::function::This(plugin_object),
            account_context,
            payload,
        ))
        .map_err(|_| runtime::extract_error_string(ctx))?;
    let value =
        override_lifecycle::resolve_sync_or_promise(ctx, value, LifecycleStage::AccountHydration)
            .map_err(|error| error.message)?;
    Ok(Persistent::save(ctx, value))
}

fn invoke_probe<'js>(
    ctx: &Ctx<'js>,
    account: &AccountRef,
) -> Result<Persistent<Value<'static>>, String> {
    let globals = ctx.globals();
    let plugin_object: Object = globals
        .get("__openusage_plugin")
        .map_err(|_| "missing __openusage_plugin".to_string())?;
    let probe: Value = plugin_object.get("probe").map_err(|_| {
        format!(
            "probe accessor failed: {}",
            runtime::extract_error_string(ctx)
        )
    })?;
    let probe = probe
        .into_function()
        .ok_or_else(|| "missing probe()".to_string())?;
    let base_context: Value = globals
        .get("__openusage_ctx")
        .map_err(|_| "missing __openusage_ctx".to_string())?;
    let account_context = runtime::create_account_context(ctx, account, &base_context)?;
    let value = probe
        .call((account_context,))
        .map_err(|_| runtime::extract_error_string(ctx))?;
    let value = override_lifecycle::resolve_sync_or_promise(ctx, value, LifecycleStage::Probe)
        .map_err(|error| error.message)?;
    Ok(Persistent::save(ctx, value))
}

fn decode_probe<'js>(
    ctx: &Ctx<'js>,
    plugin: &LoadedPlugin,
    output_account: Option<&AccountRef>,
    value: Value<'js>,
) -> Result<runtime::PluginOutput, String> {
    let result = value
        .into_object()
        .ok_or_else(|| "returned non-object".to_string())?;
    runtime::build_plugin_output(
        &result,
        &plugin.manifest.id,
        &plugin.manifest.name,
        &plugin.icon_data_url,
        output_account,
    )
    .map_err(|error| error.into_message(ctx))
}

fn drain_ready_jobs(runtime: &Runtime) -> Result<(), String> {
    loop {
        match runtime.execute_pending_job() {
            Ok(true) => {}
            Ok(false) => return Ok(()),
            Err(error) => {
                let message = error.0.with(|job_ctx| {
                    JsError::from_caught(LifecycleStage::ReadyJob, &job_ctx).to_string()
                });
                return Err(message);
            }
        }
    }
}

fn snapshot_stats(providers: &HashMap<String, ProviderSession>) -> ExecutorStats {
    let mut snapshot = ExecutorStats::default();
    for (provider_id, session) in providers {
        let mut stats = session.stats.clone();
        let mut active_runtime_memory_bytes = 0u64;
        let mut record_runtime =
            |instance_stats: &mut InstanceStats, instance: Option<&PluginInstance>| {
                if let Some(instance) = instance {
                    let bytes = instance.runtime.memory_usage().memory_used_size.max(0) as u64;
                    instance_stats.current_runtime_memory_bytes = Some(bytes);
                    active_runtime_memory_bytes = active_runtime_memory_bytes.saturating_add(bytes);
                }
            };
        record_runtime(&mut stats.coordinator, session.coordinator.as_ref());
        record_runtime(&mut stats.legacy, session.legacy.as_ref());
        for (key, instance) in &session.accounts {
            let account_stats = stats.accounts.entry(key.clone()).or_default();
            record_runtime(account_stats, Some(instance));
        }
        stats.active_runtime_memory_bytes = active_runtime_memory_bytes;
        snapshot.providers.insert(provider_id.clone(), stats);
    }
    snapshot
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::task::{Context, Waker};

    #[tokio::test]
    async fn dropped_reply_waits_for_the_actual_owner_outcome() {
        for panicked in [true, false] {
            let (command_tx, mut commands) = mpsc::channel(1);
            let (failure_tx, failure_rx) = watch::channel(None);
            let executor = PluginExecutor {
                command_tx,
                failure_rx,
                status: Arc::new(AtomicU8::new(0)),
                helpers: HelperJobs::default(),
            };
            let mut request = std::pin::pin!(executor.stats());
            let mut cx = Context::from_waker(Waker::noop());
            assert!(request.as_mut().poll(&mut cx).is_pending());
            // Unwinding drops the current reply before the owner reports its outcome.
            drop(commands.try_recv().unwrap());
            assert!(request.as_mut().poll(&mut cx).is_pending());
            let reason = if panicked {
                executor.status.store(2, Ordering::Release);
                failure_tx.send_replace(Some(ExecutorFailure::WorkerPanicked));
                ExecutorFailure::WorkerPanicked
            } else {
                ExecutorFailure::UnexpectedOwnerExit
            };
            drop(failure_tx);
            drop(commands);
            assert_eq!(
                request.await.unwrap_err(),
                ExecutorError::WorkerFailed(reason)
            );
        }
    }
}
