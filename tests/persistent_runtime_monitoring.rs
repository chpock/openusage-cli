#[path = "support/hermetic.rs"]
mod hermetic;

use anyhow::anyhow;
use hermetic::HermeticPaths;
use openusage_cli::{
    daemon::{CachedPluginSnapshot, DaemonState},
    http_api::{self, ApiState, AvailablePlugins, RuntimeConfig},
    plugin_engine::{
        executor::{
            AfterInvocationHook, BeforePluginHook, ExecutorStats, InstanceRole, InstanceStats,
            InvocationStage, PluginExecutor, PluginExecutorConfig, SandboxExecutorOptions,
        },
        manifest::{LoadedPlugin, PluginManifest},
        runtime::MetricLine,
    },
    restart_watcher::{self, FileSubscription, ProviderWatchCommand, ProviderWatchEvent},
};
use rquickjs::{Ctx, Function};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    net::TcpListener,
    sync::{mpsc, oneshot},
    task::JoinHandle,
};

const TEST_TIMEOUT: Duration = Duration::from_secs(15);

type FixtureRegistry = Arc<Mutex<HashMap<String, FixtureSettings>>>;

#[derive(Clone, Default)]
struct FixtureSettings {
    descriptors: Vec<Value>,
    discovery_path: Option<PathBuf>,
    probe_paths: HashMap<String, Vec<PathBuf>>,
}

impl FixtureSettings {
    fn to_json(&self) -> Value {
        let probe_paths: HashMap<&str, Vec<String>> = self
            .probe_paths
            .iter()
            .map(|(account_id, paths)| {
                (
                    account_id.as_str(),
                    paths.iter().map(|path| path_text(path)).collect(),
                )
            })
            .collect();
        json!({
            "descriptors": self.descriptors,
            "discoveryPath": self.discovery_path.as_deref().map(path_text),
            "probePaths": probe_paths,
        })
    }
}

#[derive(Debug)]
enum MonitorRecord {
    Clear(String),
    Replace {
        provider_id: String,
        files: Vec<FileSubscription>,
    },
}

struct MonitorBridge {
    command_tx: mpsc::UnboundedSender<ProviderWatchCommand>,
    records_rx: mpsc::UnboundedReceiver<MonitorRecord>,
    task: JoinHandle<()>,
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Counts {
    runtime_creations: u64,
    successful_initializations: u64,
    initialization_failures: u64,
    runtime_retirements: u64,
    discovery_calls: u64,
    probe_calls: u64,
}

fn plugin(id: &str, entry_script: impl Into<String>) -> LoadedPlugin {
    LoadedPlugin {
        manifest: PluginManifest {
            schema_version: 1,
            id: id.to_string(),
            name: format!("{id} test plugin"),
            version: "1".to_string(),
            entry: "plugin.js".to_string(),
            icon: String::new(),
            brand_color: None,
            lines: Vec::new(),
            links: Vec::new(),
        },
        plugin_dir: PathBuf::new(),
        entry_script: entry_script.into(),
        icon_data_url: String::new(),
    }
}

fn sandbox_executor(
    paths: &HermeticPaths,
    before_plugin: Option<BeforePluginHook>,
) -> PluginExecutor {
    let mut sandbox = SandboxExecutorOptions::new(paths.root.clone());
    if let Some(before_plugin) = before_plugin {
        sandbox = sandbox.with_before_plugin(before_plugin);
    }
    PluginExecutor::spawn(
        PluginExecutorConfig::new(paths.app_data.clone(), "monitoring-test").with_sandbox(sandbox),
    )
    .expect("sandbox-configured persistent plugin executor")
}

fn fixture_hook(settings: FixtureRegistry) -> BeforePluginHook {
    Arc::new(move |ctx: &Ctx<'_>| {
        let settings = Arc::clone(&settings);
        let reader = Function::new(ctx.clone(), move |provider_id: String| {
            let settings = settings.lock().expect("fixture settings lock");
            let value = settings
                .get(&provider_id)
                .cloned()
                .unwrap_or_default()
                .to_json();
            serde_json::to_string(&value).expect("serialize fixture settings")
        })
        .map_err(|error| error.to_string())?;
        ctx.globals()
            .set("__monitor_settings", reader)
            .map_err(|error| error.to_string())?;

        let create_file = Function::new(ctx.clone(), |path: String| {
            fs::write(path, "fixture-created").is_ok()
        })
        .map_err(|error| error.to_string())?;
        ctx.globals()
            .set("__monitor_create_file", create_file)
            .map_err(|error| error.to_string())
    })
}

fn discovery_plugin_script(id: &str, init_path: &Path) -> String {
    let provider_id = serde_json::to_string(id).expect("serialize provider id");
    let init_path = serde_json::to_string(&path_text(init_path)).expect("serialize init path");
    format!(
        r#"
        globalThis.__openusage_ctx.host.fs.subscribeFile({init_path});
        globalThis.__monitorModuleProbeCount = 0;
        globalThis.__openusage_plugin = {{
            discoverAccounts(ctx) {{
                const settings = JSON.parse(__monitor_settings({provider_id}));
                if (settings.discoveryPath) ctx.host.fs.subscribeFile(settings.discoveryPath);
                return settings.descriptors;
            }},
            probe(ctx) {{
                const settings = JSON.parse(__monitor_settings({provider_id}));
                const paths = settings.probePaths[ctx.account.id] || [];
                for (const path of paths) ctx.host.fs.subscribeFile(path);
                globalThis.__monitorModuleProbeCount += 1;
                return {{
                    plan: String(globalThis.__monitorModuleProbeCount),
                    lines: [ctx.line.text({{ label: "Probe", value: String(globalThis.__monitorModuleProbeCount) }})]
                }};
            }}
        }};
        "#
    )
}

fn legacy_plugin_script(
    init_path: Option<&Path>,
    probe_paths: &[PathBuf],
    create_after_subscribe: bool,
    throw_from_probe: bool,
) -> String {
    let init_declaration = init_path
        .map(|path| {
            format!(
                "globalThis.__openusage_ctx.host.fs.subscribeFile({});",
                serde_json::to_string(&path_text(path)).expect("serialize init path")
            )
        })
        .unwrap_or_default();
    let probe_paths = serde_json::to_string(
        &probe_paths
            .iter()
            .map(|path| path_text(path))
            .collect::<Vec<_>>(),
    )
    .expect("serialize probe paths");
    let create = if create_after_subscribe {
        r#"
            if (!globalThis.__monitorRaceCreated) {
                globalThis.__monitorRaceCreated = true;
                if (!__monitor_create_file(paths[0])) throw new Error("fixture file creation failed");
            }
        "#
    } else {
        ""
    };
    let failure = if throw_from_probe {
        "throw new Error(\"fixture probe failure\");"
    } else {
        ""
    };
    format!(
        r#"
        {init_declaration}
        globalThis.__monitorModuleProbeCount = 0;
        globalThis.__openusage_plugin = {{
            probe(ctx) {{
                const paths = {probe_paths};
                for (const path of paths) ctx.host.fs.subscribeFile(path);
                {create}
                globalThis.__monitorModuleProbeCount += 1;
                {failure}
                return {{
                    plan: String(globalThis.__monitorModuleProbeCount),
                    lines: [ctx.line.text({{ label: "Probe", value: String(globalThis.__monitorModuleProbeCount) }})]
                }};
            }}
        }};
        "#
    )
}

fn descriptor(id: &str, subject: &str) -> Value {
    json!({
        "id": id,
        "origin": "native",
        "stableSubjectKey": subject,
        "name": id,
        "isActive": true,
    })
}

fn path_text(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

fn monitor_bridge(actor_tx: Option<mpsc::UnboundedSender<ProviderWatchCommand>>) -> MonitorBridge {
    let (command_tx, mut command_rx) = mpsc::unbounded_channel();
    let (records_tx, records_rx) = mpsc::unbounded_channel();
    let task = tokio::spawn(async move {
        while let Some(command) = command_rx.recv().await {
            let record = match &command {
                ProviderWatchCommand::ClearProvider { provider_id, .. } => {
                    MonitorRecord::Clear(provider_id.clone())
                }
                ProviderWatchCommand::ReplaceProvider {
                    provider_id, files, ..
                } => MonitorRecord::Replace {
                    provider_id: provider_id.clone(),
                    files: files.clone(),
                },
            };
            let _ = records_tx.send(record);

            if let Some(actor_tx) = &actor_tx {
                actor_tx
                    .send(command)
                    .expect("provider actor channel closed");
            } else {
                acknowledge(command);
            }
        }
    });
    MonitorBridge {
        command_tx,
        records_rx,
        task,
    }
}

fn acknowledge(command: ProviderWatchCommand) {
    match command {
        ProviderWatchCommand::ClearProvider { ack, .. }
        | ProviderWatchCommand::ReplaceProvider { ack, .. } => {
            let _ = ack.send(());
        }
    }
}

async fn next_record(records: &mut mpsc::UnboundedReceiver<MonitorRecord>) -> MonitorRecord {
    tokio::time::timeout(TEST_TIMEOUT, records.recv())
        .await
        .expect("monitor command was not observed")
        .expect("monitor recording channel closed")
}

async fn next_replacement(
    records: &mut mpsc::UnboundedReceiver<MonitorRecord>,
    expected_provider: &str,
) -> Vec<FileSubscription> {
    match next_record(records).await {
        MonitorRecord::Clear(provider_id) => assert_eq!(provider_id, expected_provider),
        other => panic!("expected ClearProvider for {expected_provider}, got {other:?}"),
    }
    match next_record(records).await {
        MonitorRecord::Replace { provider_id, files } => {
            assert_eq!(provider_id, expected_provider);
            files
        }
        other => panic!("expected ReplaceProvider for {expected_provider}, got {other:?}"),
    }
}

async fn next_replacements(
    records: &mut mpsc::UnboundedReceiver<MonitorRecord>,
    expected_providers: &[&str],
) -> HashMap<String, Vec<FileSubscription>> {
    let mut replacements = HashMap::new();
    for _ in expected_providers {
        let provider_id = match next_record(records).await {
            MonitorRecord::Clear(provider_id) => provider_id,
            other => panic!("expected ClearProvider, got {other:?}"),
        };
        let files = match next_record(records).await {
            MonitorRecord::Replace {
                provider_id: replaced_id,
                files,
            } => {
                assert_eq!(replaced_id, provider_id);
                files
            }
            other => panic!("expected ReplaceProvider for {provider_id}, got {other:?}"),
        };
        assert!(
            expected_providers.contains(&provider_id.as_str()),
            "unexpected provider monitor command for {provider_id}"
        );
        assert!(replacements.insert(provider_id, files).is_none());
    }
    assert_eq!(
        replacements
            .keys()
            .map(String::as_str)
            .collect::<HashSet<_>>(),
        expected_providers.iter().copied().collect::<HashSet<_>>()
    );
    replacements
}

fn subscription_map(files: &[FileSubscription]) -> HashMap<PathBuf, bool> {
    files
        .iter()
        .map(|subscription| {
            (
                subscription.path.clone(),
                subscription.existed_at_declaration,
            )
        })
        .collect()
}

fn add_instance_counts(counts: &mut Counts, instance: &InstanceStats) {
    counts.runtime_creations += instance.runtime_creations;
    counts.successful_initializations += instance.successful_initializations;
    counts.initialization_failures += instance.initialization_failures;
    counts.runtime_retirements += instance.runtime_retirements;
    counts.discovery_calls += instance.discovery_calls;
    counts.probe_calls += instance.probe_calls;
}

async fn executor_counts(executor: &PluginExecutor, provider_id: &str) -> Counts {
    let stats: ExecutorStats = executor.stats().await.expect("executor stats");
    let provider = stats
        .providers
        .get(provider_id)
        .unwrap_or_else(|| panic!("missing executor stats for {provider_id}"));
    let mut counts = Counts::default();
    for instance in [
        &provider.bootstrap,
        &provider.coordinator,
        &provider.legacy,
        &provider.retired_accounts,
    ] {
        add_instance_counts(&mut counts, instance);
    }
    for instance in provider.accounts.values() {
        add_instance_counts(&mut counts, instance);
    }
    counts
}

fn error_snapshot(snapshot: &CachedPluginSnapshot) -> bool {
    snapshot
        .lines
        .iter()
        .any(|line| matches!(line, MetricLine::Badge { label, .. } if label == "Error"))
}

async fn provider_event(events: &mut mpsc::UnboundedReceiver<ProviderWatchEvent>) -> Vec<String> {
    match tokio::time::timeout(TEST_TIMEOUT, events.recv())
        .await
        .expect("provider watch event was not emitted")
        .expect("provider event channel closed")
    {
        ProviderWatchEvent::ProvidersChanged(provider_ids) => provider_ids,
    }
}

#[tokio::test]
async fn daemon_refresh_reconciles_persistent_monitor_dependencies_and_empty_discovery() {
    let case = "daemon_refresh_reconciles_persistent_monitor_dependencies_and_empty_discovery";
    let Some(paths) = hermetic::enter(case) else {
        return;
    };

    let init_candidate = paths.root.join("init-candidate.json");
    let discovery_one = paths.root.join("discovery-one.json");
    let discovery_two = paths.root.join("discovery-two.json");
    let discovery_three = paths.root.join("discovery-three.json");
    let account_only = paths.root.join("account-only.json");
    let shared = paths.root.join("shared-account.json");

    let settings = Arc::new(Mutex::new(HashMap::from([(
        "monitor".to_string(),
        FixtureSettings {
            descriptors: vec![
                descriptor("account-a", "subject-a"),
                descriptor("account-b", "subject-b"),
            ],
            discovery_path: Some(discovery_one.clone()),
            probe_paths: HashMap::from([
                (
                    "account-a".to_string(),
                    vec![account_only.clone(), shared.clone()],
                ),
                ("account-b".to_string(), vec![shared.clone()]),
            ]),
        },
    )])));
    let executor = sandbox_executor(&paths, Some(fixture_hook(Arc::clone(&settings))));
    let (actor_tx, _events, actor_task) =
        restart_watcher::spawn_provider_watch_actor().expect("start real provider watch actor");
    let mut bridge = monitor_bridge(Some(actor_tx));
    let state = DaemonState::new(
        vec![plugin(
            "monitor",
            discovery_plugin_script("monitor", &init_candidate),
        )],
        executor.clone(),
        Some(bridge.command_tx.clone()),
    );

    let first_outputs = state.refresh(None).await.expect("first refresh");
    assert_eq!(first_outputs.len(), 2);
    let first_files = next_replacement(&mut bridge.records_rx, "monitor").await;
    let first_paths = subscription_map(&first_files);
    assert_eq!(first_paths.len(), 4);
    assert_eq!(first_paths.get(&init_candidate), Some(&false));
    assert_eq!(first_paths.get(&discovery_one), Some(&false));
    assert_eq!(first_paths.get(&account_only), Some(&false));
    assert_eq!(first_paths.get(&shared), Some(&false));
    let first_counts = executor_counts(&executor, "monitor").await;
    assert_eq!(first_counts.runtime_creations, 3);
    assert_eq!(first_counts.successful_initializations, 3);
    assert_eq!(first_counts.probe_calls, 2);

    fs::write(&init_candidate, "present for next round").expect("create init candidate");
    {
        let mut registry = settings.lock().expect("fixture settings lock");
        registry.insert(
            "monitor".to_string(),
            FixtureSettings {
                descriptors: vec![descriptor("account-b", "subject-b")],
                discovery_path: Some(discovery_two.clone()),
                probe_paths: HashMap::from([("account-b".to_string(), vec![shared.clone()])]),
            },
        );
    }
    let second_outputs = state.refresh(None).await.expect("second refresh");
    assert_eq!(second_outputs.len(), 1);
    assert_eq!(second_outputs[0].account.id, "account-b");
    let second_files = next_replacement(&mut bridge.records_rx, "monitor").await;
    let second_paths = subscription_map(&second_files);
    assert_eq!(second_paths.len(), 3);
    assert_eq!(second_paths.get(&init_candidate), Some(&true));
    assert_eq!(second_paths.get(&discovery_two), Some(&false));
    assert_eq!(second_paths.get(&shared), Some(&false));
    assert!(!second_paths.contains_key(&discovery_one));
    assert!(!second_paths.contains_key(&account_only));
    let second_counts = executor_counts(&executor, "monitor").await;
    assert_eq!(
        second_counts.runtime_creations,
        first_counts.runtime_creations
    );
    assert_eq!(second_counts.successful_initializations, 3);
    assert_eq!(second_counts.probe_calls, 3);
    assert_eq!(second_counts.runtime_retirements, 1);

    fs::remove_file(&init_candidate).expect("remove init candidate");
    {
        let mut registry = settings.lock().expect("fixture settings lock");
        registry.insert(
            "monitor".to_string(),
            FixtureSettings {
                descriptors: Vec::new(),
                discovery_path: Some(discovery_three.clone()),
                ..FixtureSettings::default()
            },
        );
    }
    let third_outputs = state.refresh(None).await.expect("empty discovery refresh");
    assert!(third_outputs.is_empty());
    let third_files = next_replacement(&mut bridge.records_rx, "monitor").await;
    let third_paths = subscription_map(&third_files);
    assert_eq!(third_paths.len(), 2);
    assert_eq!(third_paths.get(&init_candidate), Some(&false));
    assert_eq!(third_paths.get(&discovery_three), Some(&false));
    assert!(!third_paths.contains_key(&discovery_two));
    assert!(!third_paths.contains_key(&account_only));
    assert!(!third_paths.contains_key(&shared));
    let third_counts = executor_counts(&executor, "monitor").await;
    assert_eq!(
        third_counts.runtime_creations,
        first_counts.runtime_creations
    );
    assert_eq!(third_counts.successful_initializations, 3);
    assert_eq!(third_counts.probe_calls, 3);
    assert_eq!(third_counts.runtime_retirements, 2);

    bridge.task.abort();
    actor_task.abort();
    let _ = actor_task.await;
}

#[tokio::test]
async fn real_file_changes_target_only_the_subscribed_provider() {
    let case = "real_file_changes_target_only_the_subscribed_provider";
    let Some(paths) = hermetic::enter(case) else {
        return;
    };

    let watched_path = paths.root.join("watched-auth.json");
    let (actor_tx, mut events, actor_task) =
        restart_watcher::spawn_provider_watch_actor().expect("start real provider watch actor");
    let mut bridge = monitor_bridge(Some(actor_tx));
    let watched_plugin = plugin(
        "watched",
        legacy_plugin_script(None, std::slice::from_ref(&watched_path), false, false),
    );
    let other_plugin = plugin("other", legacy_plugin_script(None, &[], false, false));
    let executor = sandbox_executor(&paths, None);
    let state = DaemonState::new(
        vec![watched_plugin, other_plugin],
        executor.clone(),
        Some(bridge.command_tx.clone()),
    );

    let initial = state
        .refresh(None)
        .await
        .expect("initial all-provider refresh");
    assert_eq!(initial.len(), 2);
    let initial_watched = next_replacement(&mut bridge.records_rx, "watched").await;
    assert_eq!(initial_watched.len(), 1);
    assert_eq!(initial_watched[0].path, watched_path);
    assert!(!initial_watched[0].existed_at_declaration);
    let initial_other = next_replacement(&mut bridge.records_rx, "other").await;
    assert!(initial_other.is_empty());
    let baseline_watched = executor_counts(&executor, "watched").await;
    let baseline_other = executor_counts(&executor, "other").await;
    assert_eq!(baseline_watched.probe_calls, 1);
    assert_eq!(baseline_other.probe_calls, 1);

    let mut expected_watched_probes = baseline_watched.probe_calls;
    for (operation, expected_existence) in [("create", true), ("delete", false), ("recreate", true)]
    {
        match operation {
            "create" | "recreate" => {
                fs::write(&watched_path, operation).expect("create watched file");
            }
            "delete" => fs::remove_file(&watched_path).expect("delete watched file"),
            _ => unreachable!(),
        }

        let provider_ids = provider_event(&mut events).await;
        assert_eq!(provider_ids, vec!["watched"]);
        let refreshed = state
            .refresh(Some(provider_ids.clone()))
            .await
            .expect("targeted provider refresh");
        assert_eq!(refreshed.len(), 1);
        assert_eq!(refreshed[0].provider_id, "watched");
        let files = next_replacement(&mut bridge.records_rx, "watched").await;
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].existed_at_declaration, expected_existence);

        expected_watched_probes += 1;
        let current_watched = executor_counts(&executor, "watched").await;
        let current_other = executor_counts(&executor, "other").await;
        assert_eq!(current_watched.probe_calls, expected_watched_probes);
        assert_eq!(current_other.probe_calls, baseline_other.probe_calls);
    }

    bridge.task.abort();
    actor_task.abort();
    let _ = actor_task.await;
}

#[tokio::test]
async fn declaration_install_race_emits_targeted_refresh_and_resamples_metadata() {
    let case = "declaration_install_race_emits_targeted_refresh_and_resamples_metadata";
    let Some(paths) = hermetic::enter(case) else {
        return;
    };

    let raced_path = paths.root.join("declared-before-install.json");
    let (actor_tx, mut events, actor_task) =
        restart_watcher::spawn_provider_watch_actor().expect("start real provider watch actor");
    let mut bridge = monitor_bridge(Some(actor_tx));
    let settings = Arc::new(Mutex::new(HashMap::new()));
    let executor = sandbox_executor(&paths, Some(fixture_hook(settings)));
    let state = DaemonState::new(
        vec![plugin(
            "race",
            legacy_plugin_script(None, std::slice::from_ref(&raced_path), true, false),
        )],
        executor.clone(),
        Some(bridge.command_tx.clone()),
    );

    let first = state.refresh(None).await.expect("first race refresh");
    assert_eq!(first.len(), 1);
    let first_files = next_replacement(&mut bridge.records_rx, "race").await;
    assert_eq!(first_files.len(), 1);
    let first_paths = subscription_map(&first_files);
    assert_eq!(first_paths.get(&raced_path), Some(&false));
    assert!(
        raced_path.exists(),
        "fixture creates file after declaration"
    );

    let provider_ids = provider_event(&mut events).await;
    assert_eq!(provider_ids, vec!["race"]);
    let second = state
        .refresh(Some(provider_ids.clone()))
        .await
        .expect("targeted race refresh");
    assert_eq!(second.len(), 1);
    assert_eq!(second[0].provider_id, "race");
    let second_files = next_replacement(&mut bridge.records_rx, "race").await;
    let second_paths = subscription_map(&second_files);
    assert_eq!(second_paths.get(&raced_path), Some(&true));
    assert_eq!(executor_counts(&executor, "race").await.probe_calls, 2);

    bridge.task.abort();
    actor_task.abort();
    let _ = actor_task.await;
}

#[tokio::test]
async fn monitor_subscriptions_survive_plugin_errors_and_unavailable_actor() {
    let case = "monitor_subscriptions_survive_plugin_errors_and_unavailable_actor";
    let Some(paths) = hermetic::enter(case) else {
        return;
    };

    let init_error_path = paths.root.join("init-error-dependency.json");
    let probe_init_path = paths.root.join("probe-init-dependency.json");
    let probe_dynamic_path = paths.root.join("probe-partial-dependency.json");
    let init_error_plugin = plugin(
        "init-error",
        format!(
            r#"
            globalThis.__openusage_ctx.host.fs.subscribeFile({});
            throw new Error("fixture initialization failure");
            "#,
            serde_json::to_string(&path_text(&init_error_path)).expect("serialize init error path")
        ),
    );
    let probe_error_plugin = plugin(
        "probe-error",
        legacy_plugin_script(
            Some(&probe_init_path),
            std::slice::from_ref(&probe_dynamic_path),
            false,
            true,
        ),
    );
    let executor = sandbox_executor(&paths, None);
    let mut bridge = monitor_bridge(None);
    let state = DaemonState::new(
        vec![init_error_plugin, probe_error_plugin],
        executor.clone(),
        Some(bridge.command_tx.clone()),
    );

    let outputs = state
        .refresh(None)
        .await
        .expect("error-path refresh publishes");
    assert_eq!(outputs.len(), 2);
    assert!(outputs.iter().all(error_snapshot));
    assert!(state.cached_one("init-error").await.is_some());
    assert!(state.cached_one("probe-error").await.is_some());
    let replacements =
        next_replacements(&mut bridge.records_rx, &["init-error", "probe-error"]).await;
    let init_files = subscription_map(
        replacements
            .get("init-error")
            .expect("init-error replacement"),
    );
    assert_eq!(init_files.len(), 1);
    assert_eq!(init_files.get(&init_error_path), Some(&false));
    let probe_files = subscription_map(
        replacements
            .get("probe-error")
            .expect("probe-error replacement"),
    );
    assert_eq!(probe_files.len(), 2);
    assert_eq!(probe_files.get(&probe_init_path), Some(&false));
    assert_eq!(probe_files.get(&probe_dynamic_path), Some(&false));
    assert_eq!(
        executor_counts(&executor, "init-error")
            .await
            .initialization_failures,
        1
    );
    assert_eq!(
        executor_counts(&executor, "probe-error").await.probe_calls,
        1
    );
    let repeated = state
        .refresh(None)
        .await
        .expect("repeated error-path refresh");
    assert_eq!(repeated.len(), 2);
    assert!(repeated.iter().all(error_snapshot));
    let replacements =
        next_replacements(&mut bridge.records_rx, &["init-error", "probe-error"]).await;
    for files in replacements.values() {
        assert_eq!(
            files.len(),
            subscription_map(files).len(),
            "duplicate subscription after reinitialization"
        );
    }
    assert_eq!(
        executor_counts(&executor, "probe-error").await.probe_calls,
        2
    );
    bridge.task.abort();

    let unavailable_plugin = plugin("unavailable", legacy_plugin_script(None, &[], false, false));
    let unavailable_parts = restart_watcher::try_start_provider_monitor(|| {
        Err(anyhow!("fixture actor startup failure"))
    });
    assert!(unavailable_parts.cmd_tx.is_none());
    assert!(unavailable_parts.event_rx.is_none());
    assert!(unavailable_parts.handle.is_none());
    let unavailable_executor = sandbox_executor(&paths, None);
    let unavailable_state = DaemonState::new(
        vec![unavailable_plugin],
        unavailable_executor.clone(),
        unavailable_parts.cmd_tx,
    );
    let unavailable_outputs = unavailable_state
        .refresh(None)
        .await
        .expect("refresh without started actor");
    assert_eq!(unavailable_outputs.len(), 1);
    assert!(unavailable_state.cached_one("unavailable").await.is_some());
    assert_eq!(
        executor_counts(&unavailable_executor, "unavailable")
            .await
            .probe_calls,
        1
    );

    let disconnected_plugin = plugin(
        "disconnected",
        legacy_plugin_script(None, &[], false, false),
    );
    let (disconnected_tx, disconnected_rx) = mpsc::unbounded_channel();
    drop(disconnected_rx);
    let disconnected_executor = sandbox_executor(&paths, None);
    let disconnected_state = DaemonState::new(
        vec![disconnected_plugin],
        disconnected_executor.clone(),
        Some(disconnected_tx),
    );
    let disconnected_outputs = disconnected_state
        .refresh(None)
        .await
        .expect("refresh with disconnected actor channel");
    assert_eq!(disconnected_outputs.len(), 1);
    assert!(
        disconnected_state
            .cached_one("disconnected")
            .await
            .is_some()
    );
    assert_eq!(
        executor_counts(&disconnected_executor, "disconnected")
            .await
            .probe_calls,
        1
    );
}

fn runtime_config(paths: &HermeticPaths, port: u16, plugin_id: &str) -> RuntimeConfig {
    RuntimeConfig {
        app_version: "monitoring-test".to_string(),
        host: "127.0.0.1".to_string(),
        port,
        service_mode: "standalone".to_string(),
        existing_instance_policy: "error".to_string(),
        plugins_dir: Some(paths.root.clone()),
        enabled_plugins: vec![plugin_id.to_string()],
        enabled_auth_sources: Default::default(),
        available_plugins: AvailablePlugins {
            active: vec![plugin_id.to_string()],
            inactive: Vec::new(),
        },
        app_data_dir: Some(paths.app_data.clone()),
        plugin_overrides_dir: Some(paths.overrides.clone()),
        refresh_interval_secs: 180,
        aggressive_refresh_interval_secs: 10,
        log_level: "error".to_string(),
    }
}

#[tokio::test]
async fn http_cached_reads_skip_probes_and_explicit_refresh_reuses_runtime() {
    let case = "http_cached_reads_skip_probes_and_explicit_refresh_reuses_runtime";
    let Some(paths) = hermetic::enter(case) else {
        return;
    };

    let plugin_id = "http-counter";
    let executor = sandbox_executor(&paths, None);
    let daemon = Arc::new(DaemonState::new(
        vec![plugin(
            plugin_id,
            legacy_plugin_script(None, &[], false, false),
        )],
        executor.clone(),
        None,
    ));
    let initial = daemon.refresh(None).await.expect("initial HTTP cache fill");
    assert_eq!(initial.len(), 1);
    assert_eq!(initial[0].plan.as_deref(), Some("1"));
    let baseline = executor_counts(&executor, plugin_id).await;
    assert_eq!(baseline.probe_calls, 1);
    assert_eq!(baseline.runtime_creations, 1);

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback listener");
    let address = listener.local_addr().expect("local listener address");
    let app = http_api::router(ApiState {
        daemon: Arc::clone(&daemon),
        app_version: "monitoring-test".to_string(),
        config: runtime_config(&paths, address.port(), plugin_id),
        lifecycle_tx: None,
    });
    let (stop_tx, stop_rx) = oneshot::channel();
    let server = tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async {
            let _ = stop_rx.await;
        })
        .await
        .expect("HTTP server");
    });
    let base = format!("http://{address}");
    let client = reqwest::Client::new();

    let collection: Value = client
        .get(format!("{base}/v1/usage"))
        .send()
        .await
        .expect("cached collection response")
        .error_for_status()
        .expect("cached collection status")
        .json()
        .await
        .expect("cached collection JSON");
    assert_eq!(collection[0]["plan"], "1");

    let single: Value = client
        .get(format!("{base}/v1/usage/{plugin_id}"))
        .send()
        .await
        .expect("cached single-provider response")
        .error_for_status()
        .expect("cached single-provider status")
        .json()
        .await
        .expect("cached single-provider JSON");
    assert_eq!(single["plan"], "1");
    let after_cached_reads = executor_counts(&executor, plugin_id).await;
    assert_eq!(after_cached_reads.probe_calls, baseline.probe_calls);
    assert_eq!(
        after_cached_reads.runtime_creations,
        baseline.runtime_creations
    );

    let refreshed: Value = client
        .get(format!("{base}/v1/usage?refresh=true"))
        .send()
        .await
        .expect("explicit refresh response")
        .error_for_status()
        .expect("explicit refresh status")
        .json()
        .await
        .expect("explicit refresh JSON");
    assert_eq!(refreshed[0]["plan"], "2");
    assert_eq!(refreshed[0]["lines"][0]["value"], "2");
    let after_refresh = executor_counts(&executor, plugin_id).await;
    assert_eq!(after_refresh.probe_calls, baseline.probe_calls + 1);
    assert_eq!(after_refresh.runtime_creations, baseline.runtime_creations);
    assert_eq!(after_refresh.successful_initializations, 1);

    let _ = stop_tx.send(());
    tokio::time::timeout(TEST_TIMEOUT, server)
        .await
        .expect("HTTP server shutdown")
        .expect("HTTP server task");
}

#[tokio::test]
async fn initialization_declaration_races_keep_the_first_sample_for_bootstrap_and_accounts() {
    let case = "initialization_declaration_races_keep_the_first_sample_for_bootstrap_and_accounts";
    let Some(paths) = hermetic::enter(case) else {
        return;
    };

    for discovery in [true, false] {
        let provider_id = if discovery {
            "init-discovery-race"
        } else {
            "init-legacy-race"
        };
        let initialized = Arc::new(Mutex::new(Vec::new()));
        let creations = Arc::new(AtomicUsize::new(0));
        let before_plugin: BeforePluginHook = {
            let root = paths.root.clone();
            let creations = Arc::clone(&creations);
            Arc::new(move |ctx| {
                let instance = creations.fetch_add(1, Ordering::SeqCst);
                let path = root.join(format!("{provider_id}-{instance}.json"));
                ctx.globals()
                    .set("__monitor_initialization_path", path_text(&path))
                    .map_err(|error| error.to_string())
            })
        };
        let after_invocation: AfterInvocationHook = {
            let initialized = Arc::clone(&initialized);
            Arc::new(move |ctx, observation| {
                if observation.stage == InvocationStage::Initialization {
                    let path: String = ctx
                        .globals()
                        .get("__monitor_initialization_path")
                        .map_err(|error| error.to_string())?;
                    let path = PathBuf::from(path);
                    if !discovery || observation.role == InstanceRole::Account {
                        fs::write(&path, "created after initialization declaration")
                            .map_err(|error| error.to_string())?;
                    }
                    initialized.lock().unwrap().push((observation.role, path));
                }
                Ok(())
            })
        };
        let sandbox = SandboxExecutorOptions::new(paths.root.clone())
            .with_before_plugin(before_plugin)
            .with_after_invocation(after_invocation);
        let executor = PluginExecutor::spawn(
            PluginExecutorConfig::new(paths.app_data.clone(), "monitoring-test")
                .with_sandbox(sandbox),
        )
        .expect("initialization race executor");
        let (actor_tx, mut events, actor_task) =
            restart_watcher::spawn_provider_watch_actor().expect("start real provider watch actor");
        let mut bridge = monitor_bridge(Some(actor_tx));
        let discover = if discovery {
            "discoverAccounts() { return [{ id: 'account-a', origin: 'native' }]; },"
        } else {
            ""
        };
        let source = format!(
            r#"
            globalThis.__openusage_ctx.host.fs.subscribeFile(__monitor_initialization_path);
            globalThis.__monitorModuleProbeCount = 0;
            globalThis.__openusage_plugin = {{
                {discover}
                probe() {{
                    __monitorModuleProbeCount++;
                    return {{ plan: String(__monitorModuleProbeCount),
                        lines: [{{ type: 'text', label: 'Probe', value: String(__monitorModuleProbeCount) }}] }};
                }}
            }};
        "#
        );
        let daemon = DaemonState::new(
            vec![plugin(provider_id, source)],
            executor.clone(),
            Some(bridge.command_tx.clone()),
        );
        let first = daemon
            .refresh(None)
            .await
            .expect("first initialization race refresh");
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].plan.as_deref(), Some("1"));
        let first_files = next_replacement(&mut bridge.records_rx, provider_id).await;
        let expected_instances = if discovery { 2 } else { 1 };
        assert_eq!(first_files.len(), expected_instances);
        {
            let initialized = initialized.lock().unwrap();
            assert_eq!(initialized.len(), expected_instances);
            assert_eq!(initialized[0].0, InstanceRole::Bootstrap);
            if discovery {
                assert_eq!(initialized[1].0, InstanceRole::Account);
                assert_ne!(initialized[0].1, initialized[1].1);
            }
            let first_paths = subscription_map(&first_files);
            for (role, path) in initialized.iter() {
                assert_eq!(path.exists(), !discovery || *role == InstanceRole::Account);
                assert_eq!(
                    first_paths.get(path),
                    Some(&false),
                    "{provider_id}: lost initial declaration"
                );
            }
        }
        let provider_ids = provider_event(&mut events).await;
        assert_eq!(provider_ids, vec![provider_id]);
        let second = daemon
            .refresh(Some(provider_ids))
            .await
            .expect("race recovery refresh");
        assert_eq!(second[0].plan.as_deref(), Some("2"));
        let second_files = next_replacement(&mut bridge.records_rx, provider_id).await;
        assert_eq!(second_files.len(), expected_instances);
        assert!(
            second_files
                .iter()
                .all(|file| file.existed_at_declaration == file.path.exists())
        );
        assert_eq!(creations.load(Ordering::SeqCst), expected_instances);
        let counts = executor_counts(&executor, provider_id).await;
        assert_eq!(counts.runtime_creations as usize, expected_instances);
        assert_eq!(counts.probe_calls, 2);
        executor
            .close()
            .await
            .expect("close initialization race executor");
        bridge.task.abort();
        actor_task.abort();
        let _ = actor_task.await;
    }
}

#[tokio::test]
async fn coordinator_failure_publishes_only_its_dependencies_until_recovery() {
    let case = "coordinator_failure_publishes_only_its_dependencies_until_recovery";
    let Some(paths) = hermetic::enter(case) else {
        return;
    };
    let init_path = paths.root.join("dormant-init.json");
    let discovery_path = paths.root.join("dormant-discovery.json");
    let account_path = paths.root.join("dormant-account.json");
    let should_fail = Arc::new(AtomicBool::new(false));
    let before_plugin: BeforePluginHook = {
        let should_fail = Arc::clone(&should_fail);
        Arc::new(move |ctx| {
            let should_fail = Arc::clone(&should_fail);
            let read = Function::new(ctx.clone(), move || should_fail.load(Ordering::SeqCst))
                .map_err(|error| error.to_string())?;
            ctx.globals()
                .set("__monitor_should_fail", read)
                .map_err(|error| error.to_string())
        })
    };
    let executor = sandbox_executor(&paths, Some(before_plugin));
    let (actor_tx, _events, actor_task) =
        restart_watcher::spawn_provider_watch_actor().expect("start provider watch actor");
    let mut bridge = monitor_bridge(Some(actor_tx));
    let source = format!(
        r#"
        __openusage_ctx.host.fs.subscribeFile({});
        var probeCalls = 0;
        globalThis.__openusage_plugin = {{
            discoverAccounts(ctx) {{
                ctx.host.fs.subscribeFile({});
                if (__monitor_should_fail()) throw new Error('fixture discovery failed');
                return [{{id:'account-a', origin:'native'}}];
            }},
            probe(ctx) {{
                ctx.host.fs.subscribeFile({});
                return {{plan:String(++probeCalls), lines:[{{type:'text',label:'Probe',value:String(probeCalls)}}]}};
            }}
        }};
    "#,
        serde_json::to_string(&path_text(&init_path)).unwrap(),
        serde_json::to_string(&path_text(&discovery_path)).unwrap(),
        serde_json::to_string(&path_text(&account_path)).unwrap()
    );
    let daemon = DaemonState::new(
        vec![plugin("dormant", source)],
        executor.clone(),
        Some(bridge.command_tx.clone()),
    );
    for (round, failed) in [false, true, false].into_iter().enumerate() {
        should_fail.store(failed, Ordering::SeqCst);
        let outputs = daemon.refresh(None).await.expect("dormant-account refresh");
        assert_eq!(outputs.len(), 1);
        assert_eq!(error_snapshot(&outputs[0]), failed);
        if !failed {
            assert_eq!(
                outputs[0].plan.as_deref(),
                Some(if round == 0 { "1" } else { "2" })
            );
        }
        let files = next_replacement(&mut bridge.records_rx, "dormant").await;
        let subscriptions = subscription_map(&files);
        assert_eq!(files.len(), subscriptions.len());
        assert_eq!(subscriptions.get(&init_path), Some(&false));
        assert_eq!(subscriptions.get(&discovery_path), Some(&false));
        assert_eq!(subscriptions.contains_key(&account_path), !failed);
        assert_eq!(files.len(), if failed { 2 } else { 3 });
        let counts = executor_counts(&executor, "dormant").await;
        assert_eq!(counts.probe_calls, if round == 2 { 2 } else { 1 });
        assert_eq!(counts.runtime_creations, if round == 2 { 3 } else { 2 });
        assert_eq!(counts.runtime_retirements, u64::from(round != 0));
    }
    executor
        .close()
        .await
        .expect("close dormant-account executor");
    bridge.task.abort();
    actor_task.abort();
    let _ = actor_task.await;
}

#[tokio::test]
async fn legacy_reinitialization_replaces_retired_initialization_paths() {
    let case = "legacy_reinitialization_replaces_retired_initialization_paths";
    let Some(paths) = hermetic::enter(case) else {
        return;
    };
    let old_path = paths.root.join("old-initialization.json");
    let new_path = paths.root.join("new-initialization.json");
    let selected = Arc::new(Mutex::new(path_text(&old_path)));
    let hook: BeforePluginHook = {
        let selected = Arc::clone(&selected);
        Arc::new(move |ctx| {
            let selected = Arc::clone(&selected);
            let read = Function::new(ctx.clone(), move || selected.lock().unwrap().clone())
                .map_err(|error| error.to_string())?;
            ctx.globals()
                .set("__initialization_path", read)
                .map_err(|error| error.to_string())
        })
    };
    let executor = sandbox_executor(&paths, Some(hook));
    let mut bridge = monitor_bridge(None);
    let source = format!(
        r#"
        var path = __initialization_path();
        __openusage_ctx.host.fs.subscribeFile(path);
        globalThis.__openusage_plugin = {{probe:function() {{
            if (path === {}) throw new Error('retire old instance');
            return {{lines:[{{type:'text',label:'State',value:'recovered'}}]}};
        }}}};
    "#,
        serde_json::to_string(&path_text(&old_path)).unwrap()
    );
    let state = DaemonState::new(
        vec![plugin("legacy-reinit", source)],
        executor.clone(),
        Some(bridge.command_tx.clone()),
    );
    assert!(error_snapshot(&state.refresh(None).await.unwrap()[0]));
    let first = next_replacement(&mut bridge.records_rx, "legacy-reinit").await;
    assert_eq!(subscription_map(&first), HashMap::from([(old_path, false)]));
    *selected.lock().unwrap() = path_text(&new_path);
    assert!(!error_snapshot(&state.refresh(None).await.unwrap()[0]));
    let recovered = next_replacement(&mut bridge.records_rx, "legacy-reinit").await;
    assert_eq!(
        subscription_map(&recovered),
        HashMap::from([(new_path, false)])
    );
    let counts = executor_counts(&executor, "legacy-reinit").await;
    assert_eq!(counts.runtime_creations, 2);
    assert_eq!(counts.runtime_retirements, 1);
    bridge.task.abort();
    executor.close().await.unwrap();
}

#[derive(Clone)]
struct ProbeBarrier {
    armed: Arc<AtomicBool>,
    completed: Arc<AtomicUsize>,
    entered: Arc<Mutex<Option<oneshot::Sender<()>>>>,
    released: Arc<(Mutex<bool>, std::sync::Condvar)>,
}

struct ReleaseProbeOnDrop(Arc<(Mutex<bool>, std::sync::Condvar)>);

impl Drop for ReleaseProbeOnDrop {
    fn drop(&mut self) {
        let (lock, condition) = &*self.0;
        *lock.lock().unwrap() = true;
        condition.notify_all();
    }
}

impl ProbeBarrier {
    fn new() -> (Self, oneshot::Receiver<()>, ReleaseProbeOnDrop) {
        let (entered, observed) = oneshot::channel();
        let released = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
        (
            Self {
                armed: Arc::new(AtomicBool::new(false)),
                completed: Arc::new(AtomicUsize::new(0)),
                entered: Arc::new(Mutex::new(Some(entered))),
                released: released.clone(),
            },
            observed,
            ReleaseProbeOnDrop(released),
        )
    }

    fn hook(&self) -> BeforePluginHook {
        let barrier = self.clone();
        Arc::new(move |ctx| {
            let barrier = barrier.clone();
            let callback = Function::new(ctx.clone(), move || {
                if barrier.armed.load(Ordering::SeqCst) {
                    if let Some(entered) = barrier.entered.lock().unwrap().take() {
                        let _ = entered.send(());
                    }
                    let (lock, condition) = &*barrier.released;
                    let mut released = lock.lock().unwrap();
                    while !*released {
                        released = condition.wait(released).unwrap();
                    }
                }
                barrier.completed.fetch_add(1, Ordering::SeqCst);
            })
            .map_err(|error| error.to_string())?;
            ctx.globals()
                .set("__fixture_probe_barrier", callback)
                .map_err(|error| error.to_string())
        })
    }

    fn release(&self) {
        let (lock, condition) = &*self.released;
        *lock.lock().unwrap() = true;
        condition.notify_all();
    }
}

async fn cancelled_refresh_case(case: &str, check_serialization: bool) {
    let Some(paths) = hermetic::enter(case) else {
        return;
    };
    let watched = paths.root.join("after-cancel");
    fs::write(&watched, "fixture").unwrap();
    let (barrier, entered, _release_on_drop) = ProbeBarrier::new();
    let executor = sandbox_executor(&paths, Some(barrier.hook()));
    let mut monitor = monitor_bridge(None);
    let provider_id = "cancelled-refresh";
    let fixture_plugin = plugin(
        provider_id,
        format!(
            r#"let count = 0;
            globalThis.__openusage_plugin = {{
                probe(ctx) {{
                    count++;
                    __fixture_probe_barrier();
                    ctx.host.fs.subscribeFile({watched});
                    return {{lines:[{{type:"text",label:"Count",value:String(count)}}]}};
                }}
            }};"#,
            watched = json!(watched.to_string_lossy()),
        ),
    );
    let daemon = Arc::new(DaemonState::new(
        vec![fixture_plugin],
        executor.clone(),
        Some(monitor.command_tx.clone()),
    ));
    let initial = daemon.refresh(None).await.unwrap();
    assert!(matches!(&initial[0].lines[0], MetricLine::Text { value, .. } if value == "1"));
    next_replacement(&mut monitor.records_rx, provider_id).await;

    barrier.armed.store(true, Ordering::SeqCst);
    let caller_daemon = daemon.clone();
    let caller = tokio::spawn(async move { caller_daemon.refresh(None).await });
    tokio::time::timeout(TEST_TIMEOUT, entered)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(next_record(&mut monitor.records_rx).await,
        MonitorRecord::Clear(id) if id == provider_id));
    caller.abort();
    assert!(caller.await.unwrap_err().is_cancelled());

    if check_serialization {
        use std::{future::Future, task::Poll};
        let mut waiting = Box::pin(daemon.refresh(Some(Vec::new())));
        // Poll a real waiter before canceling it; first-poll Pending alone does
        // not prove lock retention when refresh can spawn a child task.
        std::future::poll_fn(|context| {
            let _ = waiting.as_mut().poll(context);
            Poll::Ready(())
        })
        .await;
        drop(waiting);
    }

    barrier.release();
    let stats = executor.stats().await.unwrap();
    assert_eq!(stats.providers[provider_id].legacy.probe_calls, 2);
    assert_eq!(barrier.completed.load(Ordering::SeqCst), 2);

    // An empty selection crosses refresh serialization without executing another probe.
    assert!(daemon.refresh(Some(Vec::new())).await.unwrap().is_empty());
    let cached = daemon.cached_one(provider_id).await.unwrap();
    assert!(
        matches!(&cached.lines[0], MetricLine::Text { value, .. } if value == "2"),
        "completed owner work was not published: {cached:?}"
    );
    match monitor
        .records_rx
        .try_recv()
        .expect("completed refresh did not replace subscriptions")
    {
        MonitorRecord::Replace {
            provider_id: actual,
            files,
        } => {
            assert_eq!(actual, provider_id);
            assert_eq!(subscription_map(&files), HashMap::from([(watched, true)]));
        }
        other => panic!("unexpected command after cancellation: {other:?}"),
    }
    assert!(monitor.records_rx.try_recv().is_err());
    executor.close().await.unwrap();
    monitor.task.abort();
}

#[tokio::test]
async fn cancelled_refresh_publishes_its_completed_probe_and_subscriptions() {
    cancelled_refresh_case(
        "cancelled_refresh_publishes_its_completed_probe_and_subscriptions",
        false,
    )
    .await;
}

#[tokio::test]
async fn cancelled_refresh_keeps_serialization_and_waiters_remain_cancellable() {
    cancelled_refresh_case(
        "cancelled_refresh_keeps_serialization_and_waiters_remain_cancellable",
        true,
    )
    .await;
}

#[tokio::test]
async fn provider_cache_and_subscriptions_publish_before_the_next_provider_finishes() {
    let case = "provider_cache_and_subscriptions_publish_before_the_next_provider_finishes";
    let Some(paths) = hermetic::enter(case) else {
        return;
    };

    let a_dependency = paths.root.join("provider-a-dependency");
    let b_dependency = paths.root.join("provider-b-dependency");
    let (barrier, entered, _release_on_drop) = ProbeBarrier::new();
    let executor = sandbox_executor(&paths, Some(barrier.hook()));
    let mut monitor = monitor_bridge(None);
    let a = plugin(
        "provider-a",
        legacy_plugin_script(None, std::slice::from_ref(&a_dependency), false, false),
    );
    let b = plugin(
        "provider-b",
        format!(
            r#"let count = 0;
            globalThis.__openusage_plugin = {{ probe(ctx) {{
                count++;
                __fixture_probe_barrier();
                ctx.host.fs.subscribeFile({dependency});
                return {{plan:String(count), lines:[{{type:"text",label:"Count",value:String(count)}}]}};
            }} }};"#,
            dependency = json!(path_text(&b_dependency)),
        ),
    );
    let daemon = Arc::new(DaemonState::new(
        vec![a, b],
        executor.clone(),
        Some(monitor.command_tx.clone()),
    ));

    assert_eq!(daemon.refresh(None).await.unwrap().len(), 2);
    let initial = next_replacements(&mut monitor.records_rx, &["provider-a", "provider-b"]).await;
    assert!(!initial["provider-a"][0].existed_at_declaration);
    assert!(!initial["provider-b"][0].existed_at_declaration);
    assert_eq!(
        daemon
            .cached_one("provider-a")
            .await
            .unwrap()
            .plan
            .as_deref(),
        Some("1")
    );
    assert_eq!(
        daemon
            .cached_one("provider-b")
            .await
            .unwrap()
            .plan
            .as_deref(),
        Some("1")
    );

    fs::write(&a_dependency, "created before the next provider round").unwrap();
    barrier.armed.store(true, Ordering::SeqCst);
    let refresh_daemon = Arc::clone(&daemon);
    let refresh = tokio::spawn(async move { refresh_daemon.refresh(None).await });

    match next_record(&mut monitor.records_rx).await {
        MonitorRecord::Clear(provider_id) => assert_eq!(provider_id, "provider-a"),
        other => panic!("expected provider-a ClearProvider, got {other:?}"),
    }
    let a_files = match next_record(&mut monitor.records_rx).await {
        MonitorRecord::Replace { provider_id, files } => {
            assert_eq!(provider_id, "provider-a");
            files
        }
        other => panic!("expected provider-a ReplaceProvider, got {other:?}"),
    };
    assert_eq!(
        subscription_map(&a_files),
        HashMap::from([(a_dependency.clone(), true)])
    );
    match next_record(&mut monitor.records_rx).await {
        MonitorRecord::Clear(provider_id) => assert_eq!(provider_id, "provider-b"),
        other => panic!("expected provider-b ClearProvider, got {other:?}"),
    }
    tokio::time::timeout(TEST_TIMEOUT, entered)
        .await
        .expect("provider-b probe did not enter its barrier")
        .expect("provider-b barrier observer closed");

    assert_eq!(barrier.completed.load(Ordering::SeqCst), 1);
    assert_eq!(
        daemon
            .cached_one("provider-a")
            .await
            .unwrap()
            .plan
            .as_deref(),
        Some("2")
    );
    assert_eq!(
        daemon
            .cached_one("provider-b")
            .await
            .unwrap()
            .plan
            .as_deref(),
        Some("1")
    );
    assert!(
        monitor.records_rx.try_recv().is_err(),
        "provider-b must remain blocked before ReplaceProvider"
    );

    barrier.release();
    let updated = tokio::time::timeout(TEST_TIMEOUT, refresh)
        .await
        .expect("provider round did not finish after releasing provider-b")
        .expect("refresh task panicked")
        .expect("refresh result");
    assert_eq!(updated.len(), 2);
    assert_eq!(updated[0].plan.as_deref(), Some("2"));
    assert_eq!(updated[1].plan.as_deref(), Some("2"));
    let b_files = match next_record(&mut monitor.records_rx).await {
        MonitorRecord::Replace { provider_id, files } => {
            assert_eq!(provider_id, "provider-b");
            files
        }
        other => panic!("expected provider-b ReplaceProvider, got {other:?}"),
    };
    assert_eq!(
        subscription_map(&b_files),
        HashMap::from([(b_dependency, false)])
    );

    executor.close().await.unwrap();
    monitor.task.abort();
}

#[tokio::test]
async fn shutdown_releases_inflight_http_refresh_wait_but_keeps_owned_round_running() {
    let case = "shutdown_releases_inflight_http_refresh_wait_but_keeps_owned_round_running";
    let Some(paths) = hermetic::enter(case) else {
        return;
    };

    let dependency = paths.root.join("blocked-http-refresh-dependency");
    let (barrier, entered, _release_on_drop) = ProbeBarrier::new();
    barrier.armed.store(true, Ordering::SeqCst);
    let executor = sandbox_executor(&paths, Some(barrier.hook()));
    let daemon = Arc::new(DaemonState::new(
        vec![plugin(
            "http-stop",
            format!(
                r#"let count = 0;
                globalThis.__openusage_plugin = {{ probe(ctx) {{
                    count++;
                    __fixture_probe_barrier();
                    ctx.host.fs.subscribeFile({dependency});
                    return {{plan:String(count), lines:[{{type:"text",label:"Count",value:String(count)}}]}};
                }} }};"#,
                dependency = json!(path_text(&dependency)),
            ),
        )],
        executor.clone(),
        None,
    ));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let app = http_api::router(ApiState {
        daemon: Arc::clone(&daemon),
        app_version: "monitoring-test".to_string(),
        config: runtime_config(&paths, address.port(), "http-stop"),
        lifecycle_tx: None,
    });
    let (stop_tx, stop_rx) = oneshot::channel();
    let server = tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async {
            let _ = stop_rx.await;
        })
        .await
        .expect("HTTP server");
    });

    let client = reqwest::Client::new();
    let request = tokio::spawn(async move {
        let response = client
            .get(format!("http://{address}/v1/usage?refresh=true"))
            .send()
            .await
            .expect("shutdown response");
        let status = response.status();
        let body = response.bytes().await.expect("shutdown response body");
        (status, body)
    });
    tokio::time::timeout(TEST_TIMEOUT, entered)
        .await
        .expect("HTTP refresh did not enter the blocked probe")
        .expect("probe barrier observer closed");
    assert_eq!(barrier.completed.load(Ordering::SeqCst), 0);

    daemon.stop_refreshes();
    stop_tx.send(()).expect("request graceful server shutdown");
    let (_status, _body) = tokio::time::timeout(TEST_TIMEOUT, request)
        .await
        .expect("HTTP refresh handler kept waiting for blocked owner work")
        .expect("HTTP request task panicked");
    tokio::time::timeout(TEST_TIMEOUT, server)
        .await
        .expect("graceful HTTP shutdown waited for blocked owner work")
        .expect("HTTP server task panicked");
    assert_eq!(barrier.completed.load(Ordering::SeqCst), 0);

    use std::{future::Future, task::Poll};
    let mut drain = Box::pin(daemon.wait_for_refreshes());
    let remains_active = std::future::poll_fn(|context| match drain.as_mut().poll(context) {
        Poll::Pending => std::task::Poll::Ready(true),
        Poll::Ready(()) => std::task::Poll::Ready(false),
    })
    .await;
    assert!(remains_active, "shutdown dropped the owned refresh round");
    drop(drain);

    barrier.release();
    tokio::time::timeout(TEST_TIMEOUT, daemon.wait_for_refreshes())
        .await
        .expect("owned refresh did not finalize after the probe was released");
    assert_eq!(barrier.completed.load(Ordering::SeqCst), 1);
    assert_eq!(
        daemon
            .cached_one("http-stop")
            .await
            .unwrap()
            .plan
            .as_deref(),
        Some("1")
    );
    executor.close().await.unwrap();
}

#[tokio::test]
async fn shutdown_bounds_accepted_refresh_drain_to_five_seconds() {
    let case = "shutdown_bounds_accepted_refresh_drain_to_five_seconds";
    let Some(paths) = hermetic::enter(case) else {
        return;
    };

    let dependency = paths.root.join("bounded-drain-dependency");
    let (barrier, entered, _release_on_drop) = ProbeBarrier::new();
    barrier.armed.store(true, Ordering::SeqCst);
    let executor = sandbox_executor(&paths, Some(barrier.hook()));
    let daemon = Arc::new(DaemonState::new(
        vec![plugin(
            "bounded-drain",
            format!(
                r#"let count = 0;
                globalThis.__openusage_plugin = {{ probe(ctx) {{
                    count++;
                    __fixture_probe_barrier();
                    ctx.host.fs.subscribeFile({dependency});
                    return {{plan:String(count), lines:[{{type:"text",label:"Count",value:String(count)}}]}};
                }} }};"#,
                dependency = json!(path_text(&dependency)),
            ),
        )],
        executor.clone(),
        None,
    ));

    let refresh_daemon = Arc::clone(&daemon);
    let refresh = tokio::spawn(async move { refresh_daemon.refresh(None).await });
    entered.await.expect("accepted probe entered its barrier");
    daemon.stop_refreshes();
    refresh
        .await
        .expect("refresh waiter task panicked")
        .expect_err("shutdown should release the refresh caller before owner work completes");
    assert_eq!(barrier.completed.load(Ordering::SeqCst), 0);

    use std::{future::Future, task::Poll};
    let mut drain = Box::pin(daemon.drain_refreshes());
    let immediate_result = std::future::poll_fn(|context| match drain.as_mut().poll(context) {
        Poll::Pending => Poll::Ready(None),
        Poll::Ready(result) => Poll::Ready(Some(result)),
    })
    .await;
    assert_eq!(
        immediate_result, None,
        "held owner work must remain in the drain"
    );
    let started = tokio::time::Instant::now();
    let drained = tokio::time::timeout(Duration::from_secs(7), drain)
        .await
        .expect("the accepted-refresh drain exceeded its five-second bound");
    assert!(
        !drained,
        "drain must report the five-second bound was reached"
    );
    assert!(
        started.elapsed() + Duration::from_millis(50) >= Duration::from_secs(5),
        "drain must not abandon accepted work before the five-second deadline"
    );
    assert_eq!(barrier.completed.load(Ordering::SeqCst), 0);

    barrier.release();
    daemon.wait_for_refreshes().await;
    assert_eq!(barrier.completed.load(Ordering::SeqCst), 1);
    assert_eq!(
        daemon
            .cached_one("bounded-drain")
            .await
            .unwrap()
            .plan
            .as_deref(),
        Some("1")
    );
    executor.close().await.unwrap();
}
