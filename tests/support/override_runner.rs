/// Lifecycle contracts use the canonical initialization primitive directly.
/// Provider contracts use the production persistent executor with isolated contexts;
/// only explicitly selected mock external data is shared between instances.
use openusage_cli::config::{AuthSource, DEFAULT_AUTH_SOURCES};
use openusage_cli::plugin_engine::executor::{
    ExecutorStats, InvocationObservation, InvocationStage, PluginExecutor, PluginExecutorConfig,
    SandboxExecutorOptions,
};
use openusage_cli::plugin_engine::manifest::{LoadedPlugin, PluginManifest};
use openusage_cli::plugin_engine::override_lifecycle::{self, JsError, LifecycleStage};
use openusage_cli::plugin_engine::runtime::ProbeResult;
use rquickjs::{Context, Ctx, Runtime};
use serde_json::{Value, json};
use std::cell::Cell;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
};

#[path = "shared_fixture.rs"]
mod shared_fixture;
pub use shared_fixture::SharedFixture;

// ═══════════════════════════════════════════════════════════════════════
// Shared context setup
// ═══════════════════════════════════════════════════════════════════════

/// Create a QuickJS Runtime and full Context. Returns `Err(JsError)` on failure.
fn setup_quickjs_context() -> Result<(Runtime, Context), JsError> {
    let rt = Runtime::new()
        .map_err(|e| JsError::new(LifecycleStage::Runtime, format!("quickjs runtime: {}", e)))?;
    let ctx = Context::full(&rt)
        .map_err(|e| JsError::new(LifecycleStage::Context, format!("quickjs context: {}", e)))?;
    Ok((rt, ctx))
}

// ═══════════════════════════════════════════════════════════════════════
// Shared JS evaluation / result helper
// ═══════════════════════════════════════════════════════════════════════

/// Result of evaluating a JS script: either a JSON-parsed Value, or a
/// typed `JsError` with the exact stage (Execution or ResultDecode).
#[derive(Debug)]
pub enum ScriptResult {
    /// Script returned a valid JSON string.
    Json(Value),
    /// Script execution failed (JS throw/rejection) — carries JsError
    /// with LifecycleStage::Execution and full Error-object details.
    ExecutionError(JsError),
    /// Script returned a non-string value, or a string that is not
    /// valid JSON — carries JsError with LifecycleStage::ResultDecode.
    DecodeError(JsError),
}

/// Evaluate a JS script in the given context and classify the result.
///
/// - JS throw/rejection => `ExecutionError` with shared JsError details.
/// - Successful non-string value => `DecodeError` with value-type diagnostic.
/// - Successful string that is not valid JSON => `DecodeError` with parse error.
/// - Successful string containing valid JSON => `Json(parsed)`.
pub fn eval_and_decode_script(ctx: &Ctx<'_>, script: &str) -> ScriptResult {
    if script.is_empty() {
        return ScriptResult::ExecutionError(JsError::new(
            LifecycleStage::Execution,
            "execution script is empty",
        ));
    }

    match ctx.eval::<rquickjs::Value, _>(script.as_bytes()) {
        Ok(val) => {
            // Resolve Promise if needed (via the shared canonical helper)
            let resolved = match override_lifecycle::resolve_sync_or_promise(
                ctx,
                val,
                LifecycleStage::Execution,
            ) {
                Ok(v) => v,
                Err(js_err) => return ScriptResult::ExecutionError(js_err),
            };

            // Classify the result value
            if let Some(s) = resolved.as_string()
                && let Ok(text) = s.to_string()
            {
                // Returned a string — try JSON decode
                match serde_json::from_str(&text) {
                    Ok(json_val) => ScriptResult::Json(json_val),
                    Err(e) => ScriptResult::DecodeError(JsError::new(
                        LifecycleStage::ResultDecode,
                        format!(
                            "result is not valid JSON: {} (raw: {})",
                            e,
                            &text[..text.len().min(80)]
                        ),
                    )),
                }
            } else {
                // Non-string value — type diagnostic
                let type_name = if resolved.is_number() {
                    "number"
                } else if resolved.is_bool() {
                    "boolean"
                } else if resolved.is_object() {
                    "object"
                } else if resolved.is_null() {
                    "null"
                } else if resolved.is_undefined() {
                    "undefined"
                } else {
                    "unknown"
                };
                ScriptResult::DecodeError(JsError::new(
                    LifecycleStage::ResultDecode,
                    format!(
                        "execution returned non-string value of type '{}'",
                        type_name
                    ),
                ))
            }
        }
        Err(_) => {
            ScriptResult::ExecutionError(JsError::from_caught(LifecycleStage::Execution, ctx))
        }
    }
}

// ═══════════════════════════════════════════════════════════════════════
// Shared before-hook factory
// ═══════════════════════════════════════════════════════════════════════

/// Build a `before_plugin` hook that evaluates harness then setup JS.
/// Each stage reports its own exact failure stage (Harness or Setup).
pub fn make_before_hook<'a>(
    harness: &'a str,
    setup: &'a str,
) -> impl Fn(&Ctx<'_>) -> Result<(), JsError> + 'a {
    move |ctx: &Ctx<'_>| -> Result<(), JsError> {
        if !harness.is_empty() {
            ctx.eval::<(), _>(harness.as_bytes())
                .map_err(|_| JsError::from_caught(LifecycleStage::Harness, ctx))?;
        }
        if !setup.is_empty() {
            ctx.eval::<(), _>(setup.as_bytes())
                .map_err(|_| JsError::from_caught(LifecycleStage::Setup, ctx))?;
        }
        Ok(())
    }
}

// ═══════════════════════════════════════════════════════════════════════
// Lifecycle-contract runner (for tests/override_runner.rs)
// ═══════════════════════════════════════════════════════════════════════

/// Description of a lifecycle contract test.
#[allow(dead_code)]
pub struct LifecycleSpec<'a> {
    pub plugin_id: &'a str,
    pub plugin_source: &'a str,
    pub override_source: Option<&'a str>,
    pub harness: &'a str,
    pub setup: &'a str,
    pub execution: Option<&'a str>,
}

/// Outcome of running a `LifecycleSpec`.
#[derive(Debug)]
#[allow(dead_code)]
pub enum LifecycleOutcome {
    Json(Value),
    Loaded {
        script: String,
        patched_functions: Vec<String>,
    },
    LifecycleError {
        stage: JsError,
        plugin_id: String,
    },
}

/// Run a lifecycle contract test.
///
/// Ordering:
/// 1. before_plugin hook (harness → setup)
/// 2. AST transform
/// 3. Plugin eval
/// 4. Override bootstrap + override eval (if override source present)
/// 5. after_lifecycle hook (execution script, if present)
///
/// In load-only mode (execution = None), step 5 is skipped.
#[allow(dead_code)]
pub fn run_lifecycle_contract(spec: &LifecycleSpec<'_>) -> LifecycleOutcome {
    let (_, ctx) = match setup_quickjs_context() {
        Ok(pair) => pair,
        Err(stage) => {
            return LifecycleOutcome::LifecycleError {
                stage,
                plugin_id: spec.plugin_id.to_string(),
            };
        }
    };

    ctx.with(|ctx| {
        let before_fn = make_before_hook(spec.harness, spec.setup);

        let exec_result: Cell<Option<ScriptResult>> = Cell::new(None);
        let after_fn = |ctx: &Ctx<'_>| -> Result<(), JsError> {
            let Some(exec_js) = spec.execution else {
                return Ok(());
            };
            let result = eval_and_decode_script(ctx, exec_js);
            match result {
                ScriptResult::ExecutionError(err) => {
                    let msg = err.message.clone();
                    exec_result.set(Some(ScriptResult::ExecutionError(JsError::new(
                        LifecycleStage::Execution,
                        msg.clone(),
                    ))));
                    // Return the original JsError (preserves error_name, stack)
                    Err(err)
                }
                _ => {
                    exec_result.set(Some(result));
                    Ok(())
                }
            }
        };

        let lifecycle_result = match override_lifecycle::run_lifecycle(
            &ctx,
            spec.plugin_id,
            spec.plugin_source,
            spec.override_source,
            Some(&before_fn),
            Some(&after_fn),
        ) {
            Ok(r) => r,
            Err(err) => {
                let js_err = match &err {
                    override_lifecycle::OverrideLifecycleError::Transform(e) => e.clone(),
                    override_lifecycle::OverrideLifecycleError::PluginEval(e) => e.clone(),
                    override_lifecycle::OverrideLifecycleError::OverrideApiInject(e) => e.clone(),
                    override_lifecycle::OverrideLifecycleError::OverrideEval(e) => e.clone(),
                    override_lifecycle::OverrideLifecycleError::OverrideManifest(e) => e.clone(),
                    override_lifecycle::OverrideLifecycleError::Hook(e) => e.clone(),
                };
                return LifecycleOutcome::LifecycleError {
                    stage: js_err,
                    plugin_id: spec.plugin_id.to_string(),
                };
            }
        };

        if spec.execution.is_some() {
            match exec_result.into_inner() {
                Some(ScriptResult::Json(val)) => LifecycleOutcome::Json(val),
                Some(ScriptResult::ExecutionError(err)) => LifecycleOutcome::LifecycleError {
                    stage: err,
                    plugin_id: spec.plugin_id.to_string(),
                },
                Some(ScriptResult::DecodeError(err)) => LifecycleOutcome::LifecycleError {
                    stage: err,
                    plugin_id: spec.plugin_id.to_string(),
                },
                None => LifecycleOutcome::LifecycleError {
                    stage: JsError::new(
                        LifecycleStage::Execution,
                        "execution did not produce a result".to_string(),
                    ),
                    plugin_id: spec.plugin_id.to_string(),
                },
            }
        } else {
            LifecycleOutcome::Loaded {
                script: lifecycle_result.script,
                patched_functions: lifecycle_result.patched_functions,
            }
        }
    })
}

// ═══════════════════════════════════════════════════════════════════════
// Provider-probe runner (for codex_override, copilot_override)
// ═══════════════════════════════════════════════════════════════════════

/// Description of a provider probe test.
pub struct ProviderSpec<'a> {
    pub plugin_id: &'a str,
    pub plugin_name: &'a str,
    pub plugin_source: &'a str,
    pub override_source: Option<&'a str>,
    pub harness: &'a str,
    pub setup: &'a str,
    pub shared_fixture: Option<SharedFixture>,
    pub assertion: Option<&'a str>,
}

#[derive(Debug)]
pub struct ProviderAssertion {
    pub instance_id: u64,
    pub invocation: InvocationObservation,
    pub value: Value,
}

#[derive(Debug)]
pub struct ProviderAssertions {
    pub external: Option<Value>,
    pub instances: Vec<ProviderAssertion>,
    pub stats: ExecutorStats,
}

impl ProviderAssertions {
    pub fn probes(&self) -> impl Iterator<Item = &ProviderAssertion> {
        self.instances.iter().filter(|observation| {
            matches!(
                observation.invocation.stage,
                InvocationStage::AccountProbe | InvocationStage::LegacyProbe
            )
        })
    }

    pub fn sole_probe(&self) -> &Value {
        let mut probes = self.probes();
        let probe = probes.next().expect("one probe observation");
        assert!(
            probes.next().is_none(),
            "expected exactly one probe observation"
        );
        &probe.value
    }

    pub fn instances_json(&self) -> Value {
        json!(
            self.instances
                .iter()
                .map(|observation| json!({
                    "instanceId":observation.instance_id,
                    "role":format!("{:?}", observation.invocation.role),
                    "stage":format!("{:?}", observation.invocation.stage),
                    "probeId":observation.invocation.routing_key.as_ref().map(|key| &key.probe_id),
                    "value":observation.value,
                }))
                .collect::<Vec<_>>()
        )
    }
}

/// Outcome of running a `ProviderSpec`.
#[derive(Debug)]
pub enum ProviderOutcome {
    Probe {
        result: ProbeResult,
        assertion: Result<ProviderAssertions, JsError>,
    },
}

/// Run a provider round using the same isolated-session orchestration as the daemon.
pub fn run_provider_probe(spec: &ProviderSpec<'_>) -> ProviderOutcome {
    run_provider_probe_with_auth_sources(spec, DEFAULT_AUTH_SOURCES)
}

/// Run the production probe path with explicit credential-source selection.
pub fn run_provider_probe_with_auth_sources(
    spec: &ProviderSpec<'_>,
    auth_sources: &[AuthSource],
) -> ProviderOutcome {
    let display_name = if spec.plugin_name.is_empty() {
        spec.plugin_id
    } else {
        spec.plugin_name
    };

    let root = tempfile::tempdir().expect("provider sandbox root");
    let harness = spec.harness.to_string();
    let setup = spec.setup.to_string();
    let assertion_script = spec.assertion.map(str::to_string);
    let shared_before = spec.shared_fixture.clone();
    let shared_after = spec.shared_fixture.clone();
    let observations = Arc::new(Mutex::new(Vec::new()));
    let captured = Arc::clone(&observations);
    let next_instance = AtomicU64::new(1);
    let mut sandbox = SandboxExecutorOptions::new(root.path())
        .with_before_plugin(Arc::new(move |ctx| {
            let instance_id = next_instance.fetch_add(1, Ordering::SeqCst);
            ctx.globals()
                .set("__fixture_instance_id", instance_id)
                .map_err(|error| error.to_string())?;
            if shared_before.is_some() {
                ctx.eval::<(), _>(shared_fixture::BRIDGE)
                    .map_err(|error| error.to_string())?;
            }
            make_before_hook(&harness, &setup)(ctx)
                .map_err(|error| format!("{:?}: {}", error.stage, error.message))?;
            if let Some(fixture) = &shared_before {
                if !fixture.is_initialized() {
                    fixture.initialize_from_setup(ctx)?;
                }
                fixture.attach(ctx, instance_id)?;
            }
            Ok(())
        }))
        .with_after_invocation(Arc::new(move |ctx, invocation| {
            let Some(script) = &assertion_script else {
                return Ok(());
            };
            let instance_id = ctx
                .globals()
                .get("__fixture_instance_id")
                .map_err(|error| format!("fixture instance identity missing: {error}"))?;
            let value = if let Some(fixture) = &shared_after {
                fixture
                    .prepare_assertion(ctx)
                    .map_err(|error| JsError::new(LifecycleStage::Execution, error))
            } else {
                Ok(())
            }
            .and_then(|()| match eval_and_decode_script(ctx, script) {
                ScriptResult::Json(value) => Ok(value),
                ScriptResult::ExecutionError(error) | ScriptResult::DecodeError(error) => {
                    Err(error)
                }
            });
            captured
                .lock()
                .unwrap()
                .push(value.map(|value| ProviderAssertion {
                    instance_id,
                    invocation: invocation.clone(),
                    value,
                }));
            Ok(())
        }));
    if let Some(source) = spec.override_source {
        sandbox = sandbox.with_inline_override(spec.plugin_id, source);
    }
    let executor =
        PluginExecutor::spawn(PluginExecutorConfig::new(root.path(), "test").with_sandbox(sandbox))
            .expect("provider executor");
    let plugin = LoadedPlugin {
        manifest: PluginManifest {
            schema_version: 1,
            id: spec.plugin_id.to_string(),
            name: display_name.to_string(),
            version: "0.0.0".to_string(),
            entry: "plugin.js".to_string(),
            icon: "icon.svg".to_string(),
            brand_color: None,
            lines: vec![],
            links: vec![],
        },
        plugin_dir: root.path().into(),
        entry_script: spec.plugin_source.to_string(),
        icon_data_url: "data:image/svg+xml;base64,".to_string(),
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let result = runtime
        .block_on(executor.refresh(plugin, auth_sources.to_vec()))
        .expect("provider executor round");
    let stats = runtime
        .block_on(executor.stats())
        .expect("provider executor statistics");
    runtime
        .block_on(executor.close())
        .expect("provider executor close");
    let instances = std::mem::take(&mut *observations.lock().unwrap())
        .into_iter()
        .collect::<Result<Vec<_>, _>>();
    let assertion = if spec.assertion.is_none() {
        Err(JsError::new(
            LifecycleStage::Execution,
            "no assertion script provided",
        ))
    } else {
        instances.and_then(|instances| {
            let external = spec
                .shared_fixture
                .as_ref()
                .map(SharedFixture::snapshot)
                .transpose()
                .map_err(|error| JsError::new(LifecycleStage::Execution, error))?;
            Ok(ProviderAssertions {
                external,
                instances,
                stats,
            })
        })
    };
    ProviderOutcome::Probe { result, assertion }
}
