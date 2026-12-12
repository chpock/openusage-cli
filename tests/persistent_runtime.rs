use openusage_cli::plugin_engine::manifest::{LoadedPlugin, PluginManifest};
use openusage_cli::plugin_engine::runtime;
use std::path::PathBuf;

#[allow(dead_code)]
#[path = "support/claustrum_peer.rs"]
mod claustrum_peer;
#[path = "support/hermetic.rs"]
mod hermetic;

fn synthetic_plugin(account_count: usize) -> LoadedPlugin {
    let accounts = (0..account_count)
        .map(|index| format!(r#"{{ id: "account-{index}", origin: "native" }}"#))
        .collect::<Vec<_>>()
        .join(",");
    let entry_script = format!(
        r#"
        var discoveryCalls = 0;
        var probeCalls = 0;
        globalThis.__openusage_plugin = {{
            discoverAccounts: function() {{
                discoveryCalls += 1;
                return [{accounts}];
            }},
            probe: function(ctx) {{
                probeCalls += 1;
                return {{
                    plan: "discoveries=" + discoveryCalls + ",probes=" + probeCalls,
                    lines: [{{ type: "text", label: "Probe", value: String(probeCalls) }}]
                }};
            }}
        }};
        "#
    );

    LoadedPlugin {
        manifest: PluginManifest {
            schema_version: 1,
            id: "synthetic".to_string(),
            name: "Synthetic".to_string(),
            version: "1".to_string(),
            entry: "plugin.js".to_string(),
            icon: "".to_string(),
            brand_color: None,
            lines: Vec::new(),
            links: Vec::new(),
        },
        plugin_dir: PathBuf::new(),
        entry_script,
        icon_data_url: String::new(),
    }
}

#[test]
fn one_shot_helper_uses_isolated_account_contexts_each_refresh() {
    for account_count in [1, 4, 32] {
        let plugin = synthetic_plugin(account_count);
        let app_data = tempfile::tempdir().expect("app data directory");

        for refresh in 0..2 {
            let result = runtime::run_probe(&plugin, app_data.path(), "test", None);
            assert_eq!(result.outputs.len(), account_count);
            for output in &result.outputs {
                assert_eq!(
                    output.plan.as_deref(),
                    Some("discoveries=1,probes=1"),
                    "one-shot refresh {refresh} did not isolate account state"
                );
            }
        }

        eprintln!(
            "one-shot account_count={account_count}: each isolated account reports one discovery and one probe per refresh"
        );
    }
}

#[tokio::test]
async fn executor_retains_isolated_account_state_and_updates_controlled_clock() {
    use openusage_cli::config::AuthSource;
    use openusage_cli::plugin_engine::executor::{
        AfterInvocationHook, BeforePluginHook, InstanceRole, InvocationOutcome, InvocationStage,
        PluginExecutor, PluginExecutorConfig, SandboxExecutorOptions, UnixMillisClock,
    };
    use rquickjs::Ctx;
    use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    let plugin = LoadedPlugin {
        manifest: PluginManifest {
            schema_version: 1,
            id: "persistent".to_string(),
            name: "Persistent".to_string(),
            version: "1".to_string(),
            entry: "plugin.js".to_string(),
            icon: "".to_string(),
            brand_color: None,
            lines: Vec::new(),
            links: Vec::new(),
        },
        plugin_dir: PathBuf::new(),
        entry_script: r#"
            if (globalThis.harnessInstalled !== true) throw new Error("missing harness");
            var discoveryCalls = 0;
            var probeCalls = 0;
            globalThis.__openusage_plugin = {
                discoverAccounts() {
                    discoveryCalls += 1;
                    return [
                        { id: "account-a", origin: "native" },
                        { id: "account-b", origin: "native" }
                    ];
                },
                probe(ctx) {
                    probeCalls += 1;
                    return {
                        plan: `${ctx.account.id}:${discoveryCalls}:${probeCalls}:${ctx.nowIso}`,
                        lines: [{ type: "text", label: "Probe", value: String(probeCalls) }]
                    };
                }
            };
        "#
        .to_string(),
        icon_data_url: String::new(),
    };
    let app_data = tempfile::tempdir().expect("app data directory");
    let before_calls = Arc::new(AtomicUsize::new(0));
    let before_plugin: BeforePluginHook = {
        let before_calls = Arc::clone(&before_calls);
        Arc::new(move |ctx: &Ctx<'_>| {
            before_calls.fetch_add(1, Ordering::SeqCst);
            ctx.eval::<(), _>("globalThis.harnessInstalled = true;")
                .map_err(|error| error.to_string())
        })
    };
    let observations = Arc::new(Mutex::new(Vec::new()));
    let after_invocation: AfterInvocationHook = {
        let observations = Arc::clone(&observations);
        Arc::new(move |ctx, observation| {
            let discovery_calls = ctx
                .eval::<i32, _>("typeof discoveryCalls === 'number' ? discoveryCalls : -1")
                .map_err(|error| error.to_string())?;
            let probe_calls = ctx
                .eval::<i32, _>("typeof probeCalls === 'number' ? probeCalls : -1")
                .map_err(|error| error.to_string())?;
            observations
                .lock()
                .unwrap()
                .push((observation.clone(), discovery_calls, probe_calls));
            Ok(())
        })
    };
    let clock_value = Arc::new(AtomicI64::new(1_800_000_000_000));
    let clock: UnixMillisClock = {
        let clock_value = Arc::clone(&clock_value);
        Arc::new(move || clock_value.load(Ordering::SeqCst))
    };
    let config = PluginExecutorConfig::new(app_data.path().to_path_buf(), "test").with_sandbox(
        SandboxExecutorOptions::new(app_data.path().to_path_buf())
            .with_before_plugin(before_plugin)
            .with_after_invocation(after_invocation)
            .with_now_ms(clock),
    );
    let executor = PluginExecutor::spawn(config).expect("spawn executor");

    let first = executor
        .refresh(plugin.clone(), vec![AuthSource::Native])
        .await
        .expect("first refresh");
    assert_eq!(first.outputs.len(), 2);
    for (index, output) in first.outputs.iter().enumerate() {
        assert_eq!(
            output
                .plan
                .as_deref()
                .unwrap()
                .split(':')
                .take(3)
                .collect::<Vec<_>>(),
            vec![
                format!("account-{}", if index == 0 { "a" } else { "b" }).as_str(),
                "1",
                "1"
            ]
        );
    }

    clock_value.store(1_801_000_000_000, Ordering::SeqCst);
    let second = executor
        .refresh(plugin, vec![AuthSource::Native])
        .await
        .expect("second refresh");
    assert_eq!(second.outputs.len(), 2);
    for (index, output) in second.outputs.iter().enumerate() {
        let plan = output.plan.as_deref().unwrap();
        assert_eq!(
            plan.split(':').take(3).collect::<Vec<_>>(),
            vec![
                format!("account-{}", if index == 0 { "a" } else { "b" }).as_str(),
                "2",
                "2"
            ]
        );
        assert_ne!(plan, first.outputs[index].plan.as_deref().unwrap());
    }

    let stats = executor.stats().await.expect("executor stats");
    let provider = stats.providers.get("persistent").expect("provider stats");
    assert_eq!(provider.coordinator.runtime_creations, 1);
    assert_eq!(provider.coordinator.discovery_calls, 2);
    assert_eq!(provider.accounts.len(), 2);
    assert!(provider.active_runtime_memory_bytes > 0);
    for (key, account) in &provider.accounts {
        assert_eq!(key.provider_id, "persistent");
        assert_eq!(account.runtime_creations, 1);
        assert_eq!(account.runtime_retirements, 0);
        assert_eq!(account.discovery_calls, 2);
        assert_eq!(account.probe_calls, 2);
        assert!(account.current_runtime_memory_bytes.unwrap_or_default() > 0);
    }
    assert_eq!(before_calls.load(Ordering::SeqCst), 3);

    {
        let seen = observations.lock().unwrap();
        let account_probe_counts = seen
            .iter()
            .filter(|(observation, _, _)| {
                observation.role == InstanceRole::Account
                    && observation.stage == InvocationStage::AccountProbe
            })
            .map(|(observation, discovery_calls, probe_calls)| {
                assert_eq!(observation.outcome, InvocationOutcome::Succeeded);
                (
                    observation.routing_key.as_ref().unwrap().probe_id.clone(),
                    *discovery_calls,
                    *probe_calls,
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(
            account_probe_counts,
            vec![
                ("account-a".to_string(), 1, 1),
                ("account-b".to_string(), 1, 1),
                ("account-a".to_string(), 2, 2),
                ("account-b".to_string(), 2, 2),
            ]
        );
    }
    executor.close().await.expect("close executor");
}

#[tokio::test]
async fn failed_account_probe_is_observed_before_its_instance_is_retired() {
    use openusage_cli::config::AuthSource;
    use openusage_cli::plugin_engine::executor::{
        AfterInvocationHook, InstanceRole, InvocationOutcome, InvocationStage, PluginExecutor,
        PluginExecutorConfig, SandboxExecutorOptions,
    };
    use rquickjs::Ctx;
    use std::sync::{Arc, Mutex};

    let plugin = LoadedPlugin {
        manifest: PluginManifest {
            schema_version: 1,
            id: "failing".to_string(),
            name: "Failing".to_string(),
            version: "1".to_string(),
            entry: "plugin.js".to_string(),
            icon: "".to_string(),
            brand_color: None,
            lines: Vec::new(),
            links: Vec::new(),
        },
        plugin_dir: PathBuf::new(),
        entry_script: r#"
            var probeCalls = 0;
            globalThis.__openusage_plugin = {
                discoverAccounts() { return [{ id: "broken", origin: "native" }]; },
                probe() { probeCalls += 1; throw new Error("expected probe failure"); }
            };
        "#
        .to_string(),
        icon_data_url: String::new(),
    };
    let app_data = tempfile::tempdir().expect("app data directory");
    let observations = Arc::new(Mutex::new(Vec::new()));
    let after_invocation: AfterInvocationHook = {
        let observations = Arc::clone(&observations);
        Arc::new(move |ctx: &Ctx<'_>, observation| {
            let probe_calls = ctx
                .eval::<i32, _>("typeof probeCalls === 'number' ? probeCalls : -1")
                .map_err(|error| error.to_string())?;
            observations
                .lock()
                .unwrap()
                .push((observation.clone(), probe_calls));
            Ok(())
        })
    };
    let config = PluginExecutorConfig::new(app_data.path().to_path_buf(), "test").with_sandbox(
        SandboxExecutorOptions::new(app_data.path().to_path_buf())
            .with_after_invocation(after_invocation),
    );
    let executor = PluginExecutor::spawn(config).expect("spawn executor");

    for _ in 0..2 {
        let result = executor
            .refresh(plugin.clone(), vec![AuthSource::Native])
            .await
            .expect("provider refresh returns JS error output");
        assert_eq!(result.outputs.len(), 1);
        assert_eq!(result.outputs[0].account.id, "broken");
    }

    let stats = executor.stats().await.expect("executor stats");
    let account = stats
        .providers
        .get("failing")
        .and_then(|provider| provider.accounts.values().next())
        .expect("account runtime stats");
    assert_eq!(account.runtime_creations, 2);
    assert_eq!(account.runtime_retirements, 2);
    assert_eq!(account.probe_calls, 2);
    let failed_probe_observations = observations
        .lock()
        .unwrap()
        .iter()
        .filter(|(observation, _)| {
            observation.role == InstanceRole::Account
                && observation.stage == InvocationStage::AccountProbe
                && observation.outcome == InvocationOutcome::Failed("expected probe failure".into())
        })
        .map(|(_, probe_calls)| *probe_calls)
        .collect::<Vec<_>>();
    assert_eq!(failed_probe_observations, vec![1, 1]);
    executor.close().await.expect("close executor");
}

#[tokio::test]
async fn executor_runs_synchronous_claustrum_native_io_on_its_plain_owner_thread() {
    use openusage_cli::claustrum;
    use openusage_cli::config::AuthSource;
    use openusage_cli::plugin_engine::executor::{
        PluginExecutor, PluginExecutorConfig, SandboxExecutorOptions,
    };
    use serde_json::{Value, json};

    use openusage_cli::plugin_engine::executor::{AfterInvocationHook, InvocationStage};
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };

    const CASE: &str = "executor_runs_synchronous_claustrum_native_io_on_its_plain_owner_thread";
    let Some(paths) = hermetic::enter(CASE) else {
        return;
    };

    let list_calls = Arc::new(AtomicUsize::new(0));
    let get_calls = Arc::new(AtomicUsize::new(0));
    let list_step = |mode: &'static str| {
        let list_calls = Arc::clone(&list_calls);
        (
            "credential.list_scoped",
            Box::new(move |params: Value| {
                list_calls.fetch_add(1, Ordering::SeqCst);
                assert_eq!(params, json!({"enrollment_token":"a".repeat(64)}));
                if mode == "failed" {
                    return json!({"result":{"error":{"code":"vault_locked","class":"transient"}}});
                }
                let mut response = json!({"result":{
                    "credentials":[{
                        "id":"oauth:anthropic",
                        "type":"oauth",
                        "auth_method":"oauth",
                        "refresh_adapter":"anthropic",
                        "provider_ids":[],
                        "operations":["read"],
                        "categories":[],
                        "serves":["anthropic"],
                        "state":"active",
                        "record_version":1,
                        "email":"persistent@example.test"
                    }],
                    "grants":1,
                    "grant_tuples":[{"selector_kind":"category","selector":"llm-provider","operation":"read"}],
                    "view":"enrolled"
                }});
                if mode == "removed" {
                    response["result"]["credentials"] = json!([]);
                }
                response
            }) as Box<dyn Fn(Value) -> Value + Send>,
        )
    };
    let credential_step = |access: &'static str| {
        let get_calls = Arc::clone(&get_calls);
        (
            "credential.get_scoped",
            Box::new(move |params: Value| {
                get_calls.fetch_add(1, Ordering::SeqCst);
                assert_eq!(
                    params,
                    json!({
                        "credential_id":"oauth:anthropic",
                        "enrollment_token":"a".repeat(64)
                    })
                );
                json!({
                    "result":{
                        "credential_id":"oauth:anthropic",
                        "payload":access.as_bytes().to_vec(),
                        "record_version":7
                    }
                })
            }) as Box<dyn Fn(Value) -> Value + Send>,
        )
    };
    let mut peer_steps = Vec::new();
    for _ in 0..2 {
        peer_steps.push(list_step("active"));
        peer_steps.push(list_step("active"));
        peer_steps.push(credential_step("synthetic-access"));
    }
    for mode in ["failed", "removed"] {
        peer_steps.push(list_step("active"));
        peer_steps.push(list_step(mode));
    }
    peer_steps.push(list_step("active"));
    peer_steps.push(list_step("active"));
    peer_steps.push(credential_step("replacement-access"));
    let peer = claustrum_peer::Peer::start(peer_steps);
    let token_source = peer.token();
    let token_path = claustrum::token_path().expect("Claustrum enrollment path");
    std::fs::create_dir_all(token_path.parent().unwrap()).expect("create enrollment parent");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            token_path.parent().unwrap(),
            std::fs::Permissions::from_mode(0o700),
        )
        .expect("protect enrollment directory");
    }
    std::fs::copy(token_source, &token_path).expect("install synthetic enrollment token");
    unsafe {
        std::env::set_var("SUBC_CONNECTION_FILE", &peer.connection);
    }

    let plugin = LoadedPlugin {
        manifest: PluginManifest {
            schema_version: 1,
            id: "claude".to_string(),
            name: "Claude fixture".to_string(),
            version: "1".to_string(),
            entry: "plugin.js".to_string(),
            icon: "".to_string(),
            brand_color: None,
            lines: Vec::new(),
            links: Vec::new(),
        },
        plugin_dir: PathBuf::new(),
        entry_script: r#"
            var probeCalls = 0;
            globalThis.__openusage_plugin = {
                discoverAccounts(ctx) {
                    return JSON.parse(ctx.host.claustrum.discoverAccounts()).map(account => ({
                        id: account.credentialId,
                        origin: "claustrum",
                        name: account.name,
                        stableSubjectKey: account.credentialId
                    }));
                },
                probe(ctx) {
                    probeCalls++;
                    const credential = JSON.parse(ctx.host.claustrum.getCredential(ctx.account.id));
                    return {
                        plan: credential.accessToken,
                        lines: [{ type: "text", label: "Credential", value: credential.accessToken },
                            { type: "text", label: "Probe", value: String(probeCalls) }]
                    };
                }
            };
        "#
        .to_string(),
        icon_data_url: String::new(),
    };
    let check_denied = Arc::new(AtomicBool::new(false));
    let denied_checks = Arc::new(AtomicUsize::new(0));
    let after_invocation: AfterInvocationHook = {
        let check_denied = Arc::clone(&check_denied);
        let denied_checks = Arc::clone(&denied_checks);
        Arc::new(move |ctx, observation| {
            if observation.stage == InvocationStage::AccountHydration
                && check_denied.load(Ordering::SeqCst)
            {
                let result: String = ctx
                    .eval(
                        r#"
                    (() => {
                        try {
                            __openusage_ctx.host.claustrum.getCredential('oauth:anthropic');
                            return 'unexpected authorization';
                        } catch (error) { return String(error); }
                    })()
                "#,
                    )
                    .map_err(|error| error.to_string())?;
                if !result.contains("credential was not discovered") {
                    return Err(format!("stale Claustrum binding survived: {result}"));
                }
                denied_checks.fetch_add(1, Ordering::SeqCst);
            }
            Ok(())
        })
    };
    let config = PluginExecutorConfig::new(paths.app_data.clone(), "test").with_sandbox(
        SandboxExecutorOptions::new(paths.root.clone()).with_after_invocation(after_invocation),
    );
    let executor = PluginExecutor::spawn(config).expect("spawn executor");
    let mut last_result = None;
    for round in 0..5 {
        let denied = round == 2 || round == 3;
        check_denied.store(denied, Ordering::SeqCst);
        let result = executor
            .refresh(plugin.clone(), vec![AuthSource::Claustrum])
            .await
            .expect("refresh through native Claustrum bridge");
        assert_eq!(result.outputs.len(), 1);
        assert_eq!(result.outputs[0].account.id, "oauth:anthropic");
        if denied {
            let serialized = serde_json::to_value(&result.outputs[0]).unwrap();
            assert_eq!(serialized["lines"][0]["label"], "Error");
            assert!(result.outputs[0].plan.is_none());
        } else {
            assert_eq!(
                result.outputs[0].plan.as_deref(),
                Some(if round == 4 {
                    "replacement-access"
                } else {
                    "synthetic-access"
                })
            );
            let serialized = serde_json::to_value(&result.outputs[0]).unwrap();
            assert_eq!(
                serialized["lines"][1]["value"],
                if round == 1 { "2" } else { "1" }
            );
        }
        assert_eq!(list_calls.load(Ordering::SeqCst), (round + 1) * 2);
        assert_eq!(get_calls.load(Ordering::SeqCst), [1, 2, 2, 2, 3][round]);
        assert_eq!(denied_checks.load(Ordering::SeqCst), [0, 0, 1, 2, 2][round]);
        last_result = Some(result);
    }
    let stats = executor
        .stats()
        .await
        .expect("native Claustrum lifecycle stats");
    let provider = &stats.providers["claude"];
    assert_eq!(provider.coordinator.runtime_creations, 1);
    assert_eq!(provider.coordinator.discovery_calls, 5);
    let account = provider.accounts.values().next().unwrap();
    assert_eq!(account.runtime_creations, 3);
    assert_eq!(account.runtime_retirements, 2);
    assert_eq!(account.discovery_calls, 5);
    assert_eq!(account.probe_calls, 3);
    executor.close().await.expect("close executor");
    peer.task
        .join()
        .expect("authenticated peer completed all RPCs");

    let subscriptions = last_result.unwrap().subscriptions;
    assert!(subscriptions.iter().any(|subscription| {
        subscription.path == token_path && subscription.existed_at_declaration
    }));
    assert!(subscriptions.iter().any(|subscription| {
        subscription.path == peer.connection && subscription.existed_at_declaration
    }));
}

#[tokio::test]
async fn probe_decodes_after_ready_jobs_and_retires_on_rejected_promise() {
    use openusage_cli::config::AuthSource;
    use openusage_cli::plugin_engine::executor::{
        AfterInvocationHook, InstanceRole, InvocationOutcome, InvocationStage, PluginExecutor,
        PluginExecutorConfig, SandboxExecutorOptions,
    };
    use openusage_cli::plugin_engine::runtime::MetricLine;
    use rquickjs::Ctx;
    use std::sync::{Arc, Mutex};

    let plugin = LoadedPlugin {
        manifest: PluginManifest {
            schema_version: 1,
            id: "jobs".to_string(),
            name: "Jobs".to_string(),
            version: "1".to_string(),
            entry: "plugin.js".to_string(),
            icon: "".to_string(),
            brand_color: None,
            lines: Vec::new(),
            links: Vec::new(),
        },
        plugin_dir: PathBuf::new(),
        entry_script: r#"
            globalThis.__openusage_plugin = {
                discoverAccounts() {
                    return [
                        { id: "mutated", origin: "native" },
                        { id: "job-failure", origin: "native" }
                    ];
                },
                probe(ctx) {
                    const result = {
                        plan: "before-ready-job",
                        lines: [{ type: "text", label: "Job", value: "settled" }]
                    };
                    globalThis.lastProbeResult = result;
                    if (ctx.account.id === "mutated") {
                        Promise.resolve().then(() => { result.plan = "after-ready-job"; });
                    } else {
                        return Promise.resolve().then(() => {
                            throw new Error("queued failure");
                        });
                    }
                    return result;
                }
            };
        "#
        .to_string(),
        icon_data_url: String::new(),
    };
    let app_data = tempfile::tempdir().expect("app data directory");
    let observations = Arc::new(Mutex::new(Vec::new()));
    let after_invocation: AfterInvocationHook = {
        let observations = Arc::clone(&observations);
        Arc::new(move |ctx: &Ctx<'_>, observation| {
            if observation.stage == InvocationStage::AccountProbe {
                let result_plan = ctx
                    .eval::<String, _>(
                        "typeof lastProbeResult === 'undefined' ? '' : lastProbeResult.plan",
                    )
                    .map_err(|error| error.to_string())?;
                observations
                    .lock()
                    .unwrap()
                    .push((observation.clone(), result_plan));
            }
            Ok(())
        })
    };
    let config = PluginExecutorConfig::new(app_data.path().to_path_buf(), "test").with_sandbox(
        SandboxExecutorOptions::new(app_data.path().to_path_buf())
            .with_after_invocation(after_invocation),
    );
    let executor = PluginExecutor::spawn(config).expect("spawn executor");
    let result = executor
        .refresh(plugin, vec![AuthSource::Native])
        .await
        .expect("refresh returns plugin failure as account output");
    assert_eq!(result.outputs.len(), 2);
    assert_eq!(result.outputs[0].plan.as_deref(), Some("after-ready-job"));
    assert!(
        matches!(
            result.outputs[1].lines.first(),
            Some(MetricLine::Badge { label, text, .. })
                if label == "Error" && text.contains("queued failure")
        ),
        "unexpected ready-job output: {:#?}",
        result.outputs[1]
    );

    let stats = executor.stats().await.expect("executor stats");
    let provider = stats.providers.get("jobs").expect("provider stats");
    assert_eq!(provider.accounts.len(), 2);
    assert_eq!(
        provider
            .accounts
            .values()
            .map(|account| account.runtime_retirements)
            .sum::<u64>(),
        1
    );
    {
        let probe_observations = observations.lock().unwrap();
        assert_eq!(probe_observations.len(), 2);
        assert_eq!(probe_observations[0].0.role, InstanceRole::Account);
        assert_eq!(
            probe_observations[0].0.outcome,
            InvocationOutcome::Succeeded
        );
        assert_eq!(probe_observations[0].1, "after-ready-job");
        assert_eq!(probe_observations[1].0.role, InstanceRole::Account);
        assert!(matches!(
            probe_observations[1].0.outcome,
            InvocationOutcome::Failed(ref message) if message.contains("queued failure")
        ));
    }
    executor.close().await.expect("close executor");
}

#[tokio::test]
async fn executor_reports_owner_panics_through_its_failure_channel() {
    use openusage_cli::config::AuthSource;
    use openusage_cli::plugin_engine::executor::{
        BeforePluginHook, ExecutorError, ExecutorFailure, PluginExecutor, PluginExecutorConfig,
        SandboxExecutorOptions,
    };
    use std::sync::Arc;

    let app_data = tempfile::tempdir().expect("app data directory");
    let before_plugin: BeforePluginHook = Arc::new(|_| panic!("synthetic owner panic"));
    let config = PluginExecutorConfig::new(app_data.path().to_path_buf(), "test").with_sandbox(
        SandboxExecutorOptions::new(app_data.path().to_path_buf())
            .with_before_plugin(before_plugin),
    );
    let executor = PluginExecutor::spawn(config).expect("spawn executor");
    let mut failure_receiver = executor.failure_receiver();
    let result = executor
        .refresh(synthetic_plugin(1), vec![AuthSource::Native])
        .await;
    assert!(matches!(
        result,
        Err(ExecutorError::WorkerFailed(ExecutorFailure::WorkerPanicked))
    ));
    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        failure_receiver.wait_for(|failure| failure.is_some()),
    )
    .await
    .expect("owner panic notification deadline")
    .expect("owner failure channel remains available");
    assert_eq!(
        *failure_receiver.borrow(),
        Some(ExecutorFailure::WorkerPanicked)
    );
    assert!(matches!(
        executor.stats().await,
        Err(ExecutorError::WorkerFailed(ExecutorFailure::WorkerPanicked))
    ));
}

#[tokio::test]
async fn executor_reports_mid_refresh_panic_with_retained_runtimes() {
    use openusage_cli::config::AuthSource;
    use openusage_cli::plugin_engine::executor::{
        AfterInvocationHook, ExecutorError, ExecutorFailure, InvocationStage, PluginExecutor,
        PluginExecutorConfig, SandboxExecutorOptions,
    };
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    let app_data = tempfile::tempdir().unwrap();
    let probes = Arc::new(AtomicUsize::new(0));
    let observed = probes.clone();
    let js_probe_count = Arc::new(AtomicUsize::new(0));
    let observed_js = js_probe_count.clone();
    let after: AfterInvocationHook = Arc::new(move |ctx, invocation| {
        if invocation.stage == InvocationStage::AccountProbe {
            observed_js.store(ctx.globals().get("probeCalls").unwrap(), Ordering::SeqCst);
            if observed.fetch_add(1, Ordering::SeqCst) == 1 {
                panic!("synthetic mid-refresh owner panic with retained runtimes");
            }
        }
        Ok(())
    });
    let executor = PluginExecutor::spawn(
        PluginExecutorConfig::new(app_data.path(), "test").with_sandbox(
            SandboxExecutorOptions::new(app_data.path()).with_after_invocation(after),
        ),
    )
    .unwrap();
    let mut failures = executor.failure_receiver();
    assert_eq!(
        executor
            .refresh(synthetic_plugin(1), vec![AuthSource::Native])
            .await
            .unwrap()
            .outputs
            .len(),
        1
    );
    let before = executor.stats().await.unwrap();
    assert_eq!(before.providers["synthetic"].accounts.len(), 1);
    let account = before.providers["synthetic"]
        .accounts
        .values()
        .next()
        .unwrap();
    assert_eq!(
        (
            account.runtime_creations,
            account.runtime_retirements,
            account.probe_calls
        ),
        (1, 0, 1)
    );
    assert_eq!(
        before.providers["synthetic"].coordinator.runtime_creations,
        1
    );
    assert_eq!(probes.load(Ordering::SeqCst), 1);
    assert!(matches!(
        executor
            .refresh(synthetic_plugin(1), vec![AuthSource::Native])
            .await,
        Err(ExecutorError::WorkerFailed(ExecutorFailure::WorkerPanicked))
    ));
    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        failures.wait_for(|failure| failure.is_some()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(*failures.borrow(), Some(ExecutorFailure::WorkerPanicked));
    assert_eq!(probes.load(Ordering::SeqCst), 2);
    assert_eq!(
        js_probe_count.load(Ordering::SeqCst),
        2,
        "the panicking invocation must reuse the account's JS state"
    );
    assert!(matches!(
        executor.stats().await,
        Err(ExecutorError::WorkerFailed(ExecutorFailure::WorkerPanicked))
    ));
}
