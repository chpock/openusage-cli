use openusage_cli::config::AuthSource;
use openusage_cli::plugin_engine::executor::{
    AccountRoutingKey, AfterInvocationHook, BeforePluginHook, ExecutorError, InstanceRole,
    InvocationOutcome, InvocationStage, PluginExecutor, PluginExecutorConfig,
    SandboxExecutorOptions, UnixMillisClock,
};
use openusage_cli::plugin_engine::manifest::{LoadedPlugin, PluginManifest};
use openusage_cli::plugin_engine::runtime::{MetricLine, PluginOutput};
use rquickjs::{Ctx, Function};
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::task::Poll;
use std::thread::{self, ThreadId};
use std::time::Duration;

const DISCOVERY_PLUGIN: &str = r#"
    var probeCalls = 0;
    globalThis.__openusage_plugin = {
        discoverAccounts() {
            return JSON.parse(__lifecycle_test_descriptors());
        },
        probe(ctx) {
            probeCalls += 1;
            return {
                plan: String(probeCalls) + "|" + ctx.account.id,
                lines: [{ type: "text", label: "Probe", value: String(probeCalls) }]
            };
        }
    };
"#;

fn plugin(id: &str, entry_script: &str) -> LoadedPlugin {
    LoadedPlugin {
        manifest: PluginManifest {
            schema_version: 1,
            id: id.to_string(),
            name: format!("{id} fixture"),
            version: "1".to_string(),
            entry: "plugin.js".to_string(),
            icon: String::new(),
            brand_color: None,
            lines: Vec::new(),
            links: Vec::new(),
        },
        plugin_dir: PathBuf::new(),
        entry_script: entry_script.to_string(),
        icon_data_url: String::new(),
    }
}

fn executor_config(
    root: &Path,
    before_plugin: BeforePluginHook,
    after_invocation: Option<AfterInvocationHook>,
    now_ms: Option<UnixMillisClock>,
) -> PluginExecutorConfig {
    let mut sandbox =
        SandboxExecutorOptions::new(root.to_path_buf()).with_before_plugin(before_plugin);
    if let Some(after_invocation) = after_invocation {
        sandbox = sandbox.with_after_invocation(after_invocation);
    }
    if let Some(now_ms) = now_ms {
        sandbox = sandbox.with_now_ms(now_ms);
    }
    PluginExecutorConfig::new(root.to_path_buf(), "test").with_sandbox(sandbox)
}

fn install_descriptor_reader(
    ctx: &Ctx<'_>,
    descriptors: Arc<Mutex<Vec<Value>>>,
) -> Result<(), String> {
    let reader = Function::new(ctx.clone(), move || {
        serde_json::to_string(&*descriptors.lock().unwrap()).expect("serialize fixture descriptors")
    })
    .map_err(|error| error.to_string())?;
    ctx.globals()
        .set("__lifecycle_test_descriptors", reader)
        .map_err(|error| error.to_string())
}

fn descriptor(id: &str, subject: &str, name: &str, is_active: bool) -> Value {
    json!({
        "id": id,
        "origin": "native",
        "stableSubjectKey": subject,
        "name": name,
        "isActive": is_active
    })
}

fn error_text(output: &PluginOutput) -> &str {
    output
        .lines
        .iter()
        .find_map(|line| match line {
            MetricLine::Badge { label, text, .. } if label == "Error" => Some(text.as_str()),
            _ => None,
        })
        .expect("error output has an Error badge")
}

fn plan_counter(output: &PluginOutput) -> usize {
    output
        .plan
        .as_deref()
        .expect("synthetic plugin returns a plan")
        .split_once('|')
        .expect("plan separates its probe count")
        .0
        .parse()
        .expect("plan starts with the probe count")
}

#[tokio::test]
async fn legacy_instance_retains_one_context_and_close_disposes_it_on_its_owner() {
    struct DropWitness(Arc<Mutex<Vec<ThreadId>>>);

    impl Drop for DropWitness {
        fn drop(&mut self) {
            self.0.lock().unwrap().push(thread::current().id());
        }
    }

    let root = tempfile::tempdir().expect("sandbox root");
    let creation_threads = Arc::new(Mutex::new(Vec::new()));
    let drop_threads = Arc::new(Mutex::new(Vec::new()));
    let before_plugin: BeforePluginHook = {
        let creation_threads = Arc::clone(&creation_threads);
        let drop_threads = Arc::clone(&drop_threads);
        Arc::new(move |ctx| {
            creation_threads
                .lock()
                .unwrap()
                .push(thread::current().id());
            let witness = DropWitness(Arc::clone(&drop_threads));
            let function = Function::new(ctx.clone(), move || {
                let _ = &witness;
            })
            .map_err(|error| error.to_string())?;
            ctx.globals()
                .set("__lifecycle_drop_witness", function)
                .map_err(|error| error.to_string())
        })
    };
    let invocations = Arc::new(Mutex::new(Vec::new()));
    let after_invocation: AfterInvocationHook = {
        let invocations = Arc::clone(&invocations);
        Arc::new(move |ctx, observation| {
            let probe_calls = ctx
                .eval::<i32, _>("typeof probeCalls === 'number' ? probeCalls : -1")
                .map_err(|error| error.to_string())?;
            invocations.lock().unwrap().push((
                observation.clone(),
                probe_calls,
                thread::current().id(),
            ));
            Ok(())
        })
    };
    let clock_value = Arc::new(AtomicI64::new(1_800_000_000_000));
    let now_ms: UnixMillisClock = {
        let clock_value = Arc::clone(&clock_value);
        Arc::new(move || clock_value.load(Ordering::SeqCst))
    };
    let legacy = plugin(
        "legacy-lifecycle",
        r#"
            var probeCalls = 0;
            globalThis.__openusage_plugin = {
                probe(ctx) {
                    probeCalls += 1;
                    const accountKeys = Object.keys(ctx.account).sort().join(",");
                    const accountProperty = Object.getOwnPropertyDescriptor(ctx, "account");
                    const idProperty = Object.getOwnPropertyDescriptor(ctx.account, "id");
                    if (accountKeys !== "id" || !accountProperty || accountProperty.writable ||
                        accountProperty.configurable || !idProperty || idProperty.writable ||
                        idProperty.configurable) {
                        throw new Error("account context is not immutable id-only data");
                    }
                    if (Reflect.set(ctx.account, "id", "changed") || ctx.account.id !== "default" ||
                        Reflect.set(ctx, "account", { id: "changed" }) || ctx.account.id !== "default") {
                        throw new Error("account context accepted a mutation");
                    }
                    return {
                        plan: String(probeCalls) + "|" + ctx.nowIso,
                        lines: [{ type: "text", label: "Probe", value: String(probeCalls) }]
                    };
                }
            };
        "#,
    );

    let mut executor = PluginExecutor::spawn(executor_config(
        root.path(),
        Arc::clone(&before_plugin),
        Some(Arc::clone(&after_invocation)),
        Some(Arc::clone(&now_ms)),
    ))
    .expect("spawn legacy executor");
    let first = executor
        .refresh(legacy.clone(), vec![AuthSource::Native])
        .await
        .expect("first legacy refresh");
    assert_eq!(first.outputs.len(), 1);
    assert_eq!(first.outputs[0].account.id, "default");
    assert_eq!(plan_counter(&first.outputs[0]), 1);
    let first_time = first.outputs[0]
        .plan
        .as_deref()
        .unwrap()
        .split_once('|')
        .unwrap()
        .1
        .to_string();

    clock_value.store(1_801_000_000_000, Ordering::SeqCst);
    let second = executor
        .refresh(legacy.clone(), vec![AuthSource::Native])
        .await
        .expect("second legacy refresh");
    assert_eq!(plan_counter(&second.outputs[0]), 2);
    let second_time = second.outputs[0]
        .plan
        .as_deref()
        .unwrap()
        .split_once('|')
        .unwrap()
        .1;
    assert_ne!(
        first_time, second_time,
        "nowIso is refreshed on the retained base context"
    );

    let stats = executor.stats().await.expect("legacy stats");
    let legacy_stats = &stats.providers["legacy-lifecycle"].legacy;
    assert_eq!(legacy_stats.runtime_creations, 1);
    assert_eq!(legacy_stats.runtime_retirements, 0);
    assert_eq!(legacy_stats.probe_calls, 2);
    assert_eq!(
        stats.providers["legacy-lifecycle"]
            .coordinator
            .runtime_creations,
        0
    );
    assert!(
        legacy_stats
            .current_runtime_memory_bytes
            .unwrap_or_default()
            > 0
    );
    assert_eq!(creation_threads.lock().unwrap().len(), 1);
    executor.close().await.expect("close first executor");

    {
        let created = creation_threads.lock().unwrap();
        let dropped = drop_threads.lock().unwrap();
        assert_eq!(dropped.len(), 1, "close releases the owned native resource");
        assert_eq!(
            dropped[0], created[0],
            "resource drop stays on its owner thread"
        );
    }

    executor = PluginExecutor::spawn(executor_config(
        root.path(),
        before_plugin,
        Some(after_invocation),
        Some(now_ms),
    ))
    .expect("spawn fresh executor");
    let fresh = executor
        .refresh(legacy, vec![AuthSource::Native])
        .await
        .expect("refresh in fresh executor");
    assert_eq!(fresh.outputs.len(), 1);
    assert_eq!(
        plan_counter(&fresh.outputs[0]),
        1,
        "new executor inherits no JS state"
    );
    executor.close().await.expect("close fresh executor");

    let created = creation_threads.lock().unwrap();
    let dropped = drop_threads.lock().unwrap();
    assert_eq!(created.len(), 2);
    assert_eq!(dropped.len(), 2);
    assert_eq!(dropped[1], created[1]);
    let probe_counts = invocations
        .lock()
        .unwrap()
        .iter()
        .filter(|(observation, _, _)| observation.stage == InvocationStage::LegacyProbe)
        .map(|(_, probe_calls, _)| *probe_calls)
        .collect::<Vec<_>>();
    assert_eq!(probe_counts, vec![1, 2, 1]);
}

#[tokio::test]
async fn routing_identity_survives_presentation_collision_order_and_readdition_changes() {
    let root = tempfile::tempdir().expect("sandbox root");
    let descriptors = Arc::new(Mutex::new(Vec::new()));
    let before_plugin: BeforePluginHook = {
        let descriptors = Arc::clone(&descriptors);
        Arc::new(move |ctx| install_descriptor_reader(ctx, Arc::clone(&descriptors)))
    };
    let observations = Arc::new(Mutex::new(Vec::<(AccountRoutingKey, i32)>::new()));
    let after_invocation: AfterInvocationHook = {
        let observations = Arc::clone(&observations);
        Arc::new(move |ctx, observation| {
            if observation.stage == InvocationStage::AccountProbe {
                let probe_calls = ctx
                    .eval::<i32, _>("probeCalls")
                    .map_err(|error| error.to_string())?;
                observations.lock().unwrap().push((
                    observation
                        .routing_key
                        .clone()
                        .expect("account routing key"),
                    probe_calls,
                ));
            }
            Ok(())
        })
    };
    let executor = PluginExecutor::spawn(executor_config(
        root.path(),
        before_plugin,
        Some(after_invocation),
        None,
    ))
    .expect("spawn routing executor");
    let plugin = plugin("routing-lifecycle", DISCOVERY_PLUGIN);

    *descriptors.lock().unwrap() = vec![descriptor("shared", "subject-a", "A original", true)];
    let first = executor
        .refresh(plugin.clone(), vec![AuthSource::Native])
        .await
        .expect("first refresh");
    assert_eq!(first.outputs.len(), 1);
    assert_eq!(first.outputs[0].account.id, "shared");
    assert_eq!(first.outputs[0].account.name.as_deref(), Some("A original"));
    assert!(first.outputs[0].account.is_active);
    assert_eq!(plan_counter(&first.outputs[0]), 1);

    *descriptors.lock().unwrap() = vec![
        descriptor("shared", "subject-b", "B first", true),
        descriptor("shared", "subject-a", "A renamed", false),
    ];
    let second = executor
        .refresh(plugin.clone(), vec![AuthSource::Native])
        .await
        .expect("add a colliding account and reorder");
    assert_eq!(second.outputs.len(), 2);
    let canonical_b = second.outputs[0].account.id.clone();
    let canonical_a = second.outputs[1].account.id.clone();
    assert!(canonical_a.starts_with("acc_v1_"));
    assert!(canonical_b.starts_with("acc_v1_"));
    assert_ne!(canonical_a, canonical_b);
    assert_eq!(second.outputs[0].account.name.as_deref(), Some("B first"));
    assert_eq!(second.outputs[1].account.name.as_deref(), Some("A renamed"));
    assert!(!second.outputs[1].account.is_active);
    assert_eq!(plan_counter(&second.outputs[0]), 1);
    assert_eq!(plan_counter(&second.outputs[1]), 2);

    *descriptors.lock().unwrap() = vec![descriptor("shared", "subject-a", "A again", true)];
    let third = executor
        .refresh(plugin.clone(), vec![AuthSource::Native])
        .await
        .expect("remove the colliding account");
    assert_eq!(third.outputs.len(), 1);
    assert_eq!(third.outputs[0].account.id, "shared");
    assert_eq!(third.outputs[0].account.name.as_deref(), Some("A again"));
    assert_eq!(plan_counter(&third.outputs[0]), 3);

    *descriptors.lock().unwrap() = vec![
        descriptor("shared", "subject-a", "A after reorder", true),
        descriptor("shared", "subject-b", "B re-added", false),
    ];
    let fourth = executor
        .refresh(plugin.clone(), vec![AuthSource::Native])
        .await
        .expect("re-add B and restore the collision");
    assert_eq!(fourth.outputs.len(), 2);
    assert_eq!(fourth.outputs[0].account.id, canonical_a);
    assert_eq!(fourth.outputs[1].account.id, canonical_b);
    assert_eq!(plan_counter(&fourth.outputs[0]), 4);
    assert_eq!(plan_counter(&fourth.outputs[1]), 1, "re-added B is fresh");

    *descriptors.lock().unwrap() = vec![
        descriptor("shared", "subject-b", "B renamed", true),
        descriptor("shared", "subject-a2", "A new routing key", false),
    ];
    let fifth = executor
        .refresh(plugin.clone(), vec![AuthSource::Native])
        .await
        .expect("change only A's routing key");
    assert_eq!(fifth.outputs.len(), 2);
    let changed_a_id = fifth.outputs[1].account.id.clone();
    assert!(changed_a_id.starts_with("acc_v1_"));
    assert_ne!(changed_a_id, canonical_a);
    assert_eq!(fifth.outputs[0].account.id, canonical_b);
    assert_eq!(fifth.outputs[0].account.name.as_deref(), Some("B renamed"));
    assert!(fifth.outputs[0].account.is_active);
    assert!(!fifth.outputs[1].account.is_active);
    assert_eq!(plan_counter(&fifth.outputs[0]), 2);
    assert_eq!(plan_counter(&fifth.outputs[1]), 1);

    *descriptors.lock().unwrap() = vec![
        descriptor("shared", "subject-a2", "A same key, new name", true),
        descriptor("shared", "subject-b", "B same key, new name", false),
    ];
    let sixth = executor
        .refresh(plugin, vec![AuthSource::Native])
        .await
        .expect("change presentation and order without changing keys");
    assert_eq!(sixth.outputs.len(), 2);
    assert_eq!(
        sixth.outputs[0].account.name.as_deref(),
        Some("A same key, new name")
    );
    assert_eq!(
        sixth.outputs[1].account.name.as_deref(),
        Some("B same key, new name")
    );
    assert_eq!(plan_counter(&sixth.outputs[0]), 2);
    assert_eq!(plan_counter(&sixth.outputs[1]), 3);

    let stats = executor.stats().await.expect("routing stats");
    let provider = &stats.providers["routing-lifecycle"];
    assert_eq!(provider.accounts.len(), 2);
    assert!(
        !provider
            .accounts
            .keys()
            .any(|key| key.stable_subject_key.as_deref() == Some("subject-a"))
    );
    assert_eq!(provider.retired_accounts.runtime_creations, 2);
    assert_eq!(provider.retired_accounts.runtime_retirements, 2);
    assert_eq!(provider.retired_accounts.probe_calls, 5);
    let (_, b) = provider
        .accounts
        .iter()
        .find(|(key, _)| key.stable_subject_key.as_deref() == Some("subject-b"))
        .expect("B routing slot");
    assert_eq!(b.runtime_creations, 1);
    assert_eq!(b.runtime_retirements, 0);
    assert_eq!(b.probe_calls, 3);
    let (_, new_a) = provider
        .accounts
        .iter()
        .find(|(key, _)| key.stable_subject_key.as_deref() == Some("subject-a2"))
        .expect("new A routing slot");
    assert_eq!(new_a.runtime_creations, 1);
    assert_eq!(new_a.runtime_retirements, 0);
    assert_eq!(new_a.probe_calls, 2);

    {
        let observations = observations.lock().unwrap();
        let counts_for_subject = |subject: &str| {
            observations
                .iter()
                .filter(|(key, _)| key.stable_subject_key.as_deref() == Some(subject))
                .map(|(_, calls)| *calls)
                .collect::<Vec<_>>()
        };
        assert_eq!(counts_for_subject("subject-a"), vec![1, 2, 3, 4]);
        assert_eq!(counts_for_subject("subject-b"), vec![1, 1, 2, 3]);
        assert_eq!(counts_for_subject("subject-a2"), vec![1, 2]);
    }
    executor.close().await.expect("close routing executor");
}

#[tokio::test]
async fn coordinator_membership_and_metadata_override_local_descriptor_drift() {
    let root = tempfile::tempdir().expect("sandbox root");
    let descriptors = Arc::new(Mutex::new(vec![descriptor(
        "shared",
        "subject-a",
        "Coordinator Alice",
        true,
    )]));
    let local_descriptors = Arc::new(Mutex::new(Some(vec![
        descriptor("shared", "subject-b", "Local extra", true),
        descriptor("shared", "subject-a", "Local Alice", false),
    ])));
    let before_plugin: BeforePluginHook = {
        let descriptors = Arc::clone(&descriptors);
        Arc::new(move |ctx| install_descriptor_reader(ctx, Arc::clone(&descriptors)))
    };
    let observations = Arc::new(Mutex::new(Vec::<AccountRoutingKey>::new()));
    let after_invocation: AfterInvocationHook = {
        let descriptors = Arc::clone(&descriptors);
        let local_descriptors = Arc::clone(&local_descriptors);
        let observations = Arc::clone(&observations);
        Arc::new(move |_, observation| {
            if observation.stage == InvocationStage::CoordinatorDiscovery
                && let Some(local) = local_descriptors.lock().unwrap().take()
            {
                *descriptors.lock().unwrap() = local;
            }
            if observation.stage == InvocationStage::AccountProbe {
                observations.lock().unwrap().push(
                    observation
                        .routing_key
                        .clone()
                        .expect("account routing key"),
                );
            }
            Ok(())
        })
    };
    let executor = PluginExecutor::spawn(executor_config(
        root.path(),
        before_plugin,
        Some(after_invocation),
        None,
    ))
    .expect("spawn drift executor");
    let result = executor
        .refresh(
            plugin("local-drift", DISCOVERY_PLUGIN),
            vec![AuthSource::Native],
        )
        .await
        .expect("refresh with local discovery drift");

    assert_eq!(result.outputs.len(), 1, "coordinator owns the account set");
    let alice = &result.outputs[0];
    assert_eq!(
        alice.account.id, "shared",
        "local collision cannot replace public ID"
    );
    assert_eq!(alice.account.name.as_deref(), Some("Coordinator Alice"));
    assert!(alice.account.is_active);
    assert_eq!(alice.plan.as_deref(), Some("1|shared"));
    {
        let probes = observations.lock().unwrap();
        assert_eq!(probes.len(), 1);
        assert_eq!(probes[0].stable_subject_key.as_deref(), Some("subject-a"));
    }
    let stats = executor.stats().await.expect("drift stats");
    let provider = &stats.providers["local-drift"];
    assert_eq!(provider.accounts.len(), 1, "local-only B is not a member");
    assert_eq!(provider.coordinator.discovery_calls, 1);
    executor.close().await.expect("close drift executor");
}

#[tokio::test]
async fn coordinator_failure_leaves_accounts_dormant_until_valid_discovery() {
    let root = tempfile::tempdir().expect("sandbox root");
    let descriptors = Arc::new(Mutex::new(vec![
        descriptor("account-a", "subject-a", "A", true),
        descriptor("account-b", "subject-b", "B", true),
    ]));
    let fail_discovery = Arc::new(AtomicBool::new(false));
    let before_plugin: BeforePluginHook = {
        let descriptors = Arc::clone(&descriptors);
        let fail_discovery = Arc::clone(&fail_discovery);
        Arc::new(move |ctx| {
            install_descriptor_reader(ctx, Arc::clone(&descriptors))?;
            let should_fail = Arc::clone(&fail_discovery);
            let function = Function::new(ctx.clone(), move || should_fail.load(Ordering::SeqCst))
                .map_err(|error| error.to_string())?;
            ctx.globals()
                .set("__lifecycle_test_fail_discovery", function)
                .map_err(|error| error.to_string())
        })
    };
    let probe_events = Arc::new(Mutex::new(Vec::<(AccountRoutingKey, i32)>::new()));
    let after_invocation: AfterInvocationHook = {
        let probe_events = Arc::clone(&probe_events);
        Arc::new(move |ctx, observation| {
            if observation.stage == InvocationStage::AccountProbe {
                let probe_calls = ctx
                    .eval::<i32, _>("probeCalls")
                    .map_err(|error| error.to_string())?;
                probe_events.lock().unwrap().push((
                    observation
                        .routing_key
                        .clone()
                        .expect("account routing key"),
                    probe_calls,
                ));
            }
            Ok(())
        })
    };
    let executor = PluginExecutor::spawn(executor_config(
        root.path(),
        before_plugin,
        Some(after_invocation),
        None,
    ))
    .expect("spawn coordinator-failure executor");
    let plugin = plugin(
        "coordinator-failure",
        r#"
            var probeCalls = 0;
            globalThis.__openusage_plugin = {
                discoverAccounts() {
                    if (__lifecycle_test_fail_discovery()) {
                        throw new Error("synthetic coordinator discovery failure");
                    }
                    return JSON.parse(__lifecycle_test_descriptors());
                },
                probe(ctx) {
                    probeCalls += 1;
                    return {
                        plan: String(probeCalls) + "|" + ctx.account.id,
                        lines: [{ type: "text", label: "Probe", value: String(probeCalls) }]
                    };
                }
            };
        "#,
    );

    let first = executor
        .refresh(plugin.clone(), vec![AuthSource::Native])
        .await
        .expect("first discovery round");
    assert_eq!(first.outputs.len(), 2);
    assert_eq!(plan_counter(&first.outputs[0]), 1);
    assert_eq!(plan_counter(&first.outputs[1]), 1);
    let probe_count_before_failure = probe_events.lock().unwrap().len();

    fail_discovery.store(true, Ordering::SeqCst);
    let failed = executor
        .refresh(plugin.clone(), vec![AuthSource::Native])
        .await
        .expect("coordinator error is a provider output");
    assert_eq!(failed.outputs.len(), 1);
    assert!(error_text(&failed.outputs[0]).contains("synthetic coordinator discovery failure"));
    assert_eq!(
        probe_events.lock().unwrap().len(),
        probe_count_before_failure,
        "a failed coordinator must not probe retained account bindings"
    );

    fail_discovery.store(false, Ordering::SeqCst);
    let resumed = executor
        .refresh(plugin, vec![AuthSource::Native])
        .await
        .expect("resume after authoritative discovery recovers");
    assert_eq!(resumed.outputs.len(), 2);
    assert_eq!(plan_counter(&resumed.outputs[0]), 2);
    assert_eq!(plan_counter(&resumed.outputs[1]), 2);

    let stats = executor.stats().await.expect("dormant stats");
    let provider = &stats.providers["coordinator-failure"];
    assert_eq!(provider.coordinator.runtime_creations, 2);
    assert_eq!(provider.coordinator.runtime_retirements, 1);
    assert_eq!(provider.coordinator.discovery_calls, 3);
    assert_eq!(provider.accounts.len(), 2);
    for account in provider.accounts.values() {
        assert_eq!(account.runtime_creations, 1);
        assert_eq!(account.runtime_retirements, 0);
        assert_eq!(account.discovery_calls, 2);
        assert_eq!(account.probe_calls, 2);
    }
    {
        let events = probe_events.lock().unwrap();
        assert_eq!(
            events.iter().map(|(_, calls)| *calls).collect::<Vec<_>>(),
            vec![1, 1, 2, 2]
        );
    }
    executor
        .close()
        .await
        .expect("close coordinator-failure executor");
}

#[tokio::test]
async fn account_initialization_hydration_and_return_failures_retire_only_that_slot() {
    let root = tempfile::tempdir().expect("sandbox root");
    let descriptors = Arc::new(Mutex::new(vec![
        descriptor("account-a", "subject-a", "A", true),
        descriptor("account-b", "subject-b", "B", true),
    ]));
    let initial_modes = Arc::new(Mutex::new(VecDeque::from([
        "normal",
        "init-fail",
        "normal",
        "hydrate-throw",
        "hydrate-missing",
        "malformed-probe",
        "unresolved-probe",
        "normal",
    ])));
    let before_plugin: BeforePluginHook = {
        let descriptors = Arc::clone(&descriptors);
        let initial_modes = Arc::clone(&initial_modes);
        Arc::new(move |ctx| {
            install_descriptor_reader(ctx, Arc::clone(&descriptors))?;
            let mode = initial_modes
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or("normal");
            ctx.globals()
                .set("__lifecycle_test_mode", mode)
                .map_err(|error| error.to_string())
        })
    };
    let observations = Arc::new(Mutex::new(Vec::new()));
    let after_invocation: AfterInvocationHook = {
        let observations = Arc::clone(&observations);
        Arc::new(move |ctx, observation| {
            let mode = ctx
                .eval::<String, _>("__lifecycle_test_mode")
                .map_err(|error| error.to_string())?;
            let probe_calls = ctx
                .eval::<i32, _>("typeof probeCalls === 'number' ? probeCalls : -1")
                .map_err(|error| error.to_string())?;
            observations
                .lock()
                .unwrap()
                .push((observation.clone(), mode, probe_calls));
            Ok(())
        })
    };
    let executor = PluginExecutor::spawn(executor_config(
        root.path(),
        before_plugin,
        Some(after_invocation),
        None,
    ))
    .expect("spawn account-failure executor");
    let plugin = plugin(
        "account-failures",
        r#"
            if (__lifecycle_test_mode === "init-fail") {
                throw new Error("synthetic account initialization failure");
            }
            var probeCalls = 0;
            globalThis.__openusage_plugin = {
                discoverAccounts() {
                    if (__lifecycle_test_mode === "hydrate-throw") {
                        throw new Error("synthetic local discovery failure");
                    }
                    const accounts = JSON.parse(__lifecycle_test_descriptors());
                    if (__lifecycle_test_mode === "hydrate-missing") {
                        return accounts.filter(account => account.id !== "account-a");
                    }
                    return accounts;
                },
                probe(ctx) {
                    probeCalls += 1;
                    if (__lifecycle_test_mode === "malformed-probe") return null;
                    if (__lifecycle_test_mode === "unresolved-probe") return new Promise(() => {});
                    return {
                        plan: String(probeCalls) + "|" + ctx.account.id,
                        lines: [{ type: "text", label: "Probe", value: String(probeCalls) }]
                    };
                }
            };
        "#,
    );

    let cases = [
        ("synthetic account initialization failure", "1|account-b"),
        ("synthetic local discovery failure", "2|account-b"),
        ("missing from account-local discovery", "3|account-b"),
        ("returned non-object", "4|account-b"),
        ("returned unresolved promise", "5|account-b"),
    ];
    for (expected_error, expected_b_plan) in cases {
        let result = executor
            .refresh(plugin.clone(), vec![AuthSource::Native])
            .await
            .expect("account-level failures remain provider outputs");
        assert_eq!(result.outputs.len(), 2);
        assert_eq!(result.outputs[0].account.id, "account-a");
        assert!(error_text(&result.outputs[0]).contains(expected_error));
        assert_eq!(result.outputs[1].plan.as_deref(), Some(expected_b_plan));
        assert_eq!(result.outputs[1].account.id, "account-b");
    }
    let recovered = executor
        .refresh(plugin, vec![AuthSource::Native])
        .await
        .expect("later A runtime is newly initialized and reusable");
    assert_eq!(recovered.outputs.len(), 2);
    assert_eq!(recovered.outputs[0].plan.as_deref(), Some("1|account-a"));
    assert_eq!(recovered.outputs[1].plan.as_deref(), Some("6|account-b"));

    let stats = executor.stats().await.expect("account failure stats");
    let provider = &stats.providers["account-failures"];
    let account_a = provider
        .accounts
        .iter()
        .find(|(key, _)| key.probe_id == "account-a")
        .map(|(_, stats)| stats)
        .expect("A stats");
    assert_eq!(account_a.runtime_creations, 6);
    assert_eq!(account_a.runtime_retirements, 5);
    assert_eq!(account_a.initialization_failures, 1);
    assert_eq!(account_a.successful_initializations, 5);
    assert_eq!(account_a.discovery_calls, 5);
    assert_eq!(account_a.probe_calls, 3);
    assert!(account_a.current_runtime_memory_bytes.unwrap_or_default() > 0);
    let account_b = provider
        .accounts
        .iter()
        .find(|(key, _)| key.probe_id == "account-b")
        .map(|(_, stats)| stats)
        .expect("B stats");
    assert_eq!(account_b.runtime_creations, 1);
    assert_eq!(account_b.runtime_retirements, 0);
    assert_eq!(account_b.discovery_calls, 6);
    assert_eq!(account_b.probe_calls, 6);
    assert!(account_b.current_runtime_memory_bytes.unwrap_or_default() > 0);

    {
        let observations = observations.lock().unwrap();
        let account_a_failures = observations
            .iter()
            .filter(|(observation, _, _)| {
                observation.role == InstanceRole::Account
                    && observation
                        .routing_key
                        .as_ref()
                        .is_some_and(|key| key.probe_id == "account-a")
                    && matches!(observation.outcome, InvocationOutcome::Failed(_))
            })
            .map(|(observation, mode, _)| (observation.stage, mode.as_str()))
            .collect::<Vec<_>>();
        assert_eq!(
            account_a_failures,
            vec![
                (InvocationStage::Initialization, "init-fail"),
                (InvocationStage::AccountHydration, "hydrate-throw"),
                (InvocationStage::AccountHydration, "hydrate-missing"),
                (InvocationStage::AccountProbe, "malformed-probe"),
                (InvocationStage::AccountProbe, "unresolved-probe"),
            ]
        );
        let b_probe_counts = observations
            .iter()
            .filter(|(observation, _, _)| {
                observation.stage == InvocationStage::AccountProbe
                    && observation
                        .routing_key
                        .as_ref()
                        .is_some_and(|key| key.probe_id == "account-b")
            })
            .map(|(_, _, probe_calls)| *probe_calls)
            .collect::<Vec<_>>();
        assert_eq!(b_probe_counts, vec![1, 2, 3, 4, 5, 6]);
    }
    executor
        .close()
        .await
        .expect("close account-failure executor");
}

#[tokio::test]
async fn deferred_engine_job_exception_retires_only_its_account_runtime() {
    let root = tempfile::tempdir().expect("sandbox root");
    let descriptors = Arc::new(Mutex::new(vec![
        descriptor("account-a", "subject-a", "A", true),
        descriptor("account-b", "subject-b", "B", true),
    ]));
    let job_scheduled = Arc::new(AtomicBool::new(false));
    let scheduled_count = Arc::new(AtomicUsize::new(0));
    let before_plugin: BeforePluginHook = {
        let descriptors = Arc::clone(&descriptors);
        let job_scheduled = Arc::clone(&job_scheduled);
        let scheduled_count = Arc::clone(&scheduled_count);
        Arc::new(move |ctx| {
            install_descriptor_reader(ctx, Arc::clone(&descriptors))?;
            let job_scheduled = Arc::clone(&job_scheduled);
            let scheduled_count = Arc::clone(&scheduled_count);
            let schedule = Function::new(
                ctx.clone(),
                move |job_context: Ctx<'_>| -> rquickjs::Result<bool> {
                    if job_scheduled.swap(true, Ordering::SeqCst) {
                        return Ok(false);
                    }
                    scheduled_count.fetch_add(1, Ordering::SeqCst);
                    let job = job_context.eval::<Function, _>(
                        "() => { throw new Error('synthetic deferred engine job failure'); }",
                    )?;
                    job.defer(())?;
                    Ok(true)
                },
            )
            .map_err(|error| error.to_string())?;
            ctx.globals()
                .set("__lifecycle_test_schedule_failure", schedule)
                .map_err(|error| error.to_string())
        })
    };
    let observations = Arc::new(Mutex::new(Vec::new()));
    let after_invocation: AfterInvocationHook = {
        let observations = Arc::clone(&observations);
        Arc::new(move |ctx, observation| {
            if observation.stage == InvocationStage::AccountProbe {
                let probe_calls = ctx
                    .eval::<i32, _>("probeCalls")
                    .map_err(|error| error.to_string())?;
                observations
                    .lock()
                    .unwrap()
                    .push((observation.clone(), probe_calls));
            }
            Ok(())
        })
    };
    let executor = PluginExecutor::spawn(executor_config(
        root.path(),
        before_plugin,
        Some(after_invocation),
        None,
    ))
    .expect("spawn deferred-job executor");
    let plugin = plugin(
        "deferred-job",
        r#"
            var probeCalls = 0;
            globalThis.__openusage_plugin = {
                discoverAccounts() { return JSON.parse(__lifecycle_test_descriptors()); },
                probe(ctx) {
                    probeCalls += 1;
                    if (ctx.account.id === "account-a") __lifecycle_test_schedule_failure();
                    return {
                        plan: String(probeCalls) + "|" + ctx.account.id,
                        lines: [{ type: "text", label: "Probe", value: String(probeCalls) }]
                    };
                }
            };
        "#,
    );

    let failed = executor
        .refresh(plugin.clone(), vec![AuthSource::Native])
        .await
        .expect("engine-job error becomes account output");
    assert_eq!(failed.outputs.len(), 2);
    assert!(error_text(&failed.outputs[0]).contains("synthetic deferred engine job failure"));
    assert_eq!(failed.outputs[1].plan.as_deref(), Some("1|account-b"));
    assert_eq!(scheduled_count.load(Ordering::SeqCst), 1);

    let recovered = executor
        .refresh(plugin, vec![AuthSource::Native])
        .await
        .expect("later refresh gets a new A instance");
    assert_eq!(recovered.outputs.len(), 2);
    assert_eq!(recovered.outputs[0].plan.as_deref(), Some("1|account-a"));
    assert_eq!(recovered.outputs[1].plan.as_deref(), Some("2|account-b"));

    let stats = executor.stats().await.expect("deferred-job stats");
    let provider = &stats.providers["deferred-job"];
    for (probe_id, creations, retirements) in [("account-a", 2, 1), ("account-b", 1, 0)] {
        let account = provider
            .accounts
            .iter()
            .find(|(key, _)| key.probe_id == probe_id)
            .map(|(_, stats)| stats)
            .expect("account runtime stats");
        assert_eq!(account.runtime_creations, creations);
        assert_eq!(account.runtime_retirements, retirements);
        assert_eq!(account.probe_calls, 2);
    }
    {
        let observations = observations.lock().unwrap();
        assert_eq!(observations.len(), 4);
        assert!(matches!(
            observations[0].0.outcome,
            InvocationOutcome::Failed(ref message)
                if message.contains("ready job failed") && message.contains("synthetic deferred engine job failure")
        ));
        assert_eq!(observations[0].1, 1);
        assert_eq!(observations[1].0.outcome, InvocationOutcome::Succeeded);
        assert_eq!(observations[1].1, 1);
        assert_eq!(observations[2].0.outcome, InvocationOutcome::Succeeded);
        assert_eq!(observations[2].1, 1);
        assert_eq!(observations[3].0.outcome, InvocationOutcome::Succeeded);
        assert_eq!(observations[3].1, 2);
    }
    executor.close().await.expect("close deferred-job executor");
}

async fn poll_once<F: Future>(future: &mut Pin<Box<F>>) -> Poll<F::Output> {
    std::future::poll_fn(|cx| Poll::Ready(future.as_mut().poll(cx))).await
}

#[tokio::test]
async fn cancellation_and_queued_close_serialize_context_work_and_reject_late_calls() {
    struct DropWitness(Arc<Mutex<Vec<ThreadId>>>);

    impl Drop for DropWitness {
        fn drop(&mut self) {
            self.0.lock().unwrap().push(thread::current().id());
        }
    }

    let root = tempfile::tempdir().expect("sandbox root");
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let release_rx = Arc::new(Mutex::new(release_rx));
    let entries = Arc::new(AtomicUsize::new(0));
    let exits = Arc::new(AtomicUsize::new(0));
    let active = Arc::new(AtomicUsize::new(0));
    let maximum_active = Arc::new(AtomicUsize::new(0));
    let gate_timed_out = Arc::new(AtomicBool::new(false));
    let creation_threads = Arc::new(Mutex::new(Vec::new()));
    let drop_threads = Arc::new(Mutex::new(Vec::new()));
    let before_plugin: BeforePluginHook = {
        let release_rx = Arc::clone(&release_rx);
        let entries = Arc::clone(&entries);
        let exits = Arc::clone(&exits);
        let active = Arc::clone(&active);
        let maximum_active = Arc::clone(&maximum_active);
        let gate_timed_out = Arc::clone(&gate_timed_out);
        let creation_threads = Arc::clone(&creation_threads);
        let drop_threads = Arc::clone(&drop_threads);
        Arc::new(move |ctx| {
            creation_threads
                .lock()
                .unwrap()
                .push(thread::current().id());
            let witness = DropWitness(Arc::clone(&drop_threads));
            let witness_function = Function::new(ctx.clone(), move || {
                let _ = &witness;
            })
            .map_err(|error| error.to_string())?;
            ctx.globals()
                .set("__lifecycle_drop_witness", witness_function)
                .map_err(|error| error.to_string())?;

            let release_rx = Arc::clone(&release_rx);
            let entries = Arc::clone(&entries);
            let exits = Arc::clone(&exits);
            let active = Arc::clone(&active);
            let maximum_active = Arc::clone(&maximum_active);
            let gate_timed_out = Arc::clone(&gate_timed_out);
            let entered_tx = entered_tx.clone();
            let gate = Function::new(ctx.clone(), move || {
                let call = entries.fetch_add(1, Ordering::SeqCst);
                let concurrent = active.fetch_add(1, Ordering::SeqCst) + 1;
                maximum_active.fetch_max(concurrent, Ordering::SeqCst);
                if call == 0 {
                    let _ = entered_tx.send(thread::current().id());
                    if release_rx
                        .lock()
                        .unwrap()
                        .recv_timeout(Duration::from_secs(5))
                        .is_err()
                    {
                        gate_timed_out.store(true, Ordering::SeqCst);
                    }
                }
                exits.fetch_add(1, Ordering::SeqCst);
                active.fetch_sub(1, Ordering::SeqCst);
            })
            .map_err(|error| error.to_string())?;
            ctx.globals()
                .set("__lifecycle_test_gate", gate)
                .map_err(|error| error.to_string())
        })
    };
    let observations = Arc::new(Mutex::new(Vec::new()));
    let after_invocation: AfterInvocationHook = {
        let observations = Arc::clone(&observations);
        Arc::new(move |ctx, observation| {
            if observation.stage == InvocationStage::LegacyProbe {
                let probe_calls = ctx
                    .eval::<i32, _>("probeCalls")
                    .map_err(|error| error.to_string())?;
                observations.lock().unwrap().push((
                    observation.clone(),
                    probe_calls,
                    thread::current().id(),
                ));
            }
            Ok(())
        })
    };
    let executor = PluginExecutor::spawn(executor_config(
        root.path(),
        before_plugin,
        Some(after_invocation),
        None,
    ))
    .expect("spawn cancellation executor");
    let plugin = plugin(
        "cancel-close",
        r#"
            var probeCalls = 0;
            globalThis.__openusage_plugin = {
                probe() {
                    probeCalls += 1;
                    __lifecycle_test_gate();
                    return {
                        plan: String(probeCalls),
                        lines: [{ type: "text", label: "Probe", value: String(probeCalls) }]
                    };
                }
            };
        "#,
    );

    let first_executor = executor.clone();
    let first_plugin = plugin.clone();
    let first_caller = tokio::spawn(async move {
        first_executor
            .refresh(first_plugin, vec![AuthSource::Native])
            .await
    });
    let owner_thread =
        tokio::task::spawn_blocking(move || entered_rx.recv_timeout(Duration::from_secs(5)))
            .await
            .expect("barrier observer task completes")
            .expect("first probe entered its native barrier");

    let mut queued_refresh = Box::pin(executor.refresh(plugin.clone(), vec![AuthSource::Native]));
    assert!(poll_once(&mut queued_refresh).await.is_pending());
    let mut queued_close = Box::pin(executor.close());
    assert!(poll_once(&mut queued_close).await.is_pending());

    first_caller.abort();
    let cancelled = first_caller.await.expect_err("first caller was cancelled");
    assert!(cancelled.is_cancelled());
    release_tx
        .send(())
        .expect("release the owner-thread barrier");

    let queued_result = tokio::time::timeout(Duration::from_secs(5), queued_refresh.as_mut())
        .await
        .expect("queued refresh completes")
        .expect("queued refresh reply is delivered");
    assert_eq!(queued_result.outputs.len(), 1);
    assert_eq!(queued_result.outputs[0].plan.as_deref(), Some("2"));

    let close_poll = poll_once(&mut queued_close).await;
    let mut after_close = std::pin::pin!(executor.refresh(plugin, vec![AuthSource::Native]));
    let late_result = tokio::time::timeout(Duration::from_secs(5), after_close.as_mut())
        .await
        .expect("work submitted behind close is explicitly rejected");
    assert!(matches!(late_result, Err(ExecutorError::Closed)));
    let close_result = match close_poll {
        Poll::Ready(result) => result,
        Poll::Pending => tokio::time::timeout(Duration::from_secs(5), queued_close.as_mut())
            .await
            .expect("orderly close completes"),
    };
    close_result.expect("planned close is nonfatal");
    assert_eq!(*executor.failure_receiver().borrow(), None);
    assert_eq!(entries.load(Ordering::SeqCst), 2);
    assert_eq!(exits.load(Ordering::SeqCst), 2);
    assert_eq!(active.load(Ordering::SeqCst), 0);
    assert_eq!(maximum_active.load(Ordering::SeqCst), 1);
    assert!(!gate_timed_out.load(Ordering::SeqCst));
    assert_eq!(creation_threads.lock().unwrap().as_slice(), &[owner_thread]);
    assert_eq!(drop_threads.lock().unwrap().as_slice(), &[owner_thread]);
    let probes = observations.lock().unwrap();
    assert_eq!(probes.len(), 2);
    assert!(probes.iter().all(|(observation, _, thread)| {
        observation.outcome == InvocationOutcome::Succeeded && *thread == owner_thread
    }));
    assert_eq!(
        probes
            .iter()
            .map(|(_, calls, _)| *calls)
            .collect::<Vec<_>>(),
        vec![1, 2]
    );
}

#[test]
fn deferred_job_error_preserves_context_ownership() {
    let runtime = rquickjs::Runtime::new().expect("create QuickJS runtime");
    let context = rquickjs::Context::full(&runtime).expect("create QuickJS context");
    context.with(|ctx| {
        let job = ctx
            .eval::<Function, _>("() => { throw new Error('direct deferred failure'); }")
            .expect("create throwing JS function");
        job.defer(()).expect("enqueue throwing JS function");
    });
    let job_error = runtime
        .execute_pending_job()
        .expect_err("the deferred JavaScript error is a job exception");
    let message = job_error.0.with(|ctx| {
        ctx.catch()
            .as_object()
            .expect("job exception is an Error object")
            .get::<_, String>("message")
            .expect("error message")
    });
    assert_eq!(message, "direct deferred failure");
    drop(job_error);
    drop(context);
    drop(runtime);
}

#[tokio::test]
async fn javascript_job_errors_discard_sync_and_promise_candidates_without_running_abandoned_work()
{
    for mode in ["sync", "settled-promise", "pending-promise"] {
        let root = tempfile::tempdir().unwrap();
        let descriptors = Arc::new(Mutex::new(vec![
            descriptor("account-a", "subject-a", "A", true),
            descriptor("account-b", "subject-b", "B", true),
        ]));
        let should_fail = Arc::new(AtomicBool::new(true));
        let before_plugin: BeforePluginHook = {
            let descriptors = descriptors.clone();
            let should_fail = should_fail.clone();
            Arc::new(move |ctx| {
                install_descriptor_reader(ctx, descriptors.clone())?;
                let should_fail = should_fail.clone();
                let read = Function::new(ctx.clone(), move || should_fail.load(Ordering::SeqCst))
                    .map_err(|error| error.to_string())?;
                ctx.globals()
                    .set("__lifecycle_test_should_fail", read)
                    .map_err(|error| error.to_string())
            })
        };
        let observations = Arc::new(Mutex::new(Vec::new()));
        let after_invocation: AfterInvocationHook = {
            let observations = observations.clone();
            Arc::new(move |ctx, observation| {
                if observation.stage == InvocationStage::AccountProbe {
                    let calls = ctx
                        .eval::<i32, _>("probeCalls")
                        .map_err(|error| error.to_string())?;
                    let abandoned = ctx
                        .eval::<i32, _>("laterJobExecutions")
                        .map_err(|error| error.to_string())?;
                    observations
                        .lock()
                        .unwrap()
                        .push((observation.clone(), calls, abandoned));
                }
                Ok(())
            })
        };
        let executor = PluginExecutor::spawn(executor_config(
            root.path(),
            before_plugin,
            Some(after_invocation),
            None,
        ))
        .unwrap();
        let failure = executor.failure_receiver();
        let source = r#"
            var probeCalls = 0, laterJobExecutions = 0;
            globalThis.__openusage_plugin = {
                discoverAccounts() { return JSON.parse(__lifecycle_test_descriptors()); },
                probe(ctx) {
                    probeCalls++;
                    var result = {plan:String(probeCalls) + '|' + ctx.account.id,
                        lines:[{type:'text',label:'Probe',value:String(probeCalls)}]};
                    if (ctx.account.id !== 'account-a' || !__lifecycle_test_should_fail()) return result;
                    function schedule(resolve) {
                        queueMicrotask(function () { throw new Error('ordinary JavaScript job failure'); });
                        queueMicrotask(function () {
                            laterJobExecutions++;
                            try { throw new Error('handled later error'); } catch (_) {}
                            if (resolve) resolve(result);
                        });
                    }
                    if (__MODE__ === 'pending-promise') {
                        return new Promise(function (resolve) { schedule(resolve); });
                    }
                    schedule(null);
                    return __MODE__ === 'settled-promise' ? Promise.resolve(result) : result;
                }
            };
        "#.replace("__MODE__", &serde_json::to_string(mode).unwrap());
        let plugin = plugin("javascript-job", &source);
        let failed = executor
            .refresh(plugin.clone(), vec![AuthSource::Native])
            .await
            .unwrap();
        assert_eq!(failed.outputs.len(), 2, "{mode}");
        assert!(
            error_text(&failed.outputs[0]).contains("ordinary JavaScript job failure"),
            "{mode}"
        );
        assert_eq!(failed.outputs[0].account.id, "account-a");
        assert_eq!(failed.outputs[1].plan.as_deref(), Some("1|account-b"));
        should_fail.store(false, Ordering::SeqCst);
        let recovered = executor
            .refresh(plugin, vec![AuthSource::Native])
            .await
            .unwrap();
        assert_eq!(
            recovered.outputs[0].plan.as_deref(),
            Some("1|account-a"),
            "{mode}"
        );
        assert_eq!(recovered.outputs[1].plan.as_deref(), Some("2|account-b"));
        let stats = executor.stats().await.unwrap();
        let provider = &stats.providers["javascript-job"];
        for (probe_id, creations, retirements) in [("account-a", 2, 1), ("account-b", 1, 0)] {
            let stats = provider
                .accounts
                .iter()
                .find(|(key, _)| key.probe_id == probe_id)
                .unwrap()
                .1;
            assert_eq!(stats.runtime_creations, creations, "{mode}");
            assert_eq!(stats.runtime_retirements, retirements);
            assert_eq!(stats.probe_calls, 2);
        }
        {
            let observations = observations.lock().unwrap();
            assert_eq!(observations.len(), 4);
            assert!(
                matches!(observations[0].0.outcome, InvocationOutcome::Failed(ref message) if message.contains("ordinary JavaScript job failure"))
            );
            assert_eq!(
                observations
                    .iter()
                    .map(|(_, calls, _)| *calls)
                    .collect::<Vec<_>>(),
                vec![1, 1, 1, 2]
            );
            assert!(
                observations.iter().all(|(_, _, abandoned)| *abandoned == 0),
                "{mode}: abandoned jobs executed"
            );
        }
        assert!(
            failure.borrow().is_none(),
            "ordinary JS error is not owner failure"
        );
        executor.close().await.unwrap();
    }
}

#[tokio::test]
async fn decoding_accessors_finish_jobs_or_retire_before_publication() {
    for mode in ["legacy", "account", "discovery", "hydration"] {
        for fault in [
            "masked-getter-error",
            "nested-getter-error",
            "model-getter-error",
            "job-error",
            "getter-error",
            "benign-job",
        ] {
            if (mode == "discovery" && fault != "job-error" && fault != "getter-error")
                || (mode == "hydration"
                    && fault.contains("getter-error")
                    && fault != "getter-error")
            {
                continue;
            }
            let root = tempfile::tempdir().unwrap();
            let should_fail = Arc::new(AtomicBool::new(true));
            let completed_jobs = Arc::new(AtomicUsize::new(0));
            let initializations = Arc::new(AtomicUsize::new(0));
            let before_plugin: BeforePluginHook = {
                let should_fail = Arc::clone(&should_fail);
                let completed_jobs = Arc::clone(&completed_jobs);
                Arc::new(move |ctx| {
                    let index = initializations.fetch_add(1, Ordering::SeqCst);
                    ctx.globals()
                        .set("__decode_instance_index", index)
                        .map_err(|error| error.to_string())?;
                    let should_fail = Arc::clone(&should_fail);
                    let read =
                        Function::new(ctx.clone(), move || should_fail.load(Ordering::SeqCst))
                            .map_err(|error| error.to_string())?;
                    ctx.globals()
                        .set("__decode_should_fail", read)
                        .map_err(|error| error.to_string())?;
                    let completed_jobs = Arc::clone(&completed_jobs);
                    let record = Function::new(ctx.clone(), move || {
                        completed_jobs.fetch_add(1, Ordering::SeqCst);
                    })
                    .map_err(|error| error.to_string())?;
                    ctx.globals()
                        .set("__decode_record_job", record)
                        .map_err(|error| error.to_string())
                })
            };
            let executor =
                PluginExecutor::spawn(executor_config(root.path(), before_plugin, None, None))
                    .unwrap();
            let source = r#"
                var probeCalls = 0;
                function decodeEffect() {
                    if (!__decode_should_fail()) return;
                    if (__FAULT__.includes('getter-error')) {
                        queueMicrotask(__decode_record_job);
                        throw new Error('decode-boundary failure');
                    }
                    if (__FAULT__ === 'job-error') {
                        queueMicrotask(function () { throw new Error('decode-boundary failure'); });
                    }
                    queueMicrotask(__decode_record_job);
                }
                function handledNoise() {
                    try { throw new Error('later internally handled error'); } catch (_) {}
                }
                globalThis.__openusage_plugin = {
                    probe(ctx) {
                        probeCalls++;
                        return {
                            get plan() {
                                if (__FAULT__ === 'masked-getter-error' && ctx.account.id !== 'account-b') decodeEffect();
                                return String(probeCalls) + '|' + ctx.account.id;
                            },
                            get lines() {
                                if (__FAULT__ === 'masked-getter-error') {
                                    handledNoise();
                                } else if (__MODE__ !== 'discovery' && __MODE__ !== 'hydration' && ctx.account.id !== 'account-b') {
                                    if (__FAULT__ === 'nested-getter-error') {
                                        return [{type:'text',get label(){decodeEffect();return 'Probe';},
                                            get value(){handledNoise();return String(probeCalls);}}];
                                    }
                                    if (__FAULT__ === 'model-getter-error') {
                                        return [{type:'text',label:'Probe',value:String(probeCalls),modelBreakdown:[{
                                            model:'fixture',get tokens(){decodeEffect();return 1;},
                                            get percent(){handledNoise();return 100;}
                                        }]}];
                                    }
                                    decodeEffect();
                                }
                                return [{type:'text',label:'Probe',value:String(probeCalls)}];
                            }
                        };
                    }
                };
                if (__MODE__ !== 'legacy') {
                    globalThis.__openusage_plugin.discoverAccounts = function () {
                        return [{
                            get id() {
                                 if ((__MODE__ === 'discovery' && __decode_instance_index === 0)
                                     || (__MODE__ === 'hydration' && __decode_instance_index === 1)) decodeEffect();
                                 return 'account-a';
                             },
                            origin:'native'
                        }, {id:'account-b',origin:'native'}];
                    };
                }
            "#.replace("__MODE__", &serde_json::to_string(mode).unwrap())
                .replace("__FAULT__", &serde_json::to_string(fault).unwrap());
            let loaded = plugin("decode-boundary", &source);
            let first = executor
                .refresh(loaded.clone(), vec![AuthSource::Native])
                .await
                .unwrap();
            let benign = fault == "benign-job";
            let account_id = if mode == "legacy" || mode == "discovery" {
                "default"
            } else {
                "account-a"
            };
            assert_eq!(first.outputs[0].account.id, account_id);
            if benign {
                assert_eq!(
                    first.outputs[0].plan.as_deref(),
                    Some(format!("1|{account_id}").as_str())
                );
                assert_eq!(
                    completed_jobs.load(Ordering::SeqCst),
                    1,
                    "{mode}: decoding job was not completed"
                );
            } else {
                assert!(
                    if (mode == "discovery" || mode == "hydration") && fault == "getter-error" {
                        error_text(&first.outputs[0]).contains("missing id")
                    } else {
                        error_text(&first.outputs[0]).contains("decode-boundary failure")
                    },
                    "{mode}/{fault}: {:?}",
                    first.outputs[0]
                );
                assert_eq!(
                    completed_jobs.load(Ordering::SeqCst),
                    0,
                    "{mode}: abandoned job ran"
                );
            }
            if mode == "account" || mode == "hydration" {
                assert_eq!(first.outputs.len(), 2);
                assert_eq!(first.outputs[1].plan.as_deref(), Some("1|account-b"));
            }
            should_fail.store(false, Ordering::SeqCst);
            let recovered = executor
                .refresh(loaded, vec![AuthSource::Native])
                .await
                .unwrap();
            let recovered_id = if mode == "legacy" {
                "default"
            } else {
                "account-a"
            };
            let expected_count = if benign { 2 } else { 1 };
            assert_eq!(
                recovered.outputs[0].plan.as_deref(),
                Some(format!("{expected_count}|{recovered_id}").as_str()),
                "{mode}/{fault}"
            );
            if mode == "account" || mode == "hydration" {
                assert_eq!(recovered.outputs[1].plan.as_deref(), Some("2|account-b"));
            }
            assert_eq!(completed_jobs.load(Ordering::SeqCst), usize::from(benign));
            let stats = executor.stats().await.unwrap();
            let provider = &stats.providers["decode-boundary"];
            let affected = match mode {
                "legacy" => &provider.legacy,
                "discovery" => &provider.coordinator,
                _ => {
                    provider
                        .accounts
                        .iter()
                        .find(|(key, _)| key.probe_id == "account-a")
                        .unwrap()
                        .1
                }
            };
            assert_eq!(
                affected.runtime_creations,
                if benign { 1 } else { 2 },
                "{mode}/{fault}"
            );
            assert_eq!(affected.runtime_retirements, u64::from(!benign));
            assert!(executor.failure_receiver().borrow().is_none());
            executor.close().await.unwrap();
        }
    }
}

#[tokio::test]
async fn extreme_sparse_discovery_is_validation_error_before_filtering_or_hydration() {
    for (stage, enabled) in [
        ("coordinator", true),
        ("coordinator", false),
        ("hydration", true),
    ] {
        let root = tempfile::tempdir().unwrap();
        let bad = Arc::new(AtomicBool::new(true));
        let created = Arc::new(AtomicUsize::new(0));
        let descriptor_reads = Arc::new(AtomicUsize::new(0));
        let hook: BeforePluginHook = {
            let bad = Arc::clone(&bad);
            let descriptor_reads = Arc::clone(&descriptor_reads);
            Arc::new(move |ctx| {
                ctx.globals()
                    .set("__sparse_instance", created.fetch_add(1, Ordering::SeqCst))
                    .map_err(|error| error.to_string())?;
                let bad = Arc::clone(&bad);
                let read = Function::new(ctx.clone(), move || bad.load(Ordering::SeqCst))
                    .map_err(|error| error.to_string())?;
                ctx.globals()
                    .set("__sparse_bad", read)
                    .map_err(|error| error.to_string())?;
                let descriptor_reads = Arc::clone(&descriptor_reads);
                let record = Function::new(ctx.clone(), move || {
                    descriptor_reads.fetch_add(1, Ordering::SeqCst);
                })
                .map_err(|error| error.to_string())?;
                ctx.globals()
                    .set("__sparse_record_descriptor", record)
                    .map_err(|error| error.to_string())
            })
        };
        let executor =
            PluginExecutor::spawn(executor_config(root.path(), hook, None, None)).unwrap();
        let source = r#"
            var probes = 0;
            globalThis.__openusage_plugin = {
                discoverAccounts() {
                    if (__sparse_bad() && (__STAGE__ === 'coordinator' || __sparse_instance === 1)) {
                        var accounts = new Array(2147483648);
                        accounts[0] = {get id(){__sparse_record_descriptor();return 'account-a';}};
                        return accounts;
                    }
                    return [{id:'account-a',origin:'native'},{id:'account-b',origin:'native'}];
                },
                probe(ctx) {probes++;return {plan:String(probes)+'|'+ctx.account.id,lines:[{type:'text',label:'Probe',value:String(probes)}]};}
            };
        "#.replace("__STAGE__", &serde_json::to_string(stage).unwrap());
        let loaded = plugin("sparse-discovery", &source);
        let sources = if enabled {
            vec![AuthSource::Native]
        } else {
            vec![]
        };
        let first = executor.refresh(loaded.clone(), sources.clone()).await.expect("oversized discovery must be a provider/account validation error, not owner failure");
        assert!(error_text(&first.outputs[0]).contains("2147483648 accounts (max 32)"));
        assert_eq!(
            first.outputs[0].account.id,
            if stage == "coordinator" {
                "default"
            } else {
                "account-a"
            }
        );
        assert_eq!(descriptor_reads.load(Ordering::SeqCst), 0);
        assert!(executor.failure_receiver().borrow().is_none());
        if stage == "hydration" {
            assert_eq!(first.outputs[1].plan.as_deref(), Some("1|account-b"));
        }
        bad.store(false, Ordering::SeqCst);
        let recovered = executor.refresh(loaded, sources).await.unwrap();
        if enabled {
            assert_eq!(recovered.outputs[0].plan.as_deref(), Some("1|account-a"));
            assert_eq!(
                recovered.outputs[1].plan.as_deref(),
                Some(if stage == "hydration" {
                    "2|account-b"
                } else {
                    "1|account-b"
                })
            );
        } else {
            assert!(recovered.outputs.is_empty());
        }
        assert_eq!(descriptor_reads.load(Ordering::SeqCst), 0);
        assert!(executor.failure_receiver().borrow().is_none());
        executor.close().await.unwrap();
    }
}

#[tokio::test]
async fn malformed_result_structure_retires_but_empty_lines_and_handled_errors_retain() {
    for mode in ["legacy", "account"] {
        for fault in [
            "missing-lines",
            "null-lines",
            "string-lines",
            "invalid-element",
            "empty-lines",
            "handled-error",
        ] {
            let root = tempfile::tempdir().unwrap();
            let bad = Arc::new(AtomicBool::new(true));
            let jobs = Arc::new(AtomicUsize::new(0));
            let hook: BeforePluginHook = {
                let bad = Arc::clone(&bad);
                let jobs = Arc::clone(&jobs);
                Arc::new(move |ctx| {
                    let bad = Arc::clone(&bad);
                    let read = Function::new(ctx.clone(), move || bad.load(Ordering::SeqCst))
                        .map_err(|error| error.to_string())?;
                    ctx.globals()
                        .set("__structure_bad", read)
                        .map_err(|error| error.to_string())?;
                    let jobs = Arc::clone(&jobs);
                    let record = Function::new(ctx.clone(), move || {
                        jobs.fetch_add(1, Ordering::SeqCst);
                    })
                    .map_err(|error| error.to_string())?;
                    ctx.globals()
                        .set("__structure_record_job", record)
                        .map_err(|error| error.to_string())
                })
            };
            let executor =
                PluginExecutor::spawn(executor_config(root.path(), hook, None, None)).unwrap();
            let source = r#"
                var probes = 0;
                globalThis.__openusage_plugin = {probe(ctx){
                    probes++;
                    var malformed = __structure_bad() && ctx.account.id !== 'account-b';
                    var result = {get plan(){
                        if (malformed) queueMicrotask(__structure_record_job);
                        return String(probes)+'|'+ctx.account.id;
                    },lines:[{type:'text',label:'Probe',value:String(probes)}]};
                    if (malformed) {
                        if (__FAULT__ === 'missing-lines') delete result.lines;
                        if (__FAULT__ === 'null-lines') result.lines = null;
                        if (__FAULT__ === 'string-lines') result.lines = 'not an array';
                        if (__FAULT__ === 'invalid-element') result.lines = [null];
                        if (__FAULT__ === 'empty-lines') result.lines = [];
                        if (__FAULT__ === 'handled-error') result.lines = [{type:'badge',label:'Error',text:'handled provider response'}];
                    }
                    return result;
                }};
                if (__MODE__ === 'account') __openusage_plugin.discoverAccounts = function(){return [{id:'account-a',origin:'native'},{id:'account-b',origin:'native'}];};
            "#.replace("__MODE__", &serde_json::to_string(mode).unwrap()).replace("__FAULT__", &serde_json::to_string(fault).unwrap());
            let loaded = plugin("structure-boundary", &source);
            let retained = fault == "empty-lines" || fault == "handled-error";
            let first = executor
                .refresh(loaded.clone(), vec![AuthSource::Native])
                .await
                .unwrap();
            let expected_error = match fault {
                "invalid-element" => "invalid line at index 0",
                "empty-lines" => "no lines returned",
                "handled-error" => "handled provider response",
                _ => "missing lines",
            };
            assert_eq!(
                error_text(&first.outputs[0]),
                expected_error,
                "{mode}/{fault}"
            );
            assert_eq!(
                jobs.load(Ordering::SeqCst),
                usize::from(retained),
                "{mode}/{fault}: abandoned jobs"
            );
            if mode == "account" {
                assert_eq!(first.outputs[1].plan.as_deref(), Some("1|account-b"));
            }
            bad.store(false, Ordering::SeqCst);
            let recovered = executor
                .refresh(loaded, vec![AuthSource::Native])
                .await
                .unwrap();
            assert_eq!(
                plan_counter(&recovered.outputs[0]),
                if retained { 2 } else { 1 },
                "{mode}/{fault}"
            );
            if mode == "account" {
                assert_eq!(recovered.outputs[1].plan.as_deref(), Some("2|account-b"));
            }
            let stats = executor.stats().await.unwrap();
            let provider = &stats.providers["structure-boundary"];
            let affected = if mode == "legacy" {
                &provider.legacy
            } else {
                provider
                    .accounts
                    .iter()
                    .find(|(key, _)| key.probe_id == "account-a")
                    .unwrap()
                    .1
            };
            assert_eq!(affected.runtime_creations, if retained { 1 } else { 2 });
            assert_eq!(affected.runtime_retirements, u64::from(!retained));
            assert_eq!(jobs.load(Ordering::SeqCst), usize::from(retained));
            assert!(executor.failure_receiver().borrow().is_none());
            executor.close().await.unwrap();
        }
    }
}
