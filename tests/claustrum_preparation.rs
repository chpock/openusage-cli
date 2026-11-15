#![cfg(unix)]

#[path = "support/claustrum_peer.rs"]
mod claustrum_peer;
#[path = "support/hermetic.rs"]
mod hermetic;

use openusage_cli::claustrum;
use openusage_cli::config::AuthSource;
use openusage_cli::plugin_engine::executor::{
    PluginExecutor, PluginExecutorConfig, SandboxExecutorOptions,
};
use openusage_cli::plugin_engine::manifest::{LoadedPlugin, PluginManifest};
use serde_json::{Value, json};
use std::path::PathBuf;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

fn inventory(ids: &[&str]) -> Value {
    json!({"result": {
        "credentials": ids.iter().map(|id| json!({
            "id":id,"type":"oauth","auth_method":"oauth","refresh_adapter":"anthropic",
            "provider_ids":[],"operations":["read"],"categories":[],"serves":["anthropic"],
            "state":"active","record_version":1
        })).collect::<Vec<_>>(),
        "grants":1,"grant_tuples":[{"selector_kind":"category","selector":"llm-provider","operation":"read"}],
        "view":"enrolled"
    }})
}

fn fixture() -> LoadedPlugin {
    LoadedPlugin {
        manifest: PluginManifest {
            schema_version: 1, id: "claude".into(), name: "Scoped preparation fixture".into(),
            version: "1".into(), entry: "plugin.js".into(), icon: String::new(),
            brand_color: None, lines: Vec::new(), links: Vec::new(),
        },
        plugin_dir: PathBuf::new(), icon_data_url: String::new(),
        entry_script: r#"
            var probes = 0;
            globalThis.__openusage_plugin = {
                discoverAccounts(ctx) {
                    try {
                        return JSON.parse(ctx.host.claustrum.discoverAccounts()).map(account => ({
                            id:account.credentialId, origin:'claustrum', preparationRef:account.credentialId
                        }));
                    } catch (error) {
                        return [{id:'source-failure',origin:'claustrum',name:'Claustrum'}];
                    }
                },
                prepareAccount(ctx, descriptor) {
                    const sibling = descriptor.id === 'oauth:A' ? 'oauth:B' : 'oauth:A';
                    let denied = false;
                    try { ctx.host.claustrum.getCredential(sibling); }
                    catch (error) { denied = String(error).includes('was not discovered'); }
                    if (!denied) throw new Error('selected binding permitted its sibling');
                    return descriptor;
                },
                probe(ctx) {
                    const credential = JSON.parse(ctx.host.claustrum.getCredential(ctx.account.id));
                    probes++;
                    return {plan:credential.accessToken,lines:[{type:'text',label:'Probe',value:String(probes)}]};
                }
            };
        "#.into(),
    }
}

#[tokio::test]
async fn fresh_inventory_grants_only_selected_record_and_failure_preserves_dormant_state() {
    const CASE: &str =
        "fresh_inventory_grants_only_selected_record_and_failure_preserves_dormant_state";
    let Some(paths) = hermetic::enter(CASE) else {
        return;
    };
    let lists = Arc::new(AtomicUsize::new(0));
    let gets = Arc::new(AtomicUsize::new(0));
    let mut steps: Vec<claustrum_peer::PeerStep> = Vec::new();
    for round in 0..4 {
        let list_count = Arc::clone(&lists);
        steps.push((
            "credential.list_scoped",
            Box::new(move |params| {
                assert_eq!(params, json!({"enrollment_token":"a".repeat(64)}));
                list_count.fetch_add(1, Ordering::SeqCst);
                match round {
                    1 => json!({"result":{"error":{"code":"vault_locked","class":"transient"}}}),
                    3 => inventory(&["oauth:B"]),
                    _ => inventory(&["oauth:A", "oauth:B"]),
                }
            }),
        ));
        if round == 1 {
            continue;
        }
        let ids = if round == 3 {
            vec!["oauth:B"]
        } else {
            vec!["oauth:A", "oauth:B"]
        };
        for id in ids {
            let get_count = Arc::clone(&gets);
            steps.push(("credential.get_scoped",Box::new(move |params| {
                assert_eq!(params,json!({"credential_id":id,"enrollment_token":"a".repeat(64)}));
                get_count.fetch_add(1,Ordering::SeqCst);
                json!({"result":{"credential_id":id,"payload":format!("access-{id}-{round}").as_bytes().to_vec(),"record_version":7}})
            })));
        }
    }
    let peer = claustrum_peer::Peer::start(steps);
    let token_path = claustrum::token_path().unwrap();
    std::fs::create_dir_all(token_path.parent().unwrap()).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(
        token_path.parent().unwrap(),
        std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    std::fs::copy(peer.token(), &token_path).unwrap();
    unsafe {
        std::env::set_var("SUBC_CONNECTION_FILE", &peer.connection);
    }
    let executor = PluginExecutor::spawn(
        PluginExecutorConfig::new(&paths.app_data, "test")
            .with_sandbox(SandboxExecutorOptions::new(&paths.root)),
    )
    .unwrap();
    for round in 0..4 {
        let result = executor
            .refresh(fixture(), vec![AuthSource::Claustrum])
            .await
            .unwrap();
        if round == 1 {
            assert_eq!(result.outputs.len(), 1);
            assert_eq!(result.outputs[0].account.id, "source-failure");
            let output = serde_json::to_value(&result.outputs[0]).unwrap();
            assert_eq!(output["lines"][0]["label"], "Error");
            assert_eq!(output["plan"], Value::Null);
            assert_eq!(
                executor.stats().await.unwrap().providers["claude"]
                    .accounts
                    .len(),
                2,
                "a native source outage must not create a pseudo-account instance"
            );
        } else {
            assert_eq!(result.outputs.len(), if round == 3 { 1 } else { 2 });
            for output in &result.outputs {
                assert_eq!(
                    output.plan,
                    Some(format!("access-{}-{round}", output.account.id))
                );
                let value = serde_json::to_value(output).unwrap();
                assert_eq!(
                    value["lines"][0]["value"],
                    if round == 0 {
                        "1"
                    } else if round == 2 {
                        "2"
                    } else {
                        "3"
                    }
                );
                assert!(value.get("preparationRef").is_none());
            }
        }
        assert_eq!(
            lists.load(Ordering::SeqCst),
            round + 1,
            "only coordinator enumerates"
        );
        assert_eq!(gets.load(Ordering::SeqCst), [2, 2, 4, 5][round]);
    }
    let stats = executor.stats().await.unwrap();
    let provider = &stats.providers["claude"];
    assert_eq!(provider.coordinator.discovery_calls, 4);
    let b = provider
        .accounts
        .iter()
        .find(|(key, _)| key.probe_id == "oauth:B")
        .unwrap()
        .1;
    assert_eq!(
        (
            b.runtime_creations,
            b.discovery_calls,
            b.preparation_calls,
            b.probe_calls
        ),
        (1, 0, 3, 3)
    );
    std::fs::remove_file(&token_path).unwrap();
    let result = executor
        .refresh(fixture(), vec![AuthSource::Claustrum])
        .await
        .unwrap();
    assert!(
        result.outputs.is_empty(),
        "absent enrollment is authoritative removal, not an outage"
    );
    assert_eq!(lists.load(Ordering::SeqCst), 4);
    assert_eq!(gets.load(Ordering::SeqCst), 5);
    executor.close().await.unwrap();
    peer.task.join().unwrap();
}

#[tokio::test]
async fn native_failures_before_and_during_rpc_preserve_bounded_dormant_accounts() {
    const CASE: &str = "native_failures_before_and_during_rpc_preserve_bounded_dormant_accounts";
    let Some(paths) = hermetic::enter(CASE) else {
        return;
    };
    let lists = Arc::new(AtomicUsize::new(0));
    let mut steps: Vec<claustrum_peer::PeerStep> = Vec::new();
    for failure in [false, true, false] {
        let lists = Arc::clone(&lists);
        steps.push((
            "credential.list_scoped",
            Box::new(move |params| {
                assert_eq!(params, json!({"enrollment_token":"a".repeat(64)}));
                lists.fetch_add(1, Ordering::SeqCst);
                if failure {
                    return json!({"result":{"error":{"code":"vault_locked","class":"transient"}}});
                }
                let ids = (0..32)
                    .map(|index| format!("oauth:bounded-{index}"))
                    .collect::<Vec<_>>();
                inventory(&ids.iter().map(String::as_str).collect::<Vec<_>>())
            }),
        ));
    }
    let peer = claustrum_peer::Peer::start(steps);
    let token_path = claustrum::token_path().unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir_all(token_path.parent().unwrap()).unwrap();
    std::fs::set_permissions(
        token_path.parent().unwrap(),
        std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    std::fs::copy(peer.token(), &token_path).unwrap();
    let enrollment = std::fs::read(&token_path).unwrap();
    unsafe {
        std::env::set_var("SUBC_CONNECTION_FILE", &peer.connection);
    }
    let mut plugin = fixture();
    plugin.entry_script = r#"
        var probes = 0;
        globalThis.__openusage_plugin = {
            discoverAccounts(ctx) {
                try {
                    return JSON.parse(ctx.host.claustrum.discoverAccounts()).map(account => ({
                        id:account.credentialId,origin:'claustrum',preparationRef:account.credentialId
                    }));
                } catch (error) {
                    return Array.from({length:31},(_,index) => ({id:'native-' + index})).concat([
                        {id:'source-failure',origin:'claustrum',name:'Claustrum'}
                    ]);
                }
            },
            prepareAccount(ctx,descriptor) { return descriptor; },
            probe() { probes++; return {plan:String(probes),lines:[{type:'text',label:'Probe',value:String(probes)}]}; }
        };
    "#.into();
    let executor = PluginExecutor::spawn(
        PluginExecutorConfig::new(&paths.app_data, "test")
            .with_sandbox(SandboxExecutorOptions::new(&paths.root)),
    )
    .unwrap();
    for round in 0..5 {
        if round == 2 {
            std::fs::write(&token_path, b"{invalid enrollment").unwrap();
        }
        if round == 3 {
            std::fs::write(&token_path, &enrollment).unwrap();
        }
        if round == 4 {
            std::fs::remove_file(&token_path).unwrap();
        }
        let result = executor
            .refresh(
                plugin.clone(),
                vec![AuthSource::Native, AuthSource::Claustrum],
            )
            .await
            .unwrap();
        let stats = executor.stats().await.unwrap();
        let stats = &stats.providers["claude"];
        assert_eq!(lists.load(Ordering::SeqCst), [1, 2, 2, 3, 3][round]);
        assert_eq!(stats.accounts.len(), [32, 63, 63, 32, 0][round]);
        if round == 1 || round == 2 {
            assert_eq!(result.outputs.len(), 32);
            assert_eq!(
                result
                    .outputs
                    .iter()
                    .filter(|output| output.account.origin == "claustrum")
                    .count(),
                1
            );
            assert_eq!(result.outputs.last().unwrap().account.id, "source-failure");
            assert!(result.outputs.last().unwrap().plan.is_none());
            for (key, account) in &stats.accounts {
                if key.origin == "claustrum" {
                    assert_eq!(
                        (
                            account.runtime_creations,
                            account.runtime_retirements,
                            account.preparation_calls,
                            account.probe_calls
                        ),
                        (1, 0, 1, 1)
                    );
                }
            }
            println!(
                "dormant_scope_cost {}",
                json!({
                    "round":round,"liveAndDormantAccounts":stats.accounts.len(),
                    "totalRuntimes":stats.accounts.len()+1,"totalHeapBytes":stats.active_runtime_memory_bytes,
                    "inventoryRpcs":lists.load(Ordering::SeqCst),"credentialRpcs":0
                })
            );
        } else if round < 4 {
            assert_eq!(result.outputs.len(), 32);
            assert!(
                result.outputs.iter().all(
                    |output| output.plan.as_deref() == Some(if round == 0 { "1" } else { "2" })
                )
            );
        } else {
            assert!(result.outputs.is_empty());
            assert_eq!(stats.retired_accounts.runtime_creations, 63);
            assert_eq!(stats.retired_accounts.runtime_retirements, 63);
        }
    }
    executor.close().await.unwrap();
    peer.task.join().unwrap();
}

#[tokio::test]
async fn dormant_account_subscriptions_do_not_repeat_a_consumed_file_change() {
    use openusage_cli::daemon::DaemonState;
    use openusage_cli::restart_watcher::{self, ProviderWatchCommand, ProviderWatchEvent};
    use std::os::unix::fs::PermissionsExt;
    use std::time::Duration;

    let Some(paths) =
        hermetic::enter("dormant_account_subscriptions_do_not_repeat_a_consumed_file_change")
    else {
        return;
    };
    let dependency = paths.root.join("dormant-only");
    std::fs::write(&dependency, "present").unwrap();
    let lists = Arc::new(AtomicUsize::new(0));
    let gets = Arc::new(AtomicUsize::new(0));
    let mut steps: Vec<claustrum_peer::PeerStep> = Vec::new();
    for round in 0..4 {
        let lists = lists.clone();
        steps.push((
            "credential.list_scoped",
            Box::new(move |_| {
                lists.fetch_add(1, Ordering::SeqCst);
                if round == 0 {
                    inventory(&["oauth:A"])
                } else {
                    json!({"result":{"error":{"code":"vault_locked","class":"transient"}}})
                }
            }),
        ));
        if round == 0 {
            let gets = gets.clone();
            steps.push(("credential.get_scoped", Box::new(move |params| {
                assert_eq!(params["credential_id"], "oauth:A");
                gets.fetch_add(1, Ordering::SeqCst);
                json!({"result":{"credential_id":"oauth:A","payload":b"synthetic-token".to_vec(),"record_version":1}})
            })));
        }
    }
    let peer = claustrum_peer::Peer::start(steps);
    let token_path = claustrum::token_path().unwrap();
    std::fs::create_dir_all(token_path.parent().unwrap()).unwrap();
    std::fs::set_permissions(
        token_path.parent().unwrap(),
        std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    std::fs::copy(peer.token(), token_path).unwrap();
    unsafe {
        std::env::set_var("SUBC_CONNECTION_FILE", &peer.connection);
    }
    let executor = PluginExecutor::spawn(
        PluginExecutorConfig::new(&paths.app_data, "test")
            .with_sandbox(SandboxExecutorOptions::new(&paths.root)),
    )
    .unwrap();
    let mut plugin = fixture();
    plugin.entry_script = plugin.entry_script.replace(
        "probes++;",
        "ctx.host.fs.subscribeFile('~/dormant-only'); probes++;",
    );
    let (actor_tx, mut events, actor_task) = restart_watcher::spawn_provider_watch_actor().unwrap();
    let (command_tx, mut commands) = tokio::sync::mpsc::unbounded_channel::<ProviderWatchCommand>();
    let (observed_tx, mut observed) = tokio::sync::mpsc::unbounded_channel();
    let bridge = tokio::spawn(async move {
        while let Some(command) = commands.recv().await {
            if let ProviderWatchCommand::ReplaceProvider { files, .. } = &command {
                observed_tx.send(files.clone()).unwrap();
            }
            actor_tx.send(command).unwrap();
        }
    });
    let daemon = DaemonState::new(vec![plugin], executor.clone(), Some(command_tx));
    assert_eq!(daemon.refresh(None).await.unwrap().len(), 1);
    let initial = observed.recv().await.unwrap();
    assert!(
        initial
            .iter()
            .any(|sub| sub.path == dependency && sub.existed_at_declaration)
    );
    std::fs::remove_file(&dependency).unwrap();
    let ProviderWatchEvent::ProvidersChanged(providers) =
        tokio::time::timeout(Duration::from_secs(5), events.recv())
            .await
            .unwrap()
            .unwrap();
    assert_eq!(providers, vec!["claude"]);

    let mut spurious_events = 0;
    let mut stale_declarations = 0;
    for _ in 0..2 {
        let outputs = daemon.refresh(Some(vec!["claude".into()])).await.unwrap();
        assert_eq!(outputs.len(), 1);
        assert_eq!(outputs[0].account.id, "source-failure");
        let files = observed.recv().await.unwrap();
        let retained = files
            .iter()
            .find(|sub| sub.path == dependency)
            .expect("dormant account dependency must remain watched");
        stale_declarations += usize::from(retained.existed_at_declaration);
        if let Ok(event) = tokio::time::timeout(Duration::from_millis(1500), events.recv()).await {
            let ProviderWatchEvent::ProvidersChanged(providers) = event.unwrap();
            assert_eq!(providers, vec!["claude"]);
            spurious_events += 1;
        }
    }
    std::fs::write(&dependency, "recreated while unavailable").unwrap();
    let ProviderWatchEvent::ProvidersChanged(providers) =
        tokio::time::timeout(Duration::from_secs(5), events.recv())
            .await
            .unwrap()
            .unwrap();
    assert_eq!(providers, vec!["claude"]);
    daemon.refresh(Some(vec!["claude".into()])).await.unwrap();
    let recreated = observed.recv().await.unwrap();
    assert!(
        recreated
            .iter()
            .any(|sub| sub.path == dependency && sub.existed_at_declaration),
        "a dormant dependency must observe recreation, not hard-code absence"
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(1500), events.recv())
            .await
            .is_err(),
        "the consumed recreation must not manufacture another change"
    );
    let stats = executor.stats().await.unwrap();
    let account = stats.providers["claude"].accounts.values().next().unwrap();
    assert_eq!(
        (
            account.runtime_creations,
            account.preparation_calls,
            account.probe_calls
        ),
        (1, 1, 1)
    );
    assert_eq!(
        (lists.load(Ordering::SeqCst), gets.load(Ordering::SeqCst)),
        (4, 1)
    );
    executor.close().await.unwrap();
    peer.task.join().unwrap();
    bridge.abort();
    actor_task.abort();
    assert_eq!(
        spurious_events, 0,
        "a consumed deletion must not manufacture repeated provider refreshes during an outage"
    );
    assert_eq!(
        stale_declarations, 0,
        "dormant paths must carry fresh existence observations"
    );
}
