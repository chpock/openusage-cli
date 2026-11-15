#[allow(dead_code)]
#[path = "support/claustrum_peer.rs"]
mod claustrum_peer;
#[path = "support/hermetic.rs"]
mod hermetic;

use hermetic::HermeticPaths;
use openusage_cli::{
    config::AuthSource,
    plugin_engine::{
        executor::{
            PluginExecutor, PluginExecutorConfig, ProviderRuntimeStats, SandboxExecutorOptions,
        },
        manifest::{LoadedPlugin, PluginManifest},
        runtime::{MetricLine, PluginOutput},
    },
};
use rquickjs::Function;
use serde_json::{Value, json};
use std::{
    fs,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    sync::{
        Arc,
        atomic::{AtomicI64, AtomicUsize, Ordering},
    },
    time::Instant,
};

fn inventory(accounts: usize) -> Value {
    json!({"result":{
        "credentials":(0..accounts).map(|index| json!({
            "id":format!("oauth:anthropic:cost-{index}"),
            "type":"oauth","auth_method":"oauth","refresh_adapter":"anthropic",
            "categories":["llm-provider"],"serves":["anthropic"],"provider_ids":[],
            "state":"active","record_version":1,"operations":["read"]
        })).collect::<Vec<_>>(),
        "grants":1,"grant_tuples":[{"selector_kind":"category","selector":"llm-provider","operation":"read"}],
        "view":"scoped"
    }})
}

fn list_step(accounts: usize, lists: &Arc<AtomicUsize>) -> claustrum_peer::PeerStep {
    let lists = lists.clone();
    (
        "credential.list_scoped",
        Box::new(move |params| {
            assert_eq!(params["enrollment_token"], "a".repeat(64));
            lists.fetch_add(1, Ordering::SeqCst);
            inventory(accounts)
        }),
    )
}

fn peer(
    accounts: usize,
    rounds: usize,
    lists: Arc<AtomicUsize>,
    reads: Arc<AtomicUsize>,
) -> claustrum_peer::Peer {
    let mut steps = Vec::new();
    for _ in 0..rounds {
        steps.push(list_step(accounts, &lists));
        for index in 0..accounts {
            let reads = reads.clone();
            steps.push((
                "credential.get_scoped",
                Box::new(move |params| {
                    let id = format!("oauth:anthropic:cost-{index}");
                    assert_eq!(params["credential_id"], id);
                    assert_eq!(params["enrollment_token"], "a".repeat(64));
                    reads.fetch_add(1, Ordering::SeqCst);
                    json!({"result":{
                        "credential_id":id,"payload":format!("synthetic-{index}").as_bytes(),
                        "record_version":1,"expires_at_ms":4_102_444_800_000_i64
                    }})
                }),
            ));
        }
    }
    claustrum_peer::Peer::start(steps)
}

fn install_peer(paths: &HermeticPaths, peer: &claustrum_peer::Peer) {
    let token = openusage_cli::claustrum::token_path().unwrap();
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(token.parent().unwrap())
        .unwrap();
    fs::copy(peer.token(), &token).unwrap();
    fs::set_permissions(token, fs::Permissions::from_mode(0o600)).unwrap();
    let connection = paths.root.join(".run/subc-connection.json");
    fs::copy(&peer.connection, &connection).unwrap();
    fs::set_permissions(connection, fs::Permissions::from_mode(0o600)).unwrap();
}

fn plugin() -> LoadedPlugin {
    LoadedPlugin {
        manifest: PluginManifest {
            schema_version:1, id:"claude".into(), name:"Cost fixture".into(), version:"test".into(),
            entry:"plugin.js".into(), icon:"icon.svg".into(), brand_color:None, lines:Vec::new(), links:Vec::new(),
        },
        plugin_dir:std::path::PathBuf::new(), icon_data_url:String::new(),
        entry_script:r#"
            (function () {
                var probes = 0, fetches = 0, lastFetch = null, routes = {};
                globalThis.__openusage_plugin = {
                    discoverAccounts: function (ctx) {
                        routes = {};
                        return JSON.parse(ctx.host.claustrum.discoverAccounts()).map(function (entry) {
                            routes[entry.credentialId] = true;
                            return {id:entry.credentialId,origin:'claustrum',preparationRef:entry.credentialId};
                        });
                    },
                    prepareAccount: function (ctx, descriptor) {
                        if (descriptor.origin !== 'claustrum' || descriptor.preparationRef !== ctx.account.id) throw 'Invalid selected fixture account';
                        routes = {};
                        routes[descriptor.id] = true;
                        return descriptor;
                    },
                    probe: function (ctx) {
                        if (!routes[ctx.account.id]) throw 'Account was not hydrated';
                        var credential = JSON.parse(ctx.host.claustrum.getCredential(ctx.account.id));
                        if (!credential.accessToken) throw 'Missing fixture credential';
                        probes++;
                        if (lastFetch === null || Date.now() - lastFetch >= 300000) {
                            __fixture_usage_fetch();
                            lastFetch = Date.now();
                            fetches++;
                        }
                        return {lines:[
                            {type:'text',label:'Probe',value:String(probes)},
                            {type:'text',label:'Fetch',value:String(fetches)}
                        ]};
                    }
                };
            })();
        "#.into(),
    }
}

fn text<'a>(output: &'a PluginOutput, label: &str) -> &'a str {
    output
        .lines
        .iter()
        .find_map(|line| match line {
            MetricLine::Text {
                label: actual,
                value,
                ..
            } if actual == label => Some(value.as_str()),
            _ => None,
        })
        .unwrap_or_else(|| panic!("missing {label}: {output:?}"))
}

fn report(
    phase: &str,
    accounts: usize,
    rounds: usize,
    elapsed: &[u128],
    stats: &ProviderRuntimeStats,
    counters: [usize; 3],
) {
    let [lists, reads, usage] = counters;
    println!(
        "persistent_runtime_cost {}",
        json!({
            "phase":phase,"accounts":accounts,"rounds":rounds,"listScoped":lists,"getScoped":reads,
            "syntheticUsageFetches":usage,"elapsedMicros":elapsed,
            "coordinatorCreations":stats.coordinator.runtime_creations,
            "coordinatorDiscoveries":stats.coordinator.discovery_calls,
            "coordinatorHeapBytes":stats.coordinator.current_runtime_memory_bytes,
            "totalHeapBytes":stats.active_runtime_memory_bytes,
            "accountStats":stats.accounts.iter().map(|(key, value)| json!({
                "identity":format!("{key:?}"),"creations":value.runtime_creations,
                "discoveries":value.discovery_calls,"preparations":value.preparation_calls,"probes":value.probe_calls,
                "heapBytes":value.current_runtime_memory_bytes
            })).collect::<Vec<_>>()
        })
    );
}

#[test]
fn authenticated_persistent_cost_and_aggressive_window_1_4_32_accounts() {
    let Some(paths) =
        hermetic::enter("authenticated_persistent_cost_and_aggressive_window_1_4_32_accounts")
    else {
        return;
    };
    const NORMAL: usize = 3;
    const RETRIES: usize = 30;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    for accounts in [1, 4, 32] {
        let lists = Arc::new(AtomicUsize::new(0));
        let reads = Arc::new(AtomicUsize::new(0));
        let usage = Arc::new(AtomicUsize::new(0));
        let initializations = Arc::new(AtomicUsize::new(0));
        let clock = Arc::new(AtomicI64::new(0));
        let peer = peer(accounts, NORMAL + RETRIES, lists.clone(), reads.clone());
        install_peer(&paths, &peer);
        let js_clock = clock.clone();
        let native_clock = clock.clone();
        let fetches = usage.clone();
        let creations = initializations.clone();
        let sandbox = SandboxExecutorOptions::new(&paths.root)
            .with_before_plugin(Arc::new(move |ctx| {
                creations.fetch_add(1, Ordering::SeqCst);
                let clock = js_clock.clone();
                let now = Function::new(ctx.clone(), move || clock.load(Ordering::SeqCst))
                    .map_err(|error| error.to_string())?;
                ctx.globals()
                    .set("__fixture_now_ms", now)
                    .map_err(|error| error.to_string())?;
                let fetches = fetches.clone();
                let fetch = Function::new(ctx.clone(), move || {
                    fetches.fetch_add(1, Ordering::SeqCst);
                })
                .map_err(|error| error.to_string())?;
                ctx.globals()
                    .set("__fixture_usage_fetch", fetch)
                    .map_err(|error| error.to_string())?;
                ctx.eval::<(), _>("Date.now = function () { return __fixture_now_ms(); };")
                    .map_err(|error| error.to_string())
            }))
            .with_now_ms(Arc::new(move || native_clock.load(Ordering::SeqCst)));
        let executor = PluginExecutor::spawn(
            PluginExecutorConfig::new(&paths.app_data, "test").with_sandbox(sandbox),
        )
        .unwrap();
        let plugin = plugin();
        let mut elapsed = Vec::new();
        for round in 0..NORMAL + RETRIES {
            let now = if round < NORMAL {
                round as i64 * 300_000
            } else {
                (NORMAL as i64 - 1) * 300_000 + (round - NORMAL + 1) as i64 * 10_000
            };
            clock.store(now, Ordering::SeqCst);
            let started = Instant::now();
            let result = runtime
                .block_on(executor.refresh(plugin.clone(), vec![AuthSource::Claustrum]))
                .unwrap();
            elapsed.push(started.elapsed().as_micros());
            assert_eq!(result.outputs.len(), accounts, "{result:?}");
            let expected_fetches = if round < NORMAL {
                round + 1
            } else if round + 1 == NORMAL + RETRIES {
                NORMAL + 1
            } else {
                NORMAL
            };
            for output in &result.outputs {
                assert_eq!(text(output, "Probe"), (round + 1).to_string());
                assert_eq!(text(output, "Fetch"), expected_fetches.to_string());
            }
            assert_eq!(initializations.load(Ordering::SeqCst), accounts + 1);
            assert_eq!(lists.load(Ordering::SeqCst), round + 1);
            assert_eq!(reads.load(Ordering::SeqCst), (round + 1) * accounts);
            assert_eq!(usage.load(Ordering::SeqCst), expected_fetches * accounts);
            if round + 1 == NORMAL || round + 1 == NORMAL + RETRIES {
                let stats = runtime.block_on(executor.stats()).unwrap();
                let stats = &stats.providers["claude"];
                assert_eq!(stats.coordinator.runtime_creations, 1);
                assert_eq!(stats.coordinator.discovery_calls, (round + 1) as u64);
                assert_eq!(stats.accounts.len(), accounts);
                for value in stats.accounts.values() {
                    assert_eq!(value.runtime_creations, 1);
                    assert_eq!(value.discovery_calls, 0);
                    assert_eq!(value.preparation_calls, (round + 1) as u64);
                    assert_eq!(value.probe_calls, (round + 1) as u64);
                    assert!(
                        value
                            .current_runtime_memory_bytes
                            .is_some_and(|bytes| bytes > 0)
                    );
                }
                let phase = if round + 1 == NORMAL {
                    "normal"
                } else {
                    "normal_plus_aggressive"
                };
                report(
                    phase,
                    accounts,
                    round + 1,
                    &elapsed,
                    stats,
                    [
                        lists.load(Ordering::SeqCst),
                        reads.load(Ordering::SeqCst),
                        usage.load(Ordering::SeqCst),
                    ],
                );
            }
        }
        runtime.block_on(executor.close()).unwrap();
        peer.task.join().unwrap();
    }
}
