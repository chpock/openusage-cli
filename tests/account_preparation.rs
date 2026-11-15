use openusage_cli::config::AuthSource;
use openusage_cli::plugin_engine::executor::{
    PluginExecutor, PluginExecutorConfig, SandboxExecutorOptions,
};
use openusage_cli::plugin_engine::manifest::{LoadedPlugin, PluginManifest};
use openusage_cli::plugin_engine::runtime::{MetricLine, PluginOutput};
use std::path::PathBuf;

fn plugin(preparation: &str) -> LoadedPlugin {
    LoadedPlugin {
        manifest: PluginManifest {
            schema_version: 1,
            id: "preparation".into(),
            name: "Preparation fixture".into(),
            version: "1".into(),
            entry: "plugin.js".into(),
            icon: String::new(),
            brand_color: None,
            lines: Vec::new(),
            links: Vec::new(),
        },
        plugin_dir: PathBuf::new(),
        icon_data_url: String::new(),
        entry_script: format!(
            r#"
            var discoveries = 0, preparations = 0, probes = 0;
            globalThis.__openusage_plugin = {{
                discoverAccounts() {{
                    discoveries++;
                    return [{{id:'A',preparationRef:'source-A'}},{{id:'B',preparationRef:'source-B'}}];
                }},
                {preparation}
                probe(ctx) {{
                    probes++;
                    return {{plan: JSON.stringify([discoveries, preparations, probes]), lines:[{{type:'text',label:'Probe',value:String(probes)}}]}};
                }}
            }};
        "#
        ),
    }
}

fn has_error(output: &PluginOutput) -> bool {
    output
        .lines
        .iter()
        .any(|line| matches!(line, MetricLine::Badge {label, ..} if label == "Error"))
}

#[tokio::test]
async fn selected_preparation_replaces_local_discovery_and_preserves_private_instance_state() {
    let root = tempfile::tempdir().unwrap();
    let executor = PluginExecutor::spawn(
        PluginExecutorConfig::new(root.path(), "test")
            .with_sandbox(SandboxExecutorOptions::new(root.path())),
    )
    .unwrap();
    let plugin = plugin(
        r#"
        prepareAccount(ctx, descriptor) {
            preparations++;
            if (JSON.stringify(Object.keys(ctx.account)) !== '["id"]') throw 'unexpected account fields';
            if (ctx.account.id !== descriptor.id) throw 'wrong selected context';
            if (descriptor.preparationRef !== 'source-' + descriptor.id) throw 'wrong source';
            return Promise.resolve(Object.assign({}, descriptor, {name:'local metadata',isActive:false}));
        },
    "#,
    );
    for round in 1..=2 {
        let result = executor
            .refresh(plugin.clone(), vec![AuthSource::Native])
            .await
            .unwrap();
        assert_eq!(result.outputs.len(), 2);
        for output in &result.outputs {
            assert_eq!(
                output.plan.as_deref(),
                Some(format!("[0,{round},{round}]").as_str())
            );
            assert_eq!(output.account.name, None);
            assert!(output.account.is_active);
        }
    }
    let stats = executor.stats().await.unwrap();
    let stats = &stats.providers["preparation"];
    assert_eq!(stats.coordinator.discovery_calls, 2);
    for stats in stats.accounts.values() {
        assert_eq!(stats.discovery_calls, 0);
        assert_eq!(stats.runtime_creations, 1);
        assert_eq!(stats.runtime_retirements, 0);
    }
    executor.close().await.unwrap();
}

#[tokio::test]
async fn malformed_preparation_retires_only_its_account_without_discovery_fallback() {
    for body in [
        "return null;",
        "return undefined;",
        "return [];",
        "return 7;",
        "return Object.assign({}, descriptor, {id:'wrong'});",
        "return Object.assign({}, descriptor, {origin:'pi'});",
        "return Object.assign({}, descriptor, {preparationRef:'wrong'});",
        "return Promise.reject(new Error('preparation rejected'));",
        "return new Promise(function () {});",
    ] {
        let root = tempfile::tempdir().unwrap();
        let executor = PluginExecutor::spawn(
            PluginExecutorConfig::new(root.path(), "test")
                .with_sandbox(SandboxExecutorOptions::new(root.path())),
        )
        .unwrap();
        let plugin = plugin(&format!(
            r#"
            prepareAccount(ctx, descriptor) {{
                preparations++;
                if (ctx.account.id === 'A') {{ {body} }}
                return descriptor;
            }},
        "#
        ));
        for round in 1..=2 {
            let result = executor
                .refresh(plugin.clone(), vec![AuthSource::Native])
                .await
                .unwrap();
            let a = result
                .outputs
                .iter()
                .find(|out| out.account.id == "A")
                .unwrap();
            let b = result
                .outputs
                .iter()
                .find(|out| out.account.id == "B")
                .unwrap();
            assert!(has_error(a), "preparation unexpectedly accepted: {body}");
            assert_eq!(
                b.plan.as_deref(),
                Some(format!("[0,{round},{round}]").as_str())
            );
        }
        let stats = executor.stats().await.unwrap();
        let stats = &stats.providers["preparation"].accounts;
        let a = stats.iter().find(|(key, _)| key.probe_id == "A").unwrap().1;
        let b = stats.iter().find(|(key, _)| key.probe_id == "B").unwrap().1;
        assert_eq!(
            (a.runtime_creations, a.runtime_retirements, a.probe_calls),
            (2, 2, 0)
        );
        assert_eq!(
            (b.runtime_creations, b.runtime_retirements, b.probe_calls),
            (1, 0, 2)
        );
        executor.close().await.unwrap();
    }
}

#[tokio::test]
async fn declared_invalid_preparation_never_falls_back_to_discovery() {
    for declaration in [
        "prepareAccount:null,",
        "prepareAccount:undefined,",
        "prepareAccount:7,",
        "get prepareAccount(){throw new Error('preparation accessor failed');},",
    ] {
        let root = tempfile::tempdir().unwrap();
        let executor = PluginExecutor::spawn(
            PluginExecutorConfig::new(root.path(), "test")
                .with_sandbox(SandboxExecutorOptions::new(root.path())),
        )
        .unwrap();
        let result = executor
            .refresh(plugin(declaration), vec![AuthSource::Native])
            .await
            .unwrap();
        assert_eq!(result.outputs.len(), 2);
        assert!(
            result.outputs.iter().all(has_error),
            "declaration accepted: {declaration}"
        );
        let stats = executor.stats().await.unwrap();
        assert_eq!(
            stats.providers["preparation"].coordinator.discovery_calls,
            1
        );
        assert!(stats.providers["preparation"].accounts.values().all(
            |stats| stats.discovery_calls == 0
                && stats.probe_calls == 0
                && stats.runtime_retirements == 1
        ));
        executor.close().await.unwrap();
    }
}

#[tokio::test]
async fn stable_physical_selection_changes_retire_only_the_selected_instance_not_public_identity() {
    use std::sync::{
        Arc,
        atomic::{AtomicI64, Ordering},
    };
    let root = tempfile::tempdir().unwrap();
    let revision = Arc::new(AtomicI64::new(0));
    let clock = Arc::clone(&revision);
    let executor =
        PluginExecutor::spawn(PluginExecutorConfig::new(root.path(), "test").with_sandbox(
            SandboxExecutorOptions::new(root.path()).with_before_plugin(Arc::new(move |ctx| {
                let revision = Arc::clone(&clock);
                let read =
                    rquickjs::Function::new(ctx.clone(), move || revision.load(Ordering::SeqCst))
                        .map_err(|error| error.to_string())?;
                ctx.globals()
                    .set("__revision", read)
                    .map_err(|error| error.to_string())
            })),
        ))
        .unwrap();
    let mut fixture =
        plugin("prepareAccount(ctx, descriptor) { preparations++; return descriptor; },");
    fixture.entry_script = fixture.entry_script.replace(
        "preparationRef:'source-A'",
        "preparationRef:'source-A-' + __revision()",
    );
    let mut public_ids = None;
    for (round, current) in [0, 0, 1, 1].into_iter().enumerate() {
        revision.store(current, Ordering::SeqCst);
        let result = executor
            .refresh(fixture.clone(), vec![AuthSource::Native])
            .await
            .unwrap();
        let ids = result
            .outputs
            .iter()
            .map(|output| output.account.id.clone())
            .collect::<Vec<_>>();
        if let Some(expected) = &public_ids {
            assert_eq!(&ids, expected);
        } else {
            public_ids = Some(ids);
        }
        assert_eq!(
            result.outputs[0].plan.as_deref(),
            Some(if round % 2 == 0 { "[0,1,1]" } else { "[0,2,2]" })
        );
        assert_eq!(
            result.outputs[1].plan.as_deref(),
            Some(format!("[0,{},{0}]", round + 1).as_str())
        );
    }
    let stats = executor.stats().await.unwrap();
    let accounts = &stats.providers["preparation"].accounts;
    let a = accounts
        .iter()
        .find(|(key, _)| key.probe_id == "A")
        .unwrap()
        .1;
    let b = accounts
        .iter()
        .find(|(key, _)| key.probe_id == "B")
        .unwrap()
        .1;
    assert_eq!((a.runtime_creations, a.runtime_retirements), (2, 1));
    assert_eq!((b.runtime_creations, b.runtime_retirements), (1, 0));
    executor.close().await.unwrap();
}

#[tokio::test]
async fn removed_account_statistics_are_aggregated_without_retaining_historical_keys() {
    use std::sync::{
        Arc,
        atomic::{AtomicI64, Ordering},
    };
    let root = tempfile::tempdir().unwrap();
    let revision = Arc::new(AtomicI64::new(0));
    let clock = Arc::clone(&revision);
    let executor =
        PluginExecutor::spawn(PluginExecutorConfig::new(root.path(), "test").with_sandbox(
            SandboxExecutorOptions::new(root.path()).with_before_plugin(Arc::new(move |ctx| {
                let revision = Arc::clone(&clock);
                let read =
                    rquickjs::Function::new(ctx.clone(), move || revision.load(Ordering::SeqCst))
                        .map_err(|error| error.to_string())?;
                ctx.globals()
                    .set("__revision", read)
                    .map_err(|error| error.to_string())
            })),
        ))
        .unwrap();
    let mut fixture = plugin("");
    fixture.entry_script = r#"
        globalThis.__openusage_plugin = {
            discoverAccounts() {
                return Array.from({length:32},(_,index) => ({id:'account-' + __revision() + '-' + index}));
            },
            prepareAccount(ctx,descriptor) { return descriptor; },
            probe() { return {lines:[{type:'text',label:'Ready',value:'yes'}]}; }
        };
    "#.into();
    for round in 0..4 {
        revision.store(round, Ordering::SeqCst);
        let result = executor
            .refresh(fixture.clone(), vec![AuthSource::Native])
            .await
            .unwrap();
        assert_eq!(result.outputs.len(), 32);
        assert!(!result.outputs.iter().any(has_error));
        let snapshot = executor.stats().await.unwrap();
        let stats = &snapshot.providers["preparation"];
        assert_eq!(stats.accounts.len(), 32);
        assert!(
            stats
                .accounts
                .keys()
                .all(|key| key.probe_id.starts_with(&format!("account-{round}-")))
        );
        assert_eq!(stats.retired_accounts.runtime_creations, round as u64 * 32);
        assert_eq!(
            stats.retired_accounts.runtime_retirements,
            round as u64 * 32
        );
        assert_eq!(stats.retired_accounts.probe_calls, round as u64 * 32);
        assert!(
            stats
                .retired_accounts
                .current_runtime_memory_bytes
                .is_none()
        );
    }
    executor.close().await.unwrap();
}
