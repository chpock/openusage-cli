#[allow(dead_code)]
#[path = "support/credential_fixture.rs"]
mod credential_fixture;
#[path = "support/hermetic.rs"]
mod hermetic;

use credential_fixture::{AUTH, PI_AUTH, auth, native, pi_auth, write};
use openusage_cli::{
    config::AuthSource,
    plugin_engine::{
        executor::{
            AfterInvocationHook, ExecutorStats, InstanceRole, InvocationObservation,
            InvocationStage, PluginExecutor, PluginExecutorConfig, SandboxExecutorOptions,
        },
        manifest::LoadedPlugin,
    },
};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};

const OPENCODE_AUTH: &str = ".local/share/opencode/auth.json";
const OPENCODE_ACCOUNTS: &str = ".local/share/opencode/accounts.json";
const CONFIG_OPENCODE_AUTH: &str = ".config/opencode/auth.json";
const CONFIG_OPENCODE_ACCOUNTS: &str = ".config/opencode/accounts.json";
const PI_AUTH_VIRTUAL: &str = "~/.pi/agent/auth.json";
const PI_ACCOUNTS: &str = ".pi/agent/accounts.json";
const PI_ACCOUNTS_VIRTUAL: &str = "~/.pi/agent/accounts.json";
const OPENCODE_AUTH_VIRTUAL: &str = "~/.local/share/opencode/auth.json";
const OPENCODE_ACCOUNTS_VIRTUAL: &str = "~/.local/share/opencode/accounts.json";
const CONFIG_OPENCODE_AUTH_VIRTUAL: &str = "~/.config/opencode/auth.json";
const CONFIG_OPENCODE_ACCOUNTS_VIRTUAL: &str = "~/.config/opencode/accounts.json";
const ADAPTERS: [&str; 5] = ["claude", "codex", "copilot", "openrouter", "opencode-go"];
const OPENCODE_ACCOUNT_ADAPTERS: [&str; 2] = ["codex", "copilot"];

const CONTEXT_OBSERVER: &str = r#"
(function () {
  var fs = globalThis.__openusage_ctx.host.fs;
  globalThis.__selected_preparation_observation = {reads: [], locks: []};
  var readText = fs.readText;
  fs.readText = function (path) {
    globalThis.__selected_preparation_observation.reads.push(path);
    return readText(path);
  };
  var withAuthFileLock = fs.withAuthFileLock;
  fs.withAuthFileLock = function (path, operation) {
    globalThis.__selected_preparation_observation.locks.push(path);
    return withAuthFileLock(path, operation);
  };
})();
"#;

#[derive(Clone, Debug)]
struct InvocationCapture {
    invocation: InvocationObservation,
    filesystem: Value,
}

struct ProductionRun {
    executor: PluginExecutor,
    plugin: LoadedPlugin,
    runtime: tokio::runtime::Runtime,
    captures: Arc<Mutex<Vec<InvocationCapture>>>,
}

impl ProductionRun {
    fn refresh(&self, sources: &[AuthSource]) -> Vec<Value> {
        let result = self
            .runtime
            .block_on(self.executor.refresh(self.plugin.clone(), sources.to_vec()))
            .expect("production executor refresh");
        result
            .outputs
            .iter()
            .map(|output| serde_json::to_value(output).unwrap())
            .collect()
    }

    fn stats(&self) -> ExecutorStats {
        self.runtime
            .block_on(self.executor.stats())
            .expect("production executor statistics")
    }

    fn take_captures(&self) -> Vec<InvocationCapture> {
        std::mem::take(&mut *self.captures.lock().unwrap())
    }

    fn close(&self) {
        self.runtime
            .block_on(self.executor.close())
            .expect("close production executor");
    }
}

fn start_run(
    paths: &hermetic::HermeticPaths,
    plugin_id: &str,
    options: Value,
    mutation_after_discovery: Option<(String, String)>,
) -> ProductionRun {
    let plugin = credential_fixture::install(paths, plugin_id, options);
    let captures = Arc::new(Mutex::new(Vec::new()));
    let observed_contexts = Arc::clone(&captures);
    let mutation = Arc::new(Mutex::new(mutation_after_discovery));
    let mutation_after_discovery = Arc::clone(&mutation);
    let observer: AfterInvocationHook = Arc::new(move |ctx, invocation| {
        let filesystem: String = ctx
            .eval("JSON.stringify(globalThis.__selected_preparation_observation || {})")
            .map_err(|error| error.to_string())?;
        let filesystem = serde_json::from_str(&filesystem).map_err(|error| error.to_string())?;
        observed_contexts.lock().unwrap().push(InvocationCapture {
            invocation: invocation.clone(),
            filesystem,
        });

        if invocation.role == InstanceRole::Coordinator
            && invocation.stage == InvocationStage::CoordinatorDiscovery
            && let Some((path, contents)) = mutation_after_discovery.lock().unwrap().take()
        {
            let script = format!(
                "globalThis.__openusage_ctx.host.fs.writeText({}, {});",
                serde_json::to_string(&path).unwrap(),
                serde_json::to_string(&contents).unwrap()
            );
            ctx.eval::<(), _>(script.as_bytes())
                .map_err(|error| error.to_string())?;
        }
        Ok(())
    });
    let before_plugin = Arc::new(|ctx: &rquickjs::Ctx<'_>| {
        ctx.eval::<(), _>(CONTEXT_OBSERVER.as_bytes())
            .map_err(|error| error.to_string())
    });
    let sandbox = SandboxExecutorOptions::new(&paths.root)
        .with_before_plugin(before_plugin)
        .with_after_invocation(observer);
    let executor = PluginExecutor::spawn(
        PluginExecutorConfig::new(&paths.app_data, "test")
            .with_plugin_overrides_dir(Some(paths.overrides.clone()))
            .with_sandbox(sandbox),
    )
    .expect("production plugin executor");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    ProductionRun {
        executor,
        plugin,
        runtime,
        captures,
    }
}

fn provider_stats<'a>(
    stats: &'a ExecutorStats,
    plugin_id: &str,
) -> &'a openusage_cli::plugin_engine::executor::ProviderRuntimeStats {
    stats.providers.get(plugin_id).expect("provider statistics")
}

fn assert_prepared(stats: &ExecutorStats, plugin_id: &str, expected_accounts: usize) {
    let provider = provider_stats(stats, plugin_id);
    assert_eq!(provider.coordinator.discovery_calls, 1, "{plugin_id}");
    assert_eq!(provider.accounts.len(), expected_accounts, "{plugin_id}");
    for (key, account) in &provider.accounts {
        assert_eq!(account.discovery_calls, 0, "{plugin_id}/{key:?}");
        assert_eq!(account.preparation_calls, 1, "{plugin_id}/{key:?}");
    }
}

fn account_hydration<'a>(captures: &'a [InvocationCapture], account_id: &str) -> &'a Value {
    captures
        .iter()
        .find(|capture| {
            capture.invocation.role == InstanceRole::Account
                && capture.invocation.stage == InvocationStage::AccountHydration
                && capture
                    .invocation
                    .routing_key
                    .as_ref()
                    .is_some_and(|key| key.probe_id == account_id)
        })
        .map(|capture| &capture.filesystem)
        .unwrap_or_else(|| panic!("missing account hydration for {account_id}: {captures:?}"))
}

fn source_reads(filesystem: &Value) -> Vec<String> {
    filesystem["reads"]
        .as_array()
        .expect("read observations")
        .iter()
        .filter_map(Value::as_str)
        .filter(|path| {
            path.contains("opencode/auth.json")
                || path.contains("opencode/accounts.json")
                || path.contains(".pi/agent/auth.json")
                || path.contains(".pi/agent/accounts.json")
        })
        .map(str::to_string)
        .collect()
}

fn source_locks(filesystem: &Value) -> Vec<String> {
    filesystem["locks"]
        .as_array()
        .expect("lock observations")
        .iter()
        .filter_map(Value::as_str)
        .filter(|path| {
            path.contains("opencode/auth.json")
                || path.contains("opencode/accounts.json")
                || path.contains(".pi/agent/auth.json")
                || path.contains(".pi/agent/accounts.json")
        })
        .map(str::to_string)
        .collect()
}

fn has_error(output: &Value) -> bool {
    output["lines"]
        .as_array()
        .unwrap()
        .iter()
        .any(|line| line["label"] == "Error")
}

fn write_json(paths: &hermetic::HermeticPaths, relative: &str, value: &Value) {
    write(paths, relative, &value.to_string());
}

fn opencode_credential(plugin_id: &str, token: &str, subject: &str) -> Value {
    match plugin_id {
        "codex" => {
            json!({"type":"oauth","access":token,"refresh":"unused-refresh","accountId":subject})
        }
        "copilot" => json!({"type":"oauth","access":token}),
        _ => unreachable!("only route-based OpenCode adapters are covered"),
    }
}

fn account_entry(plugin_id: &str, account_id: &str, active: bool, token: &str) -> Value {
    let mut entry = json!({"accountId":account_id,"name":format!("Presentation {account_id}"),"isActive":active});
    if !active {
        entry["data"] = opencode_credential(plugin_id, token, account_id);
    }
    entry
}

fn expected_authorization(plugin_id: &str, token: &str) -> String {
    if plugin_id == "copilot" {
        format!("token {token}")
    } else {
        format!("Bearer {token}")
    }
}

fn assert_output_account<'a>(outputs: &'a [Value], id: &str, origin: &str) -> &'a Value {
    outputs
        .iter()
        .find(|output| output["account"]["id"] == id && output["account"]["origin"] == origin)
        .unwrap_or_else(|| panic!("missing {origin}/{id} output: {outputs:?}"))
}

#[test]
fn maintained_adapters_prepare_pi_from_only_the_selected_locked_auth_file() {
    let Some(paths) =
        hermetic::enter("maintained_adapters_prepare_pi_from_only_the_selected_locked_auth_file")
    else {
        return;
    };
    native(&paths);
    write_json(&paths, AUTH, &auth());
    let mut pi = pi_auth();
    pi["opencode-go"] = json!({"type":"api_key","key":"pi-go"});
    write_json(&paths, PI_AUTH, &pi);
    write_json(&paths, CONFIG_OPENCODE_AUTH, &auth());
    write_json(&paths, CONFIG_OPENCODE_ACCOUNTS, &json!({"other":[]}));

    for plugin_id in ADAPTERS {
        let (auth_path, provider_key, expected_token) = match plugin_id {
            "claude" => (PI_AUTH_VIRTUAL, "anthropic", "Bearer pi-claude"),
            "codex" => (PI_AUTH_VIRTUAL, "openai-codex", "Bearer pi-codex"),
            "copilot" => (PI_AUTH_VIRTUAL, "github-copilot", "token pi-copilot"),
            "openrouter" => (PI_AUTH_VIRTUAL, "openrouter", "Bearer pi-router"),
            "opencode-go" => (PI_AUTH_VIRTUAL, "opencode-go", "Bearer pi-go"),
            _ => unreachable!(),
        };
        let run = start_run(
            &paths,
            plugin_id,
            json!({"authPath":auth_path,"providerKey":provider_key,"prefix":"pi"}),
            None,
        );
        let outputs = run.refresh(&[AuthSource::Pi]);
        assert_eq!(outputs.len(), 1, "{plugin_id}: {outputs:?}");
        assert_eq!(outputs[0]["account"]["origin"], "pi", "{plugin_id}");
        assert!(!has_error(&outputs[0]), "{plugin_id}: {outputs:?}");
        assert_prepared(&run.stats(), plugin_id, 1);
        let captures = run.take_captures();
        let hydration = account_hydration(&captures, "pi-0");
        assert_eq!(
            source_reads(hydration),
            vec![PI_AUTH_VIRTUAL],
            "{plugin_id}"
        );
        let expected_locks = if OPENCODE_ACCOUNT_ADAPTERS.contains(&plugin_id) {
            vec![PI_ACCOUNTS_VIRTUAL, PI_AUTH_VIRTUAL]
        } else {
            vec![PI_AUTH_VIRTUAL]
        };
        assert_eq!(source_locks(hydration), expected_locks, "{plugin_id}");
        let observed = credential_fixture::observed(&paths);
        assert!(
            observed["requests"]
                .as_array()
                .unwrap()
                .iter()
                .all(|request| { request["headers"]["Authorization"] == expected_token }),
            "{plugin_id}: {observed}"
        );
        run.close();
    }
}

#[test]
fn pi_auth_only_selection_is_rejected_when_a_provider_list_appears_after_discovery() {
    let Some(paths) = hermetic::enter(
        "pi_auth_only_selection_is_rejected_when_a_provider_list_appears_after_discovery",
    ) else {
        return;
    };
    let credentials = pi_auth();
    write_json(&paths, PI_AUTH, &credentials);
    for (plugin_id, key) in [("codex", "openai-codex"), ("copilot", "github-copilot")] {
        if paths.root.join(PI_ACCOUNTS).exists() {
            std::fs::remove_file(paths.root.join(PI_ACCOUNTS)).unwrap();
        }
        let accounts = json!({key: [{"accountId":"work","isActive":true}]});
        let run = start_run(
            &paths,
            plugin_id,
            json!({}),
            Some((PI_ACCOUNTS_VIRTUAL.to_owned(), accounts.to_string())),
        );
        let first = run.refresh(&[AuthSource::Pi]);
        assert_eq!(first.len(), 1, "{first:?}");
        assert!(
            has_error(assert_output_account(&first, "pi-0", "pi")),
            "{first:?}"
        );
        assert_eq!(credential_fixture::observed(&paths)["requests"], json!([]));
        let next = run.refresh(&[AuthSource::Pi]);
        assert_eq!(next.len(), 1, "{next:?}");
        assert!(
            !has_error(assert_output_account(&next, "pi:work", "pi")),
            "{next:?}"
        );
        run.close();
    }
}

#[test]
fn native_preparation_does_not_hydrate_external_credential_sources() {
    let Some(paths) =
        hermetic::enter("native_preparation_does_not_hydrate_external_credential_sources")
    else {
        return;
    };
    native(&paths);
    write_json(&paths, AUTH, &auth());
    write_json(&paths, PI_AUTH, &pi_auth());
    write_json(&paths, CONFIG_OPENCODE_AUTH, &auth());
    write_json(&paths, CONFIG_OPENCODE_ACCOUNTS, &json!({"other":[]}));

    for plugin_id in ADAPTERS {
        let run = start_run(&paths, plugin_id, json!({}), None);
        let outputs = run.refresh(&[AuthSource::Native]);
        assert_eq!(outputs.len(), 1, "{plugin_id}: {outputs:?}");
        assert_eq!(outputs[0]["account"]["origin"], "native", "{plugin_id}");
        assert_prepared(&run.stats(), plugin_id, 1);
        let captures = run.take_captures();
        let hydration = account_hydration(&captures, "default");
        assert!(
            source_reads(hydration).is_empty(),
            "{plugin_id}: {hydration}"
        );
        assert!(
            source_locks(hydration).is_empty(),
            "{plugin_id}: {hydration}"
        );
        run.close();
    }
}

#[test]
fn route_based_adapters_prepare_both_opencode_roots_without_cross_root_reads() {
    let Some(paths) = hermetic::enter(
        "route_based_adapters_prepare_both_opencode_roots_without_cross_root_reads",
    ) else {
        return;
    };
    native(&paths);
    write_json(&paths, PI_AUTH, &pi_auth());

    for plugin_id in OPENCODE_ACCOUNT_ADAPTERS {
        let provider_key = if plugin_id == "codex" {
            "openai"
        } else {
            "github-copilot"
        };
        let first_credential = opencode_credential(plugin_id, "local-token", "local-account");
        let second_credential = opencode_credential(plugin_id, "config-token", "config-account");
        write_json(
            &paths,
            OPENCODE_AUTH,
            &json!({ (provider_key): first_credential }),
        );
        write_json(
            &paths,
            CONFIG_OPENCODE_AUTH,
            &json!({ (provider_key): second_credential }),
        );
        write_json(
            &paths,
            OPENCODE_ACCOUNTS,
            &json!({ (provider_key): [account_entry(plugin_id, "local-account", true, "")] }),
        );
        write_json(
            &paths,
            CONFIG_OPENCODE_ACCOUNTS,
            &json!({ (provider_key): [account_entry(plugin_id, "config-account", true, "")] }),
        );

        let run = start_run(&paths, plugin_id, json!({}), None);
        let outputs = run.refresh(&[AuthSource::Opencode]);
        assert_eq!(outputs.len(), 2, "{plugin_id}: {outputs:?}");
        assert_output_account(&outputs, "local-account", "opencode");
        assert_output_account(&outputs, "config-account", "opencode");
        assert_prepared(&run.stats(), plugin_id, 2);
        let captures = run.take_captures();
        assert_eq!(
            source_reads(account_hydration(&captures, "local-account")),
            vec![OPENCODE_ACCOUNTS_VIRTUAL, OPENCODE_AUTH_VIRTUAL],
            "{plugin_id} local root"
        );
        assert_eq!(
            source_reads(account_hydration(&captures, "config-account")),
            vec![
                CONFIG_OPENCODE_ACCOUNTS_VIRTUAL,
                CONFIG_OPENCODE_AUTH_VIRTUAL
            ],
            "{plugin_id} config root"
        );
        assert!(source_locks(account_hydration(&captures, "local-account")).is_empty());
        assert!(source_locks(account_hydration(&captures, "config-account")).is_empty());

        let observed = credential_fixture::observed(&paths);
        let requests = observed["requests"].as_array().unwrap();
        for (token, account_id) in [
            ("local-token", "local-account"),
            ("config-token", "config-account"),
        ] {
            let selected: Vec<_> = requests
                .iter()
                .filter(|request| {
                    request["headers"]["Authorization"] == expected_authorization(plugin_id, token)
                })
                .collect();
            assert!(!selected.is_empty(), "{plugin_id}/{account_id}: {observed}");
            if plugin_id == "codex" {
                assert!(
                    selected
                        .iter()
                        .all(|request| { request["headers"]["ChatGPT-Account-Id"] == account_id })
                );
            }
        }
        run.close();
    }
}

#[test]
fn opencode_preparation_tracks_declared_account_across_reorder_and_activity_changes() {
    let Some(paths) = hermetic::enter(
        "opencode_preparation_tracks_declared_account_across_reorder_and_activity_changes",
    ) else {
        return;
    };
    native(&paths);
    write_json(&paths, PI_AUTH, &pi_auth());

    for plugin_id in OPENCODE_ACCOUNT_ADAPTERS {
        let provider_key = if plugin_id == "codex" {
            "openai"
        } else {
            "github-copilot"
        };
        let mut credentials = auth();
        credentials[provider_key] = opencode_credential(plugin_id, "auth-bob", "bob");
        write_json(&paths, OPENCODE_AUTH, &credentials);
        let inactive_alice = account_entry(plugin_id, "alice", false, "accounts-alice");
        let active_bob = account_entry(plugin_id, "bob", true, "");
        write_json(
            &paths,
            OPENCODE_ACCOUNTS,
            &json!({ (provider_key): [inactive_alice.clone(), active_bob.clone()] }),
        );
        let run = start_run(&paths, plugin_id, json!({}), None);
        let first = run.refresh(&[AuthSource::Opencode]);
        assert_output_account(&first, "alice", "opencode");
        assert_output_account(&first, "bob", "opencode");

        let mut renamed_bob = active_bob.clone();
        renamed_bob["name"] = json!("Bob's new presentation name");
        let mut renamed_alice = inactive_alice.clone();
        renamed_alice["name"] = json!("Alice's new presentation name");
        let reordered = json!({ (provider_key): [renamed_bob, renamed_alice] });
        write_json(&paths, OPENCODE_ACCOUNTS, &reordered);
        let second = run.refresh(&[AuthSource::Opencode]);
        assert_eq!(second.len(), 2, "{plugin_id}: {second:?}");
        assert_output_account(&second, "alice", "opencode");
        assert_output_account(&second, "bob", "opencode");

        let active_alice = account_entry(plugin_id, "alice", true, "");
        let inactive_bob = account_entry(plugin_id, "bob", false, "accounts-bob");
        let mut credentials = auth();
        credentials[provider_key] = opencode_credential(plugin_id, "auth-alice", "alice");
        write_json(&paths, OPENCODE_AUTH, &credentials);
        write_json(
            &paths,
            OPENCODE_ACCOUNTS,
            &json!({ (provider_key): [inactive_bob, active_alice] }),
        );
        let third = run.refresh(&[AuthSource::Opencode]);
        assert_eq!(third.len(), 2, "{plugin_id}: {third:?}");
        assert_output_account(&third, "alice", "opencode");
        assert_output_account(&third, "bob", "opencode");

        let stats = run.stats();
        let provider = provider_stats(&stats, plugin_id);
        assert_eq!(provider.coordinator.discovery_calls, 3, "{plugin_id}");
        assert_eq!(provider.accounts.len(), 2, "{plugin_id}");
        for (key, account) in &provider.accounts {
            assert_eq!(account.runtime_creations, 1, "{plugin_id}/{key:?}");
            assert_eq!(account.runtime_retirements, 0, "{plugin_id}/{key:?}");
            assert_eq!(account.discovery_calls, 0, "{plugin_id}/{key:?}");
            assert_eq!(account.preparation_calls, 3, "{plugin_id}/{key:?}");
        }
        let observed = credential_fixture::observed(&paths);
        for (token, account_id) in [
            ("accounts-alice", "alice"),
            ("auth-bob", "bob"),
            ("auth-alice", "alice"),
            ("accounts-bob", "bob"),
        ] {
            assert!(
                observed["requests"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|request| {
                        request["headers"]["Authorization"]
                            == expected_authorization(plugin_id, token)
                    }),
                "{plugin_id}/{account_id}/{token}: {observed}"
            );
        }
        run.close();
    }
}

#[test]
fn removed_opencode_selection_fails_closed_without_aliasing_a_healthy_sibling() {
    let Some(paths) = hermetic::enter(
        "removed_opencode_selection_fails_closed_without_aliasing_a_healthy_sibling",
    ) else {
        return;
    };
    native(&paths);
    write_json(&paths, PI_AUTH, &pi_auth());

    for plugin_id in OPENCODE_ACCOUNT_ADAPTERS {
        let provider_key = if plugin_id == "codex" {
            "openai"
        } else {
            "github-copilot"
        };
        let mut credentials = auth();
        credentials[provider_key] = opencode_credential(plugin_id, "auth-bob", "bob");
        write_json(&paths, OPENCODE_AUTH, &credentials);
        let source = json!({ (provider_key): [
            account_entry(plugin_id, "alice", false, "accounts-alice"),
            account_entry(plugin_id, "bob", true, "")
        ] });
        let selected_after_removal =
            json!({ (provider_key): [account_entry(plugin_id, "bob", true, "")] });
        write_json(&paths, OPENCODE_ACCOUNTS, &source);
        let run = start_run(
            &paths,
            plugin_id,
            json!({}),
            Some((
                OPENCODE_ACCOUNTS_VIRTUAL.to_string(),
                selected_after_removal.to_string(),
            )),
        );
        let outputs = run.refresh(&[AuthSource::Opencode]);
        let alice = assert_output_account(&outputs, "alice", "opencode");
        let bob = assert_output_account(&outputs, "bob", "opencode");
        assert!(has_error(alice), "{plugin_id}: {outputs:?}");
        assert!(!has_error(bob), "{plugin_id}: {outputs:?}");
        let stats = run.stats();
        assert_prepared(&stats, plugin_id, 2);
        let provider = provider_stats(&stats, plugin_id);
        let alice_stats = provider
            .accounts
            .iter()
            .find(|(key, _)| key.probe_id == "alice")
            .unwrap()
            .1;
        let bob_stats = provider
            .accounts
            .iter()
            .find(|(key, _)| key.probe_id == "bob")
            .unwrap()
            .1;
        assert_eq!(alice_stats.probe_calls, 0, "{plugin_id}");
        assert_eq!(bob_stats.probe_calls, 1, "{plugin_id}");
        let observed = credential_fixture::observed(&paths);
        assert!(
            observed["requests"]
                .as_array()
                .unwrap()
                .iter()
                .all(|request| {
                    request["headers"]["Authorization"]
                        == expected_authorization(plugin_id, "auth-bob")
                }),
            "{plugin_id}: {observed}"
        );
        run.close();
    }
}

#[test]
fn claustrum_preparation_does_not_reenumerate_and_reads_only_selected_credentials() {
    let Some(paths) = hermetic::enter(
        "claustrum_preparation_does_not_reenumerate_and_reads_only_selected_credentials",
    ) else {
        return;
    };
    native(&paths);
    let accounts = json!([
        {"credentialId":"account:work","name":"Work","accountId":"work-account"},
        {"credentialId":"account:personal","name":"Personal","accountId":"personal-account"}
    ]);
    let credentials = json!({
        "account:work":{"accessToken":"vault-work","expiresAt":4102444800000_u64,"accountId":"work-account","recordVersion":7},
        "account:personal":{"accessToken":"vault-personal","expiresAt":4102444800000_u64,"accountId":"personal-account","recordVersion":9}
    });
    for plugin_id in ["claude", "codex", "openrouter"] {
        let run = start_run(
            &paths,
            plugin_id,
            json!({"claustrum":{"accounts":accounts,"credentials":credentials}}),
            None,
        );
        let outputs = run.refresh(&[AuthSource::Claustrum]);
        assert_eq!(outputs.len(), 2, "{plugin_id}: {outputs:?}");
        assert_prepared(&run.stats(), plugin_id, 2);
        let observed = credential_fixture::observed(&paths);
        assert_eq!(observed["vaultDiscovery"], 1, "{plugin_id}: {observed}");
        assert_eq!(
            observed["vaultReads"],
            json!(["account:work", "account:personal"]),
            "{plugin_id}: {observed}"
        );
        for (token, account_id) in [
            ("vault-work", "claustrum:account:work"),
            ("vault-personal", "claustrum:account:personal"),
        ] {
            let output = assert_output_account(&outputs, account_id, "claustrum");
            assert!(!has_error(output), "{plugin_id}: {output}");
            assert!(
                observed["requests"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|request| {
                        request["headers"]["Authorization"] == format!("Bearer {token}")
                    }),
                "{plugin_id}/{account_id}: {observed}"
            );
        }
        if plugin_id == "codex" {
            for request in observed["requests"].as_array().unwrap() {
                match request["headers"]["Authorization"].as_str().unwrap() {
                    "Bearer vault-work" => {
                        assert_eq!(request["headers"]["ChatGPT-Account-Id"], "work-account")
                    }
                    "Bearer vault-personal" => {
                        assert_eq!(request["headers"]["ChatGPT-Account-Id"], "personal-account")
                    }
                    other => panic!("unexpected Codex credential {other}"),
                }
            }
        }
        run.close();
    }
}

#[test]
fn invalid_opencode_credentials_do_not_change_existing_error_route_identity() {
    let Some(paths) =
        hermetic::enter("invalid_opencode_credentials_do_not_change_existing_error_route_identity")
    else {
        return;
    };
    native(&paths);
    write_json(&paths, PI_AUTH, &pi_auth());
    for plugin_id in OPENCODE_ACCOUNT_ADAPTERS {
        let provider_key = if plugin_id == "codex" {
            "openai"
        } else {
            "github-copilot"
        };
        for (invalid_is_active, repair_after_discovery) in
            [(false, false), (true, false), (false, true), (true, true)]
        {
            let invalid_credential = json!({"type":"oauth","access":""});
            let healthy_alice = account_entry(plugin_id, "alice", !invalid_is_active, "auth-alice");
            let mut invalid_bob = account_entry(plugin_id, "bob", invalid_is_active, "");
            if !invalid_is_active {
                invalid_bob["data"] = invalid_credential.clone();
            }
            write_json(
                &paths,
                OPENCODE_AUTH,
                &json!({ (provider_key): if invalid_is_active {
                    invalid_credential
                } else {
                    opencode_credential(plugin_id, "auth-alice", "alice")
                } }),
            );
            write_json(
                &paths,
                OPENCODE_ACCOUNTS,
                &json!({ (provider_key): [healthy_alice.clone(), invalid_bob] }),
            );
            let repair = repair_after_discovery.then(|| {
                if invalid_is_active {
                    (
                        OPENCODE_AUTH_VIRTUAL.to_string(),
                        json!({ (provider_key): opencode_credential(plugin_id, "repaired-bob", "bob") })
                            .to_string(),
                    )
                } else {
                    (
                        OPENCODE_ACCOUNTS_VIRTUAL.to_string(),
                        json!({ (provider_key): [healthy_alice,
                            account_entry(plugin_id, "bob", false, "repaired-bob")] })
                        .to_string(),
                    )
                }
            });
            let expected_writes = repair.as_ref().map_or_else(
                || json!([]),
                |(path, text)| json!([{"path":path,"text":text}]),
            );
            let run = start_run(&paths, plugin_id, json!({}), repair);
            let outputs = run.refresh(&[AuthSource::Opencode]);
            assert_eq!(outputs.len(), 2, "{plugin_id}: {outputs:?}");
            assert!(!has_error(assert_output_account(
                &outputs, "alice", "opencode"
            )));
            assert!(has_error(assert_output_account(
                &outputs, "bob", "opencode"
            )));
            let stats = run.stats();
            assert_prepared(&stats, plugin_id, 2);
            let (key, account) = provider_stats(&stats, plugin_id)
                .accounts
                .iter()
                .find(|(key, _)| key.probe_id == "bob")
                .unwrap();
            assert_eq!(key.source_ref.as_deref(), Some("opencode-auth:bob"));
            assert_eq!(
                key.stable_subject_key, None,
                "{plugin_id}: preparation must not add canonical identity to the existing error descriptor"
            );
            assert_eq!(account.probe_calls, 0);
            let observed = credential_fixture::observed(&paths);
            let requests = observed["requests"].as_array().unwrap();
            assert!(!requests.is_empty(), "healthy sibling must still be probed");
            assert!(requests.iter().all(|request| {
                request["headers"]["Authorization"]
                    == expected_authorization(plugin_id, "auth-alice")
            }));
            assert_eq!(observed["writes"], expected_writes);
            run.close();
        }
    }
}

fn intercept_preparation(paths: &hermetic::HermeticPaths, plugin_id: &str, body: &str) {
    use std::io::Write;
    let script = format!(
        "\n;(function () {{ var prepare = globalThis.patchPrepareAccount; globalThis.patchPrepareAccount = function (ctx, descriptor) {{ {body} }}; }})();"
    );
    std::fs::OpenOptions::new()
        .append(true)
        .open(paths.overrides.join(format!("{plugin_id}.js")))
        .unwrap()
        .write_all(script.as_bytes())
        .unwrap();
}

#[test]
fn moving_opencode_source_recreates_only_the_selected_account_with_unchanged_public_id() {
    let Some(paths) = hermetic::enter(
        "moving_opencode_source_recreates_only_the_selected_account_with_unchanged_public_id",
    ) else {
        return;
    };
    native(&paths);
    for plugin_id in OPENCODE_ACCOUNT_ADAPTERS {
        let provider_key = if plugin_id == "codex" {
            "openai"
        } else {
            "github-copilot"
        };
        write_json(
            &paths,
            OPENCODE_AUTH,
            &json!({ (provider_key): opencode_credential(plugin_id,"bob-token","bob") }),
        );
        write_json(
            &paths,
            OPENCODE_ACCOUNTS,
            &json!({ (provider_key): [
            account_entry(plugin_id,"alice",false,"alice-old"),
            account_entry(plugin_id,"bob",true,"")
        ] }),
        );
        write_json(&paths, CONFIG_OPENCODE_AUTH, &json!({}));
        write_json(&paths, CONFIG_OPENCODE_ACCOUNTS, &json!({}));
        let run = start_run(&paths, plugin_id, json!({}), None);
        let first = run.refresh(&[AuthSource::Opencode]);
        let first_alice = assert_output_account(&first, "alice", "opencode")["account"].clone();
        assert!(!has_error(assert_output_account(&first, "bob", "opencode")));
        run.take_captures();
        write_json(
            &paths,
            OPENCODE_ACCOUNTS,
            &json!({ (provider_key): [account_entry(plugin_id,"bob",true,"")] }),
        );
        write_json(
            &paths,
            CONFIG_OPENCODE_ACCOUNTS,
            &json!({ (provider_key): [account_entry(plugin_id,"alice",true,"")] }),
        );
        write_json(
            &paths,
            CONFIG_OPENCODE_AUTH,
            &json!({ (provider_key): opencode_credential(plugin_id,"alice-new","alice") }),
        );
        let second = run.refresh(&[AuthSource::Opencode]);
        assert_eq!(second.len(), 2, "{plugin_id}: {second:?}");
        let alice = assert_output_account(&second, "alice", "opencode");
        assert_eq!(alice["account"]["id"], first_alice["id"]);
        assert_eq!(alice["account"]["origin"], first_alice["origin"]);
        assert!(!has_error(alice));
        assert!(!has_error(assert_output_account(
            &second, "bob", "opencode"
        )));
        let stats = run.stats();
        let provider = provider_stats(&stats, plugin_id);
        assert_eq!(provider.coordinator.discovery_calls, 2);
        assert_eq!(provider.accounts.len(), 2);
        for (key, account) in &provider.accounts {
            assert_eq!(account.discovery_calls, 0);
            assert_eq!(account.preparation_calls, 2);
            let moved = key.probe_id == "alice";
            assert_eq!(
                account.runtime_creations,
                if moved { 2 } else { 1 },
                "{plugin_id}/{key:?}"
            );
            assert_eq!(
                account.runtime_retirements,
                u64::from(moved),
                "{plugin_id}/{key:?}"
            );
        }
        let captures = run.take_captures();
        assert_eq!(
            source_reads(account_hydration(&captures, "alice")),
            vec![
                CONFIG_OPENCODE_ACCOUNTS_VIRTUAL,
                CONFIG_OPENCODE_AUTH_VIRTUAL
            ]
        );
        let observed = credential_fixture::observed(&paths);
        assert!(
            observed["requests"]
                .as_array()
                .unwrap()
                .iter()
                .any(|request| request["headers"]["Authorization"]
                    == expected_authorization(plugin_id, "alice-new"))
        );
        assert_eq!(observed["writes"], json!([]));
        run.close();
    }
}

#[test]
fn maintained_adapters_reject_malformed_and_mismatched_selectors_before_source_reads() {
    let Some(paths) = hermetic::enter(
        "maintained_adapters_reject_malformed_and_mismatched_selectors_before_source_reads",
    ) else {
        return;
    };
    native(&paths);
    let mut pi = pi_auth();
    pi["opencode-go"] = json!({"type":"api_key","key":"pi-go"});
    write_json(&paths, PI_AUTH, &pi);
    for plugin_id in ADAPTERS {
        let selectors: &[&str] = if OPENCODE_ACCOUNT_ADAPTERS.contains(&plugin_id) {
            &[
                "opencode:9:account:\"alice\"",
                "opencode:0:account:{",
                "opencode:0:account:\"bob\"",
            ]
        } else {
            &["unknown-source:pi"]
        };
        for selector in selectors {
            let source = if OPENCODE_ACCOUNT_ADAPTERS.contains(&plugin_id) {
                let key = if plugin_id == "codex" {
                    "openai"
                } else {
                    "github-copilot"
                };
                write_json(
                    &paths,
                    OPENCODE_AUTH,
                    &json!({(key):opencode_credential(plugin_id,"alice-token","alice")}),
                );
                write_json(
                    &paths,
                    OPENCODE_ACCOUNTS,
                    &json!({(key):[account_entry(plugin_id,"alice",true,"")]}),
                );
                AuthSource::Opencode
            } else {
                AuthSource::Pi
            };
            let run = start_run(&paths, plugin_id, json!({}), None);
            intercept_preparation(
                &paths,
                plugin_id,
                &format!(
                    "var selected=Object.assign({{}},descriptor); selected.preparationRef={}; return prepare(ctx,selected);",
                    json!(selector)
                ),
            );
            let outputs = run.refresh(&[source]);
            assert_eq!(outputs.len(), 1, "{plugin_id}/{selector}: {outputs:?}");
            assert!(
                has_error(&outputs[0]),
                "{plugin_id}/{selector}: {outputs:?}"
            );
            let stats = run.stats();
            assert_prepared(&stats, plugin_id, 1);
            assert!(
                provider_stats(&stats, plugin_id)
                    .accounts
                    .values()
                    .all(|account| account.probe_calls == 0)
            );
            let captures = run.take_captures();
            assert!(
                source_reads(account_hydration(
                    &captures,
                    outputs[0]["account"]["id"].as_str().unwrap()
                ))
                .is_empty()
            );
            let observed = credential_fixture::observed(&paths);
            assert_eq!(observed["requests"], json!([]));
            assert_eq!(observed["writes"], json!([]));
            run.close();
        }
    }
    for plugin_id in ["claude", "codex", "openrouter"] {
        let run = start_run(
            &paths,
            plugin_id,
            json!({"claustrum":{
                "accounts":[{"credentialId":"account:work","name":"Work","accountId":"work"}],
                "credentials":{"account:work":{"accessToken":"vault-work","recordVersion":1}}
            }}),
            None,
        );
        intercept_preparation(
            &paths,
            plugin_id,
            "var selected=Object.assign({},descriptor); selected.preparationRef='account:other'; return prepare(ctx,selected);",
        );
        let outputs = run.refresh(&[AuthSource::Claustrum]);
        assert_eq!(outputs.len(), 1);
        assert!(has_error(&outputs[0]));
        let observed = credential_fixture::observed(&paths);
        assert_eq!(observed["vaultDiscovery"], 1);
        assert_eq!(observed["vaultReads"], json!([]));
        assert_eq!(observed["requests"], json!([]));
        run.close();
    }
}

#[test]
fn malformed_opencode_entries_report_configuration_errors_without_probing_them() {
    let Some(paths) = hermetic::enter(
        "malformed_opencode_entries_report_configuration_errors_without_probing_them",
    ) else {
        return;
    };
    native(&paths);
    for plugin_id in OPENCODE_ACCOUNT_ADAPTERS {
        let key = if plugin_id == "codex" {
            "openai"
        } else {
            "github-copilot"
        };
        for invalid in [Value::Null, json!({"isActive":false,"data":{}})] {
            write_json(
                &paths,
                OPENCODE_AUTH,
                &json!({(key):opencode_credential(plugin_id,"alice-token","alice")}),
            );
            write_json(
                &paths,
                OPENCODE_ACCOUNTS,
                &json!({(key):[account_entry(plugin_id,"alice",true,""),invalid]}),
            );
            let run = start_run(&paths, plugin_id, json!({}), None);
            let outputs = run.refresh(&[AuthSource::Opencode]);
            assert_eq!(outputs.len(), 2);
            assert!(!has_error(assert_output_account(
                &outputs, "alice", "opencode"
            )));
            let error = outputs.iter().find(|output| has_error(output)).unwrap();
            let message = error["lines"]
                .as_array()
                .unwrap()
                .iter()
                .find(|line| line["label"] == "Error")
                .unwrap()["text"]
                .as_str()
                .unwrap();
            assert!(
                message.contains("Invalid account entry"),
                "{plugin_id}: {message}"
            );
            let stats = run.stats();
            assert_eq!(
                provider_stats(&stats, plugin_id)
                    .accounts
                    .iter()
                    .find(|(key, _)| key.probe_id == error["account"]["id"].as_str().unwrap())
                    .unwrap()
                    .1
                    .probe_calls,
                0
            );
            let observed = credential_fixture::observed(&paths);
            assert!(
                observed["requests"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .all(|request| request["headers"]["Authorization"]
                        == expected_authorization(plugin_id, "alice-token"))
            );
            assert_eq!(observed["writes"], json!([]));
            run.close();
        }
    }
}

#[test]
fn pi_subject_replacement_between_discovery_and_preparation_is_not_probed() {
    let Some(paths) =
        hermetic::enter("pi_subject_replacement_between_discovery_and_preparation_is_not_probed")
    else {
        return;
    };
    native(&paths);
    let seed = pi_auth();
    write_json(&paths, PI_AUTH, &seed);
    let mut replaced = seed;
    replaced["openai-codex"]["accountId"] = json!("replacement-account");
    replaced["openai-codex"]["access"] = json!("replacement-token");
    let contents = replaced.to_string();
    let run = start_run(
        &paths,
        "codex",
        json!({}),
        Some((PI_AUTH_VIRTUAL.to_string(), contents.clone())),
    );
    let outputs = run.refresh(&[AuthSource::Pi]);
    assert_eq!(outputs.len(), 1);
    assert!(has_error(&outputs[0]));
    assert_prepared(&run.stats(), "codex", 1);
    assert_eq!(
        provider_stats(&run.stats(), "codex")
            .accounts
            .values()
            .next()
            .unwrap()
            .probe_calls,
        0
    );
    let observed = credential_fixture::observed(&paths);
    assert_eq!(observed["requests"], json!([]));
    assert_eq!(
        observed["writes"],
        json!([{"path":PI_AUTH_VIRTUAL,"text":contents}])
    );
    run.close();
}

#[test]
fn copilot_reread_after_preparation_does_not_follow_a_reordered_sibling_slot() {
    let Some(paths) = hermetic::enter(
        "copilot_reread_after_preparation_does_not_follow_a_reordered_sibling_slot",
    ) else {
        return;
    };
    native(&paths);
    write_json(
        &paths,
        OPENCODE_AUTH,
        &json!({"github-copilot":opencode_credential("copilot","bob-token","bob")}),
    );
    let alice = account_entry("copilot", "alice", false, "alice-token");
    let mut bob = account_entry("copilot", "bob", true, "");
    bob["data"] = opencode_credential("copilot", "bob-slot-data", "bob");
    write_json(
        &paths,
        OPENCODE_ACCOUNTS,
        &json!({"github-copilot":[alice.clone(),bob.clone()]}),
    );
    let reordered = json!({"github-copilot":[bob,alice]}).to_string();
    let run = start_run(&paths, "copilot", json!({}), None);
    intercept_preparation(
        &paths,
        "copilot",
        &format!(
            "var result=prepare(ctx,descriptor); if(descriptor.id==='alice') ctx.host.fs.writeText({},{}); return result;",
            json!(OPENCODE_ACCOUNTS_VIRTUAL),
            json!(reordered)
        ),
    );
    let outputs = run.refresh(&[AuthSource::Opencode]);
    assert_eq!(outputs.len(), 2);
    assert!(outputs.iter().all(|output| !has_error(output)));
    let observed = credential_fixture::observed(&paths);
    let requests = observed["requests"].as_array().unwrap();
    assert_eq!(requests.len(), 2);
    for token in ["token alice-token", "token bob-token"] {
        assert_eq!(
            requests
                .iter()
                .filter(|request| request["headers"]["Authorization"] == token)
                .count(),
            1
        );
    }
    assert_eq!(
        observed["writes"],
        json!([{"path":OPENCODE_ACCOUNTS_VIRTUAL,"text":reordered}])
    );
    run.close();
}
