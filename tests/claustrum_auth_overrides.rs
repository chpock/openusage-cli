#[allow(dead_code)]
#[path = "support/claustrum_peer.rs"]
mod claustrum_peer;
#[path = "support/credential_fixture.rs"]
mod credential_fixture;
#[path = "support/hermetic.rs"]
mod hermetic;

use credential_fixture::{AUTH, PI_AUTH, auth, native, pi_auth, probe, probe_with_sources, write};
use openusage_cli::config::AuthSource;
use serde_json::{Value, json};

const PROVIDERS: [&str; 3] = ["claude", "codex", "openrouter"];

fn vault() -> Value {
    json!({
        "accounts": [
            {"credentialId":"account:work", "name":"Claustrum: Work", "accountId":"work-account"},
            {"credentialId":"account:personal", "name":"Claustrum: Personal"}
        ],
        "credentials": {
            "account:work": {"accessToken":"vault-work", "expiresAt":4102444800000_u64,"accountId":"work-account","recordVersion":7},
            "account:personal": {"accessToken":"vault-personal", "expiresAt":4102444800000_u64,"recordVersion":9}
        }
    })
}

fn from_vault(outputs: &[Value]) -> Vec<&Value> {
    outputs
        .iter()
        .filter(|output| output["account"]["origin"] == "claustrum")
        .collect()
}

fn error(output: &Value) -> Option<&str> {
    output["lines"].as_array().unwrap().iter().find_map(|line| {
        (line["label"] == "Error")
            .then(|| line["text"].as_str())
            .flatten()
    })
}

#[test]
fn claustrum_accounts_keep_sources_and_credentials_separate() {
    let Some(paths) = hermetic::enter("claustrum_accounts_keep_sources_and_credentials_separate")
    else {
        return;
    };
    native(&paths);
    write(&paths, AUTH, &auth().to_string());
    write(&paths, PI_AUTH, &pi_auth().to_string());
    for id in PROVIDERS {
        let (outputs, observation) = probe(&paths, id, json!({"claustrum":vault()}));
        assert_eq!(outputs.len(), 5, "{id}: {outputs:?}");
        let accounts = from_vault(&outputs);
        assert_eq!(accounts.len(), 2, "{id}: {outputs:?}");
        assert_eq!(accounts[0]["account"]["id"], "claustrum:account:work");
        assert_eq!(accounts[1]["account"]["id"], "claustrum:account:personal");
        assert_eq!(accounts[0]["account"]["name"], "Claustrum: Work");
        for account in &accounts {
            assert_eq!(error(account), None, "{id}: {account}");
            if id != "openrouter" {
                assert!(!account["lines"].as_array().unwrap().iter().any(|line| {
                    ["Today", "Last 30 Days", "Usage Trend"]
                        .contains(&line["label"].as_str().unwrap_or_default())
                }));
            }
        }
        assert_eq!(
            observation["vaultDiscovery"], 1,
            "account preparation must not rediscover Claustrum accounts"
        );
        assert_eq!(
            observation["vaultReads"],
            json!(["account:work", "account:personal"])
        );
        assert_eq!(observation["writes"], json!([]));
        assert_eq!(observation["vaultReports"], json!([]));
        let requests = observation["requests"].as_array().unwrap();
        for (token, account_id) in [
            ("vault-work", Some("work-account")),
            ("vault-personal", None),
        ] {
            let requests: Vec<_> = requests
                .iter()
                .filter(|request| request["headers"]["Authorization"] == format!("Bearer {token}"))
                .collect();
            assert_eq!(requests.len(), 2, "{id}: {requests:?}");
            if id == "codex" {
                for request in requests {
                    assert_eq!(
                        request["headers"]["ChatGPT-Account-Id"].as_str(),
                        account_id
                    );
                }
            }
        }
        assert!(
            observation["subscriptions"]
                .as_array()
                .unwrap()
                .contains(&json!(openusage_cli::claustrum::token_path().unwrap()))
        );
    }
}

#[test]
fn claustrum_only_source_probes_only_enabled_accounts() {
    let Some(paths) = hermetic::enter("claustrum_only_source_probes_only_enabled_accounts") else {
        return;
    };
    native(&paths);
    write(&paths, AUTH, &auth().to_string());
    write(&paths, PI_AUTH, &pi_auth().to_string());
    for id in PROVIDERS {
        let (outputs, observation) = probe_with_sources(
            &paths,
            id,
            json!({"claustrum":vault()}),
            &[AuthSource::Claustrum],
        );
        assert_eq!(outputs.len(), 2, "{id}: {outputs:?}");
        assert!(
            outputs
                .iter()
                .all(|output| output["account"]["origin"] == "claustrum")
        );
        assert_eq!(
            observation["vaultReads"],
            json!(["account:work", "account:personal"])
        );
        assert!(
            observation["requests"]
                .as_array()
                .unwrap()
                .iter()
                .all(|request| {
                    request["headers"]["Authorization"]
                        .as_str()
                        .unwrap()
                        .contains("vault-")
                })
        );
    }
}

#[test]
fn claustrum_read_and_discovery_failures_do_not_fall_back() {
    let Some(paths) = hermetic::enter("claustrum_read_and_discovery_failures_do_not_fall_back")
    else {
        return;
    };
    native(&paths);
    for id in PROVIDERS {
        let mut options = vault();
        options["readErrors"] =
            json!({"account:work":"Claustrum credential requires authentication."});
        let (outputs, observation) = probe(&paths, id, json!({"claustrum":options}));
        let accounts = from_vault(&outputs);
        assert_eq!(accounts.len(), 2, "{id}: {outputs:?}");
        assert!(
            error(accounts[0])
                .unwrap()
                .contains("requires authentication")
        );
        assert_eq!(error(accounts[1]), None, "{id}: {outputs:?}");
        assert!(
            !observation["requests"]
                .as_array()
                .unwrap()
                .iter()
                .any(|request| { request["headers"]["Authorization"] == "Bearer vault-work" })
        );
        let (outputs, observation) = probe(
            &paths,
            id,
            json!({"claustrum":{
                "discoveryError":"Claustrum is unavailable."
            }}),
        );
        let accounts = from_vault(&outputs);
        assert_eq!(accounts.len(), 1, "{id}: {outputs:?}");
        assert!(
            error(accounts[0]).unwrap().contains("unavailable"),
            "{id}: {outputs:?}"
        );
        assert_eq!(observation["vaultReads"], json!([]));
        assert_eq!(outputs.len(), 2, "native account must survive: {outputs:?}");
    }
}

#[test]
fn claustrum_reactive_renewal_stays_owned_by_the_vault() {
    let Some(paths) = hermetic::enter("claustrum_reactive_renewal_stays_owned_by_the_vault") else {
        return;
    };
    for id in ["claude", "codex"] {
        let mut options = vault();
        options["accounts"].as_array_mut().unwrap().truncate(1);
        let (outputs, observation) = probe_with_sources(
            &paths,
            id,
            json!({"claustrum":options,"retryVault":true}),
            &[AuthSource::Claustrum],
        );
        let accounts = from_vault(&outputs);
        assert_eq!(accounts.len(), 1, "{id}: {outputs:?}");
        assert_eq!(error(accounts[0]), None, "{id}: {outputs:?}");
        assert_eq!(
            observation["vaultReports"],
            json!([{"id":"account:work","version":7,"status":401}])
        );
        assert_eq!(
            observation["vaultReads"],
            json!(["account:work", "account:work"])
        );
        let requests = observation["requests"].as_array().unwrap();
        assert_eq!(requests.len(), 3, "{id}: {requests:?}");
        assert_eq!(requests[0]["headers"]["Authorization"], "Bearer vault-work");
        assert!(
            requests[1..].iter().all(|request| {
                request["headers"]["Authorization"] == "Bearer vault-work-renewed"
            })
        );
        assert!(requests.iter().all(|request| request["method"] == "GET"));
        assert_eq!(observation["writes"], json!([]));
        assert_eq!(observation["localUsage"], json!([]));
    }
}

#[test]
fn missing_claustrum_enrollment_preserves_native_accounts_and_watches_registration() {
    let Some(paths) = hermetic::enter(
        "missing_claustrum_enrollment_preserves_native_accounts_and_watches_registration",
    ) else {
        return;
    };
    native(&paths);
    let token_path = openusage_cli::claustrum::token_path().unwrap();
    assert!(!token_path.exists());
    for id in PROVIDERS {
        let (outputs, observation) = probe(&paths, id, json!({}));
        assert_eq!(outputs.len(), 1, "{id}: {outputs:?}");
        assert_eq!(outputs[0]["account"]["origin"], "native");
        assert!(
            observation["collectedSubscriptions"]
                .as_array()
                .unwrap()
                .iter()
                .any(|entry| { entry["path"] == json!(token_path) && entry["existed"] == false }),
            "{id}: registration token is not watched: {observation}"
        );
    }
    assert!(!token_path.exists());
    assert!(!openusage_cli::config::config_path().unwrap().exists());
}

#[test]
fn excluded_claustrum_accounts_are_discovered_but_never_fetch_tokens() {
    let Some(paths) =
        hermetic::enter("excluded_claustrum_accounts_are_discovered_but_never_fetch_tokens")
    else {
        return;
    };
    native(&paths);
    for id in PROVIDERS {
        for sources in [&[AuthSource::Native][..], &[][..]] {
            let (outputs, observation) =
                probe_with_sources(&paths, id, json!({"claustrum":vault()}), sources);
            assert_eq!(observation["vaultDiscovery"], 1);
            assert_eq!(observation["vaultReads"], json!([]));
            assert!(from_vault(&outputs).is_empty());
            assert_eq!(outputs.len(), sources.len());
        }
    }
}

#[test]
fn rejected_claustrum_tokens_are_account_errors_not_native_fallbacks() {
    let Some(paths) =
        hermetic::enter("rejected_claustrum_tokens_are_account_errors_not_native_fallbacks")
    else {
        return;
    };
    native(&paths);
    write(&paths, AUTH, &auth().to_string());
    write(&paths, PI_AUTH, &pi_auth().to_string());
    for id in PROVIDERS {
        let (outputs, observation) = probe_with_sources(
            &paths,
            id,
            json!({"claustrum":vault(), "rejectVault":true}),
            &[AuthSource::Claustrum],
        );
        assert_eq!(outputs.len(), 2, "{id}: {outputs:?}");
        assert!(
            outputs.iter().all(|output| error(output).is_some()),
            "{id}: {outputs:?}"
        );
        assert_eq!(observation["writes"], json!([]));
        assert_eq!(observation["localUsage"], json!([]));
        let reports = observation["vaultReports"].as_array().unwrap();
        assert!(
            !reports.is_empty(),
            "{id}: authentication refusal must reach the vault"
        );
        assert!(reports.iter().all(|report| report["status"] == 401));
        let requests = observation["requests"].as_array().unwrap();
        assert!(
            requests.iter().all(|request| {
                request["method"] == "GET"
                    && request["headers"]["Authorization"]
                        .as_str()
                        .unwrap()
                        .starts_with("Bearer vault-")
            }),
            "{id}: {requests:?}"
        );
    }
}

fn inventory() -> Value {
    let rows: Vec<_> = [
        ("oauth:anthropic:work", "oauth", "oauth", Some("anthropic")),
        ("chatgpt:openai:work", "oauth", "chatgpt", Some("openai")),
        ("apikey:openrouter:work", "apikey", "apikey", None),
    ]
    .into_iter()
    .map(|(id, kind, method, adapter)| {
        let mut row = json!({
            "id":id,"type":kind,"auth_method":method,"categories":["llm-provider"],"serves":["anthropic"],
            "state":"active","record_version":7,"operations":["read"],"provider_ids":[],
            "email":"work@example.com","account_id":"wire-account"
        });
        if let Some(adapter) = adapter {
            row["refresh_adapter"] = json!(adapter);
        }
        row
    })
    .collect();
    json!({"result":{"credentials":rows,"grants":1,"grant_tuples":[{"selector_kind":"category","selector":"llm-provider","operation":"read"}],"view":"scoped"}})
}

fn serve_credential(id: &str, token: &str, version: u64) -> Value {
    json!({"result":{
        "credential_id":id,"payload":token.as_bytes(),"record_version":version,
        "expires_at_ms":4102444800000_u64,"account_id":"wire-account"
    }})
}

fn install_peer(paths: &hermetic::HermeticPaths, peer: &claustrum_peer::Peer) {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    let token_path = openusage_cli::claustrum::token_path().unwrap();
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(token_path.parent().unwrap())
        .unwrap();
    std::fs::copy(peer.token(), token_path).unwrap();
    let connection = paths.root.join(".run/subc-connection.json");
    std::fs::copy(&peer.connection, &connection).unwrap();
    std::fs::set_permissions(connection, std::fs::Permissions::from_mode(0o600)).unwrap();
}

#[test]
fn real_claustrum_protocol_drives_all_three_actual_provider_plugins() {
    let Some(paths) =
        hermetic::enter("real_claustrum_protocol_drives_all_three_actual_provider_plugins")
    else {
        return;
    };
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    for (id, credential_id) in [
        ("claude", "oauth:anthropic:work"),
        ("codex", "chatgpt:openai:work"),
        ("openrouter", "apikey:openrouter:work"),
    ] {
        let lists = Arc::new(AtomicUsize::new(0));
        let reads = Arc::new(AtomicUsize::new(0));
        let list_count = Arc::clone(&lists);
        let read_count = Arc::clone(&reads);
        let peer = claustrum_peer::Peer::start(vec![
            (
                "credential.list_scoped",
                Box::new(move |params| {
                    assert_eq!(params["enrollment_token"], "a".repeat(64));
                    list_count.fetch_add(1, Ordering::SeqCst);
                    inventory()
                }),
            ),
            (
                "credential.get_scoped",
                Box::new(move |params| {
                    assert_eq!(params["credential_id"], credential_id);
                    assert_eq!(params["enrollment_token"], "a".repeat(64));
                    read_count.fetch_add(1, Ordering::SeqCst);
                    serve_credential(credential_id, "vault-wire", 7)
                }),
            ),
        ]);
        install_peer(&paths, &peer);
        let (outputs, observation) =
            probe_with_sources(&paths, id, json!({}), &[AuthSource::Claustrum]);
        peer.task.join().unwrap();
        assert_eq!(lists.load(Ordering::SeqCst), 1);
        assert_eq!(reads.load(Ordering::SeqCst), 1);
        assert_eq!(outputs.len(), 1, "{id}: {outputs:?}");
        assert_eq!(
            outputs[0]["account"]["id"],
            format!("claustrum:{credential_id}")
        );
        assert_eq!(outputs[0]["account"]["origin"], "claustrum");
        assert_eq!(outputs[0]["account"]["name"], "work@example.com", "{id}");
        assert_eq!(error(&outputs[0]), None, "{id}: {outputs:?}");
        let requests = observation["requests"].as_array().unwrap();
        assert_eq!(requests.len(), 2, "{id}: {requests:?}");
        assert!(
            requests
                .iter()
                .all(|request| request["headers"]["Authorization"] == "Bearer vault-wire")
        );
        if id == "codex" {
            assert!(
                requests
                    .iter()
                    .all(|request| request["headers"]["ChatGPT-Account-Id"] == "wire-account")
            );
        }
        assert_eq!(observation["writes"], json!([]));
        assert_eq!(observation["localUsage"], json!([]));
        assert!(
            !serde_json::to_string(&outputs)
                .unwrap()
                .contains("vault-wire")
        );
        for file in [
            openusage_cli::claustrum::token_path().unwrap(),
            paths.root.join(".run/subc-connection.json"),
        ] {
            assert!(
                observation["collectedSubscriptions"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|entry| { entry["path"] == json!(file) && entry["existed"] == true }),
                "{id}: {observation}"
            );
        }
    }
}

#[test]
fn real_claustrum_protocol_reports_served_version_and_owns_reactive_refresh() {
    let Some(paths) =
        hermetic::enter("real_claustrum_protocol_reports_served_version_and_owns_reactive_refresh")
    else {
        return;
    };
    for (id, credential_id) in [
        ("claude", "oauth:anthropic:work"),
        ("codex", "chatgpt:openai:work"),
    ] {
        let peer = claustrum_peer::Peer::start(vec![
            ("credential.list_scoped", Box::new(|_| inventory())),
            (
                "credential.get_scoped",
                Box::new(move |params| {
                    assert_eq!(params["credential_id"], credential_id);
                    serve_credential(credential_id, "vault-first", 7)
                }),
            ),
            (
                "credential.report_auth_failure",
                Box::new(move |params| {
                    assert_eq!(params["credential_id"], credential_id);
                    assert_eq!(params["record_version"], 7);
                    assert_eq!(params["provider_status"], 401);
                    assert_eq!(params["reporter_source"], "direct");
                    assert_eq!(params["enrollment_token"], "a".repeat(64));
                    json!({"result":{"accepted":true}})
                }),
            ),
            (
                "credential.get_scoped",
                Box::new(move |params| {
                    assert_eq!(params["credential_id"], credential_id);
                    serve_credential(credential_id, "vault-first-renewed", 8)
                }),
            ),
        ]);
        install_peer(&paths, &peer);
        let (outputs, observation) = probe_with_sources(
            &paths,
            id,
            json!({"retryVault":true}),
            &[AuthSource::Claustrum],
        );
        peer.task.join().unwrap();
        assert_eq!(outputs.len(), 1, "{id}: {outputs:?}");
        assert_eq!(error(&outputs[0]), None, "{id}: {outputs:?}");
        let requests = observation["requests"].as_array().unwrap();
        assert_eq!(requests.len(), 3, "{id}: {requests:?}");
        assert_eq!(
            requests[0]["headers"]["Authorization"],
            "Bearer vault-first"
        );
        assert!(requests[1..].iter().all(|request| {
            request["method"] == "GET"
                && request["headers"]["Authorization"] == "Bearer vault-first-renewed"
        }));
        assert_eq!(observation["writes"], json!([]));
        assert_eq!(observation["localUsage"], json!([]));
    }
}

#[test]
fn permission_denied_does_not_report_a_valid_vault_credential_as_dead() {
    let Some(paths) =
        hermetic::enter("permission_denied_does_not_report_a_valid_vault_credential_as_dead")
    else {
        return;
    };
    for id in PROVIDERS {
        let (outputs, observation) = probe_with_sources(
            &paths,
            id,
            json!({"claustrum":vault(), "rejectVault":true,"rejectVaultStatus":403}),
            &[AuthSource::Claustrum],
        );
        assert!(
            outputs.iter().all(|output| error(output).is_some()),
            "{id}: {outputs:?}"
        );
        assert_eq!(
            observation["vaultReports"],
            json!([]),
            "{id}: permission refusal is not credential death"
        );
        assert_eq!(observation["writes"], json!([]));
        assert!(
            observation["requests"]
                .as_array()
                .unwrap()
                .iter()
                .all(|request| {
                    request["headers"]["Authorization"]
                        .as_str()
                        .unwrap()
                        .starts_with("Bearer vault-")
                })
        );
    }
}

#[test]
fn claustrum_registration_subscription_survives_daemon_clear_discover_replace() {
    let Some(paths) = hermetic::enter(
        "claustrum_registration_subscription_survives_daemon_clear_discover_replace",
    ) else {
        return;
    };
    use openusage_cli::{daemon::DaemonState, restart_watcher::ProviderWatchCommand};
    let plugins = PROVIDERS
        .iter()
        .map(|id| credential_fixture::install(&paths, id, json!({})))
        .collect();
    let token_path = openusage_cli::claustrum::token_path().unwrap();
    assert!(!token_path.exists());
    tokio::runtime::Runtime::new().unwrap().block_on(async {
        use openusage_cli::plugin_engine::executor::{
            PluginExecutor, PluginExecutorConfig, SandboxExecutorOptions,
        };
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let executor = PluginExecutor::spawn(
            PluginExecutorConfig::new(&paths.app_data, "test")
                .with_plugin_overrides_dir(Some(paths.overrides.clone()))
                .with_sandbox(SandboxExecutorOptions::new(&paths.root)),
        )
        .expect("sandboxed plugin executor");
        let state = DaemonState::new(plugins, executor, Some(tx))
            .with_enabled_auth_sources(serde_yaml::from_str("default: []").unwrap());
        let monitor = tokio::spawn(async move {
            for _ in PROVIDERS {
                let ProviderWatchCommand::ClearProvider { provider_id, ack } =
                    rx.recv().await.unwrap()
                else {
                    panic!("clear must precede discovery");
                };
                ack.send(()).unwrap();
                let ProviderWatchCommand::ReplaceProvider {
                    provider_id: replaced,
                    files,
                    ack,
                } = rx.recv().await.unwrap()
                else {
                    panic!("replace must follow discovery");
                };
                assert_eq!(provider_id, replaced);
                assert!(
                    files
                        .iter()
                        .any(|file| file.path == token_path && !file.existed_at_declaration)
                );
                ack.send(()).unwrap();
            }
        });
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            assert!(state.refresh(None).await.unwrap().is_empty());
            assert!(state.cached(None).await.is_empty());
            monitor.await.unwrap();
        })
        .await
        .unwrap();
    });
}

#[test]
fn real_protocol_selects_mapped_openrouter_keys_without_trusting_the_record_name() {
    let Some(paths) = hermetic::enter(
        "real_protocol_selects_mapped_openrouter_keys_without_trusting_the_record_name",
    ) else {
        return;
    };
    fn mapped_inventory() -> Value {
        let mut response = inventory();
        let mut key = response["result"]["credentials"][2].take();
        let mut opaque = key.clone();
        key["id"] = json!("router-team");
        key["type"] = json!("unknown");
        key["provider_ids"] = json!(["openrouter"]);
        opaque["id"] = json!("apikey:openrouter:opaque");
        opaque.as_object_mut().unwrap().remove("auth_method");
        response["result"]["credentials"] = json!([key, opaque]);
        response
    }
    let peer = claustrum_peer::Peer::start(vec![
        ("credential.list_scoped", Box::new(|_| mapped_inventory())),
        (
            "credential.get_scoped",
            Box::new(|params| {
                assert_eq!(params["credential_id"], "router-team");
                serve_credential("router-team", "vault-router", 7)
            }),
        ),
    ]);
    install_peer(&paths, &peer);
    let (outputs, observed) =
        probe_with_sources(&paths, "openrouter", json!({}), &[AuthSource::Claustrum]);
    peer.task.join().unwrap();
    assert_eq!(outputs.len(), 1, "{outputs:?}");
    assert_eq!(outputs[0]["account"]["id"], "claustrum:router-team");
    assert_eq!(error(&outputs[0]), None);
    let requests = observed["requests"].as_array().unwrap();
    assert_eq!(requests.len(), 2);
    assert!(
        requests
            .iter()
            .all(|request| request["headers"]["Authorization"] == "Bearer vault-router")
    );
}

#[test]
fn unchanged_post_report_version_stops_the_probe_without_resending_the_rejected_token() {
    let Some(paths) = hermetic::enter(
        "unchanged_post_report_version_stops_the_probe_without_resending_the_rejected_token",
    ) else {
        return;
    };
    for (provider, credential_id) in [
        ("claude", "oauth:anthropic:work"),
        ("codex", "chatgpt:openai:work"),
    ] {
        let peer = claustrum_peer::Peer::start(vec![
            ("credential.list_scoped", Box::new(|_| inventory())),
            (
                "credential.get_scoped",
                Box::new(move |_| serve_credential(credential_id, "vault-first", 7)),
            ),
            (
                "credential.report_auth_failure",
                Box::new(move |params| {
                    assert_eq!(params["credential_id"], credential_id);
                    assert_eq!(params["record_version"], 7);
                    assert_eq!(params["provider_status"], 401);
                    json!({"result":{"accepted":true}})
                }),
            ),
            (
                "credential.get_scoped",
                Box::new(move |_| serve_credential(credential_id, "vault-first", 7)),
            ),
        ]);
        install_peer(&paths, &peer);
        let (outputs, observed) = probe_with_sources(
            &paths,
            provider,
            json!({"retryVault":true}),
            &[AuthSource::Claustrum],
        );
        peer.task.join().unwrap();
        assert_eq!(outputs.len(), 1, "{provider}: {outputs:?}");
        assert!(error(&outputs[0]).is_some(), "{provider}: {outputs:?}");
        assert_eq!(
            observed["requests"].as_array().unwrap().len(),
            1,
            "{provider}: must not resend a known-rejected version"
        );
        assert_eq!(observed["writes"], json!([]));
        assert_eq!(observed["localUsage"], json!([]));
    }
}

#[test]
fn codex_uses_only_the_account_identity_from_the_current_vault_read() {
    let Some(paths) =
        hermetic::enter("codex_uses_only_the_account_identity_from_the_current_vault_read")
    else {
        return;
    };
    fn served(token: &str, version: u64, account_id: Option<&str>) -> Value {
        let mut response = serve_credential("chatgpt:openai:work", token, version);
        match account_id {
            Some(account) => response["result"]["account_id"] = json!(account),
            None => {
                response["result"]
                    .as_object_mut()
                    .unwrap()
                    .remove("account_id");
            }
        }
        response
    }
    for reactive in [false, true] {
        for served_account_id in [Some("replacement-account"), None] {
            let mut steps: Vec<claustrum_peer::PeerStep> = vec![
                ("credential.list_scoped", Box::new(|_| inventory())),
                (
                    "credential.get_scoped",
                    Box::new(move |params| {
                        assert_eq!(params["credential_id"], "chatgpt:openai:work");
                        if reactive {
                            served("vault-first", 7, Some("wire-account"))
                        } else {
                            served("vault-first-renewed", 7, served_account_id)
                        }
                    }),
                ),
            ];
            if reactive {
                steps.push((
                    "credential.report_auth_failure",
                    Box::new(|params| {
                        assert_eq!(params["credential_id"], "chatgpt:openai:work");
                        assert_eq!(params["record_version"], 7);
                        assert_eq!(params["provider_status"], 401);
                        json!({"result":{"accepted":true}})
                    }),
                ));
                steps.push((
                    "credential.get_scoped",
                    Box::new(move |_| served("vault-first-renewed", 8, served_account_id)),
                ));
            }
            let peer = claustrum_peer::Peer::start(steps);
            install_peer(&paths, &peer);
            let (outputs, observed) = probe_with_sources(
                &paths,
                "codex",
                json!({"retryVault":reactive}),
                &[AuthSource::Claustrum],
            );
            peer.task.join().unwrap();
            assert_eq!(outputs.len(), 1);
            assert_eq!(error(&outputs[0]), None, "{outputs:?}");
            let requests = observed["requests"].as_array().unwrap();
            assert_eq!(requests.len(), if reactive { 3 } else { 2 });
            if reactive {
                assert_eq!(requests[0]["headers"]["ChatGPT-Account-Id"], "wire-account");
            }
            for request in &requests[usize::from(reactive)..] {
                assert_eq!(
                    request["headers"].get("ChatGPT-Account-Id"),
                    served_account_id.map(|account| json!(account)).as_ref(),
                    "{request}"
                );
            }
            assert!(
                requests.last().unwrap()["url"]
                    .as_str()
                    .unwrap()
                    .ends_with("rate-limit-reset-credits")
            );
        }
    }
}
