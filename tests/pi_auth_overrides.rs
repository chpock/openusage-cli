#[path = "support/credential_fixture.rs"]
mod credential_fixture;
#[path = "support/hermetic.rs"]
mod hermetic;

use credential_fixture::{AUTH, PI_AUTH, auth, native, pi_auth, probe, write};
use serde_json::{Value, json};
use std::fs;

const PI_ACCOUNTS: &str = ".pi/agent/accounts.json";

const PROVIDERS: [(&str, &str); 4] = [
    ("claude", "anthropic"),
    ("codex", "openai-codex"),
    ("copilot", "github-copilot"),
    ("openrouter", "openrouter"),
];

fn line<'a>(output: &'a Value, label: &str) -> &'a Value {
    output["lines"]
        .as_array()
        .unwrap()
        .iter()
        .find(|line| line["label"] == label)
        .unwrap_or_else(|| panic!("missing {label}: {output}"))
}

fn pi(outputs: &[Value]) -> &Value {
    let output = outputs
        .iter()
        .find(|output| output["account"]["origin"] == "pi")
        .unwrap_or_else(|| panic!("missing Pi account: {outputs:?}"));
    assert_eq!(output["account"]["id"], "pi-0");
    assert_eq!(output["account"]["name"], "Pi");
    output
}

fn error(output: &Value) -> &str {
    line(output, "Error")["text"].as_str().unwrap()
}

#[test]
fn pi_discovery_is_separate_from_native_and_opencode_on_all_four_providers() {
    let Some(paths) =
        hermetic::enter("pi_discovery_is_separate_from_native_and_opencode_on_all_four_providers")
    else {
        return;
    };
    native(&paths);
    write(&paths, AUTH, &auth().to_string());
    write(&paths, PI_AUTH, &pi_auth().to_string());
    for (id, _) in PROVIDERS {
        let (outputs, observed) = probe(&paths, id, json!({}));
        assert_eq!(outputs.len(), 3, "{id}: {outputs:?}");
        assert_eq!(
            outputs
                .iter()
                .map(|o| o["account"]["origin"].as_str().unwrap())
                .collect::<Vec<_>>(),
            ["native", "opencode", "pi"]
        );
        let output = pi(&outputs);
        let label = match id {
            "openrouter" => "Balance",
            "copilot" => "Credits",
            _ => "Session",
        };
        if id == "openrouter" {
            assert_eq!(line(output, label)["value"], "$4");
        } else {
            assert_eq!(line(output, label)["used"], 63.0);
        }
        let requests = observed["requests"].as_array().unwrap();
        assert_eq!(
            requests.len(),
            if id == "copilot" { 3 } else { 6 },
            "{id}: {requests:?}"
        );
        let token = match id {
            "claude" => "Bearer pi-claude",
            "codex" => "Bearer pi-codex",
            "copilot" => "token pi-copilot",
            _ => "Bearer pi-router",
        };
        let last = if id == "copilot" { 1 } else { 2 };
        for request in &requests[requests.len() - last..] {
            assert_eq!(request["headers"]["Authorization"], token);
            if id == "codex" {
                assert_eq!(request["headers"]["ChatGPT-Account-Id"], "pi-account");
            }
        }
        assert_eq!(observed["writes"], json!([]));
        assert!(
            observed["subscriptions"]
                .as_array()
                .unwrap()
                .contains(&json!(format!("~/{PI_AUTH}")))
        );
        assert!(
            observed["collectedSubscriptions"]
                .as_array()
                .unwrap()
                .iter()
                .any(|s| s["path"] == json!(paths.root.join(PI_AUTH)) && s["existed"] == true)
        );
        if ["claude", "codex"].contains(&id) {
            assert_eq!(
                observed["localUsage"].as_array().unwrap().len(),
                if id == "claude" { 1 } else { 2 }
            );
            assert!(!output["lines"].as_array().unwrap().iter().any(|line| {
                ["Today", "Last 30 Days"].contains(&line["label"].as_str().unwrap_or_default())
            }));
        }
    }
}

#[test]
fn local_log_metrics_use_real_readers_without_external_fallback() {
    let Some(paths) =
        hermetic::enter("local_log_metrics_use_real_readers_without_external_fallback")
    else {
        return;
    };
    native(&paths);
    write(&paths, AUTH, &auth().to_string());
    write(&paths, PI_AUTH, &pi_auth().to_string());
    let timestamp = chrono::Utc::now().to_rfc3339();
    for (id, file, event, total, scans) in [
        (
            "claude",
            ".claude/projects/test/a.jsonl",
            json!({
                "timestamp":timestamp, "requestId":"r-a", "version":"1.0.0", "costUSD":1.25,
                "message":{"id":"a", "model":"claude-sonnet-4-20250514", "usage":{"input_tokens":100,"output_tokens":50}}
            }),
            "150 tokens",
            1,
        ),
        (
            "codex",
            ".codex/sessions/a.jsonl",
            json!({
                "type":"event_msg", "timestamp":timestamp, "payload":{"type":"token_count", "model":"gpt-5.6-sol",
                    "info":{"total_token_usage":{"input_tokens":100,"cached_input_tokens":20,"output_tokens":30,"reasoning_output_tokens":10,"total_tokens":140}}}
            }),
            "140 tokens",
            2,
        ),
    ] {
        for populated in [false, true] {
            if populated {
                write(&paths, file, &format!("{event}\n"));
            }
            let (outputs, observed) = probe(&paths, id, json!({}));
            assert_eq!(outputs.len(), 3, "{id}: {outputs:?}");
            let status = if populated { "ok" } else { "no_data" };
            assert_eq!(
                observed["localUsage"],
                json!(vec![json!([id, status]); scans])
            );
            assert_eq!(observed["writes"], json!([]));
            for out in &outputs {
                let origin = out["account"]["origin"].as_str().unwrap();
                let _ = line(out, "Session");
                // Codex retains the existing physical-log projection for OpenCode.
                if populated && (origin == "native" || (id == "codex" && origin == "opencode")) {
                    let value = line(out, "Last 30 Days")["value"].as_str().unwrap();
                    assert!(value.ends_with(total), "{id} {origin}: {value}");
                    if id == "claude" {
                        assert_eq!(value, "$1.25 · 150 tokens");
                    }
                } else {
                    assert!(
                        out["lines"].as_array().unwrap().iter().all(|l| !matches!(
                            l["label"].as_str(),
                            Some("Today" | "Yesterday" | "Last 30 Days" | "Usage Trend")
                        )),
                        "{id} {origin}: {out}"
                    );
                }
            }
        }
    }
}

#[test]
fn pi_account_lists_route_active_and_inactive_credentials_independently() {
    use openusage_cli::config::AuthSource;

    let Some(paths) =
        hermetic::enter("pi_account_lists_route_active_and_inactive_credentials_independently")
    else {
        return;
    };
    native(&paths);
    write(&paths, AUTH, &auth().to_string());
    write(&paths, PI_AUTH, &pi_auth().to_string());
    let mut inactive_codex = pi_auth()["openai-codex"].clone();
    inactive_codex["access"] = json!("pi-codex-inactive");
    inactive_codex["accountId"] = json!("inactive-chatgpt-id");
    let accounts = json!({
        "openai-codex": [
            {"accountId":"work", "isActive":true, "data":{"access":"must-not-be-used"}},
            {"accountId":"personal", "isActive":false, "data":inactive_codex}
        ],
        "github-copilot": [
            {"accountId":"work", "isActive":true, "data":{"refresh":"must-not-be-used"}},
            {"accountId":"personal", "isActive":false, "data":{
                "type":"oauth","access":"inference-only","refresh":"pi-copilot-inactive","expires":0
            }}
        ]
    });
    write(&paths, PI_ACCOUNTS, &accounts.to_string());
    for (provider, label, active, inactive) in [
        (
            "codex",
            "Session",
            "Bearer pi-codex",
            "Bearer pi-codex-inactive",
        ),
        (
            "copilot",
            "Credits",
            "token pi-copilot",
            "token pi-copilot-inactive",
        ),
    ] {
        let (outputs, observed) =
            credential_fixture::probe_with_sources(&paths, provider, json!({}), &[AuthSource::Pi]);
        assert_eq!(outputs.len(), 2, "{provider}: {outputs:?}");
        assert_ne!(outputs[0]["account"]["id"], outputs[1]["account"]["id"]);
        for (output, name, is_active) in [
            (&outputs[0], "work", true),
            (&outputs[1], "personal", false),
        ] {
            assert_eq!(output["account"]["origin"], "pi");
            assert_eq!(output["account"]["name"], name);
            assert_eq!(output["account"]["isActive"], is_active);
            assert_eq!(line(output, label)["used"], 63.0);
        }
        let requests = observed["requests"].as_array().unwrap();
        let authorization = requests
            .iter()
            .map(|request| request["headers"]["Authorization"].as_str().unwrap())
            .collect::<Vec<_>>();
        if provider == "codex" {
            assert_eq!(authorization, [active, active, inactive, inactive]);
            assert_eq!(requests[0]["headers"]["ChatGPT-Account-Id"], "pi-account");
            assert_eq!(
                requests[2]["headers"]["ChatGPT-Account-Id"],
                "inactive-chatgpt-id"
            );
        } else {
            assert_eq!(authorization, [active, inactive]);
        }
        assert_eq!(observed["writes"], json!([]));
    }
}

#[test]
fn pi_codex_list_refresh_updates_only_the_selected_file_and_entry() {
    use openusage_cli::config::AuthSource;

    let Some(paths) =
        hermetic::enter("pi_codex_list_refresh_updates_only_the_selected_file_and_entry")
    else {
        return;
    };
    let key = "openai-codex";
    for active in [true, false] {
        let mut auth = pi_auth();
        let mut inactive = auth[key].clone();
        inactive["access"] = json!("pi-inactive");
        inactive["refresh"] = json!("pi-inactive-refresh");
        inactive["accountId"] = json!("pi-inactive-chatgpt-id");
        inactive["extra"] = json!({"preserved":true});
        if active {
            auth[key]["expires"] = json!(0);
        } else {
            inactive["expires"] = json!(0);
        }
        let accounts = json!({
            "openai-codex":[{"accountId":"work","isActive":true},{"accountId":"personal","isActive":false,"data":inactive}],
            "other":{"metadata":"preserve"}
        });
        write(&paths, PI_AUTH, &auth.to_string());
        write(&paths, PI_ACCOUNTS, &accounts.to_string());
        let file = if active { PI_AUTH } else { PI_ACCOUNTS };
        let before = chrono::Utc::now().timestamp_millis();
        let (outputs, observed) = credential_fixture::probe_with_sources(
            &paths,
            "codex",
            json!({"prefix":"pi", "authPath":format!("~/{file}"), "providerKey":key,
                "changeDuringRefresh":true,"observeOtherPiLock":true,"reorderPiAccountsDuringRefresh":!active}),
            &[AuthSource::Pi],
        );
        assert_eq!(outputs.len(), 2, "{outputs:?}");
        for output in &outputs {
            assert_eq!(line(output, "Session")["used"], 63.0);
        }
        let other = if active { PI_ACCOUNTS } else { PI_AUTH };
        assert_eq!(
            observed["locks"],
            json!([{"path":format!("~/{file}"),"held":true}, {"path":format!("~/{other}"),"held":active}])
        );
        let posts = observed["requests"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| r["method"] == "POST")
            .collect::<Vec<_>>();
        assert_eq!(posts.len(), 1);
        assert!(posts[0]["bodyText"].as_str().unwrap().contains(if active {
            "refresh_token=pi-codex-refresh"
        } else {
            "refresh_token=pi-inactive-refresh"
        }));
        let mut saved =
            serde_json::from_slice::<Value>(&fs::read(paths.root.join(file)).unwrap()).unwrap();
        assert_eq!(
            saved.as_object_mut().unwrap().remove("concurrentSibling"),
            Some(json!({"key":"preserve-latest"}))
        );
        let mut expected = if active {
            auth.clone()
        } else {
            let mut reordered = accounts.clone();
            reordered[key].as_array_mut().unwrap().reverse();
            reordered
        };
        let entry = if active {
            &mut expected[key]
        } else {
            &mut expected[key][0]["data"]
        };
        let expires = if active {
            &saved[key]["expires"]
        } else {
            &saved[key][0]["data"]["expires"]
        };
        assert!(expires.as_i64().unwrap() >= before + 3_600_000);
        assert!(expires.as_i64().unwrap() <= chrono::Utc::now().timestamp_millis() + 3_600_000);
        entry["expires"] = expires.clone();
        entry["access"] = json!("pi-renewed");
        entry["refresh"] = json!("pi-rotated");
        assert_eq!(saved, expected);
        let (other_file, other_doc) = if active {
            (PI_ACCOUNTS, accounts)
        } else {
            (PI_AUTH, auth)
        };
        assert_eq!(
            fs::read_to_string(paths.root.join(other_file)).unwrap(),
            other_doc.to_string()
        );
        assert_eq!(observed["writes"].as_array().unwrap().len(), 1);
        assert_eq!(observed["writes"][0]["path"], format!("~/{file}"));
    }
}

#[test]
fn pi_codex_refuses_to_save_refresh_if_the_selected_account_switches() {
    use openusage_cli::config::AuthSource;

    let Some(paths) =
        hermetic::enter("pi_codex_refuses_to_save_refresh_if_the_selected_account_switches")
    else {
        return;
    };
    let key = "openai-codex";
    for active in [true, false] {
        let mut auth = pi_auth();
        let mut inactive = auth[key].clone();
        if active {
            auth[key]["expires"] = json!(0);
        } else {
            inactive["expires"] = json!(0);
        }
        let mut accounts = json!({"openai-codex":[
            {"accountId":"work","isActive":true},
            {"accountId":"personal","isActive":false,"data":inactive}
        ]});
        write(&paths, PI_AUTH, &auth.to_string());
        write(&paths, PI_ACCOUNTS, &accounts.to_string());
        let file = if active { PI_AUTH } else { PI_ACCOUNTS };
        let (outputs, observed) = credential_fixture::probe_with_sources(
            &paths,
            "codex",
            json!({"prefix":"pi", "authPath":format!("~/{file}"), "providerKey":key,"switchPiAccountsDuringRefresh":true}),
            &[AuthSource::Pi],
        );
        assert_eq!(outputs.len(), 2);
        if active {
            assert!(!error(&outputs[0]).is_empty());
        } else {
            assert_eq!(line(&outputs[0], "Session")["used"], 63.0);
        }
        assert!(!error(&outputs[1]).is_empty());
        assert_eq!(observed["writes"], json!([]));
        let requests = observed["requests"].as_array().unwrap();
        assert_eq!(requests.len(), if active { 1 } else { 3 });
        assert_eq!(requests.last().unwrap()["method"], "POST");
        accounts[key][0]["isActive"] = json!(false);
        accounts[key][1]["isActive"] = json!(true);
        assert_eq!(
            fs::read_to_string(paths.root.join(PI_ACCOUNTS)).unwrap(),
            accounts.to_string()
        );
        assert_eq!(
            fs::read_to_string(paths.root.join(PI_AUTH)).unwrap(),
            auth.to_string()
        );
    }
}

#[test]
fn pi_codex_auth_only_refresh_does_not_save_when_a_malformed_list_appears() {
    use openusage_cli::config::AuthSource;

    let Some(paths) =
        hermetic::enter("pi_codex_auth_only_refresh_does_not_save_when_a_malformed_list_appears")
    else {
        return;
    };
    let key = "openai-codex";
    let mut auth = pi_auth();
    auth[key]["expires"] = json!(0);
    write(&paths, PI_AUTH, &auth.to_string());
    let (outputs, observed) = credential_fixture::probe_with_sources(
        &paths,
        "codex",
        json!({"prefix":"pi","authPath":format!("~/{PI_AUTH}"),"providerKey":key,
            "createMalformedPiListDuringRefresh":true,"observeOtherPiLock":true}),
        &[AuthSource::Pi],
    );
    assert_eq!(outputs.len(), 1);
    assert!(!error(pi(&outputs)).is_empty());
    let requests = observed["requests"].as_array().unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0]["method"], "POST");
    assert_eq!(
        observed["locks"],
        json!([
            {"path":format!("~/{PI_AUTH}"),"held":true},
            {"path":format!("~/{PI_ACCOUNTS}"),"held":true}
        ])
    );
    assert_eq!(observed["writes"], json!([]));
    assert_eq!(
        fs::read_to_string(paths.root.join(PI_AUTH)).unwrap(),
        auth.to_string()
    );
}

#[test]
fn pi_list_invalid_labels_do_not_prevent_other_sources_from_probing() {
    use openusage_cli::config::AuthSource;

    let Some(paths) =
        hermetic::enter("pi_list_invalid_labels_do_not_prevent_other_sources_from_probing")
    else {
        return;
    };
    native(&paths);
    write(&paths, PI_AUTH, &pi_auth().to_string());
    for (provider, key, metric) in [
        ("codex", "openai-codex", "Session"),
        ("copilot", "github-copilot", "Credits"),
    ] {
        for raw_label in [r#""\u0085""#, r#""work\uD800""#, r#""\uDC00work""#] {
            write(
                &paths,
                PI_ACCOUNTS,
                &format!(r#"{{"{key}":[{{"accountId":{raw_label},"isActive":true}}]}}"#),
            );
            for sources in [
                &[AuthSource::Native, AuthSource::Pi][..],
                &[AuthSource::Native][..],
            ] {
                let (outputs, _) =
                    credential_fixture::probe_with_sources(&paths, provider, json!({}), sources);
                assert_eq!(
                    outputs.len(),
                    sources.len(),
                    "{provider}, {raw_label}: {outputs:?}"
                );
                assert_eq!(outputs[0]["account"]["origin"], "native");
                line(&outputs[0], metric);
                if sources.contains(&AuthSource::Pi) {
                    assert!(!error(pi(&outputs)).is_empty());
                }
            }
        }

        write(
            &paths,
            PI_ACCOUNTS,
            &format!(r#"{{"{key}":[{{"accountId":"work\uD83D\uDE80","isActive":true}}]}}"#),
        );
        let (outputs, _) =
            credential_fixture::probe_with_sources(&paths, provider, json!({}), &[AuthSource::Pi]);
        assert_eq!(outputs.len(), 1, "{provider}: {outputs:?}");
        assert_eq!(outputs[0]["account"]["origin"], "pi");
        assert_eq!(outputs[0]["account"]["name"], "work🚀");
        line(&outputs[0], metric);
    }
}

#[test]
fn pi_list_reorder_preserves_public_ids_when_names_collide_with_opencode() {
    use openusage_cli::config::AuthSource;
    use std::collections::BTreeMap;

    let Some(paths) =
        hermetic::enter("pi_list_reorder_preserves_public_ids_when_names_collide_with_opencode")
    else {
        return;
    };
    let credentials = pi_auth();
    write(&paths, PI_AUTH, &credentials.to_string());
    write(&paths, AUTH, &auth().to_string());
    for (provider, pi_key, opencode_key) in [
        ("codex", "openai-codex", "openai"),
        ("copilot", "github-copilot", "github-copilot"),
    ] {
        write(
            &paths,
            ".local/share/opencode/accounts.json",
            &json!({opencode_key:[
                {"accountId":"pi:work","isActive":true}, {"accountId":"pi:personal"}
            ]})
            .to_string(),
        );
        let mut accounts = json!({pi_key:[
            {"accountId":"work","isActive":true},
            {"accountId":"personal","data": credentials[pi_key]}
        ]});
        let mut first = None;
        for names in [["work", "personal"], ["personal", "work"]] {
            write(&paths, PI_ACCOUNTS, &accounts.to_string());
            let (outputs, _) = credential_fixture::probe_with_sources(
                &paths,
                provider,
                json!({}),
                &[AuthSource::Pi],
            );
            assert_eq!(outputs.len(), 2, "{provider}: {outputs:?}");
            let ids: BTreeMap<_, _> = outputs
                .iter()
                .zip(names)
                .map(|(output, name)| {
                    assert_eq!(output["account"]["origin"], "pi");
                    assert_eq!(output["account"]["name"], name);
                    (name, output["account"]["id"].as_str().unwrap().to_owned())
                })
                .collect();
            assert_ne!(ids["work"], ids["personal"]);
            if let Some(expected) = &first {
                assert_eq!(&ids, expected, "{provider}");
            } else {
                first = Some(ids);
            }
            accounts[pi_key].as_array_mut().unwrap().reverse();
        }
    }
}

#[test]
fn pi_account_lists_preserve_auth_only_fallback_without_hiding_list_errors() {
    use openusage_cli::config::AuthSource;

    let Some(paths) =
        hermetic::enter("pi_account_lists_preserve_auth_only_fallback_without_hiding_list_errors")
    else {
        return;
    };
    write(&paths, PI_AUTH, &pi_auth().to_string());
    for (provider, key) in [("codex", "openai-codex"), ("copilot", "github-copilot")] {
        for (contents, valid_fallback) in [
            (" \n\t".to_owned(), true),
            (json!({"openai": [null]}).to_string(), true),
            ("{invalid".to_owned(), false),
            (json!({key: []}).to_string(), false),
            (json!({key: {}}).to_string(), false),
            (
                json!({key: [{"accountId":"a","isActive":true},{"accountId":"b","isActive":true}]})
                    .to_string(),
                false,
            ),
            (
                json!({key: [{"accountId":"duplicate","isActive":true},{"accountId":"duplicate"}]})
                    .to_string(),
                false,
            ),
        ] {
            write(&paths, PI_ACCOUNTS, &contents);
            let (outputs, observed) = credential_fixture::probe_with_sources(
                &paths,
                provider,
                json!({}),
                &[AuthSource::Pi],
            );
            assert_eq!(outputs.len(), 1, "{provider}/{contents}: {outputs:?}");
            if valid_fallback {
                pi(&outputs);
                assert!(!observed["requests"].as_array().unwrap().is_empty());
            } else {
                assert_eq!(outputs[0]["account"]["origin"], "pi");
                assert!(!error(&outputs[0]).is_empty());
                assert_eq!(observed["requests"], json!([]));
            }
        }
    }
}

#[test]
fn pi_missing_active_credentials_do_not_prevent_an_inactive_account_from_probing() {
    use openusage_cli::config::AuthSource;

    let Some(paths) = hermetic::enter(
        "pi_missing_active_credentials_do_not_prevent_an_inactive_account_from_probing",
    ) else {
        return;
    };
    let credentials = pi_auth();
    for (provider, key, label) in [
        ("codex", "openai-codex", "Session"),
        ("copilot", "github-copilot", "Credits"),
    ] {
        write(
            &paths,
            PI_ACCOUNTS,
            &json!({key:[
                {"accountId":"missing-active","isActive":true,"data":credentials[key]},
                {"accountId":"available","isActive":false,"data":credentials[key]}
            ]})
            .to_string(),
        );
        let (outputs, observed) =
            credential_fixture::probe_with_sources(&paths, provider, json!({}), &[AuthSource::Pi]);
        assert_eq!(outputs.len(), 2);
        assert!(!error(&outputs[0]).is_empty());
        assert_eq!(line(&outputs[1], label)["used"], 63.0);
        assert_eq!(
            observed["requests"].as_array().unwrap().len(),
            if provider == "codex" { 2 } else { 1 }
        );
        assert!(!paths.root.join(PI_AUTH).exists());
        assert_eq!(observed["writes"], json!([]));
    }
}

#[test]
fn pi_missing_empty_and_wrong_provider_keys_do_not_add_accounts() {
    let Some(paths) =
        hermetic::enter("pi_missing_empty_and_wrong_provider_keys_do_not_add_accounts")
    else {
        return;
    };
    native(&paths);
    for contents in [
        None,
        Some(""),
        Some(" \n\t"),
        Some("{}"),
        Some(
            r#"{"openai":{"type":"oauth","access":"modern","refresh":"modern","expires":4102444800000}}"#,
        ),
    ] {
        if let Some(contents) = contents {
            write(&paths, PI_AUTH, contents);
        } else {
            let _ = fs::remove_file(paths.root.join(PI_AUTH));
        }
        for (id, _) in PROVIDERS {
            let (outputs, observed) = probe(&paths, id, json!({}));
            assert_eq!(outputs.len(), 1, "{id}: {outputs:?}");
            assert_eq!(outputs[0]["account"]["origin"], "native");
            assert!(
                observed["subscriptions"]
                    .as_array()
                    .unwrap()
                    .contains(&json!(format!("~/{PI_AUTH}")))
            );
        }
    }
}

#[test]
fn pi_invalid_documents_and_credentials_are_account_scoped() {
    let Some(paths) = hermetic::enter("pi_invalid_documents_and_credentials_are_account_scoped")
    else {
        return;
    };
    native(&paths);
    write(&paths, AUTH, &auth().to_string());
    for contents in ["{bad", "null", "[]", "42"] {
        write(&paths, PI_AUTH, contents);
        for (id, _) in PROVIDERS {
            let (outputs, observed) = probe(&paths, id, json!({}));
            assert_eq!(outputs.len(), 3, "{id}: {outputs:?}");
            assert!(!error(pi(&outputs)).is_empty());
            assert_eq!(
                observed["requests"].as_array().unwrap().len(),
                if id == "copilot" { 2 } else { 4 }
            );
        }
    }
    for (id, key) in PROVIDERS {
        for entry in [
            Value::Null,
            json!({}),
            json!({"type":"api", "key":"wrong-format"}),
            json!({"type":"oauth", "access":"access", "refresh":"", "expires":"invalid"}),
        ] {
            let mut doc = pi_auth();
            doc[key] = entry;
            write(&paths, PI_AUTH, &doc.to_string());
            let (outputs, observed) = probe(&paths, id, json!({}));
            assert!(!error(pi(&outputs)).is_empty());
            assert_eq!(observed["writes"], json!([]));
        }
    }
}

#[test]
fn pi_copilot_uses_github_refresh_not_inference_access_and_rejects_enterprise() {
    let Some(paths) = hermetic::enter(
        "pi_copilot_uses_github_refresh_not_inference_access_and_rejects_enterprise",
    ) else {
        return;
    };
    // The Pi credential must remain bound to public GitHub even when native Copilot
    // is configured for an Enterprise Cloud tenant.
    // SAFETY: this mutation occurs only in the isolated hermetic child process.
    unsafe { std::env::set_var("GH_HOST", "acme.ghe.com") };
    let mut doc = pi_auth();
    write(&paths, PI_AUTH, &doc.to_string());
    let (outputs, observed) = probe(&paths, "copilot", json!({}));
    assert_eq!(outputs.len(), 1);
    assert_eq!(line(pi(&outputs), "Credits")["used"], 63.0);
    assert_eq!(
        observed["requests"][0]["headers"]["Authorization"],
        "token pi-copilot"
    );
    assert_eq!(
        observed["requests"][0]["url"],
        "https://api.github.com/copilot_internal/user"
    );
    assert_eq!(observed["writes"], json!([]));
    doc["github-copilot"]["enterpriseUrl"] = json!("enterprise.example");
    write(&paths, PI_AUTH, &doc.to_string());
    let (outputs, observed) = probe(&paths, "copilot", json!({}));
    assert!(error(pi(&outputs)).contains("Enterprise"));
    assert_eq!(
        observed["requests"],
        json!([]),
        "enterprise credentials must not go to public GitHub"
    );
}

#[test]
fn pi_opencode_go_api_key_keeps_its_typed_route_and_ignores_native_env() {
    use openusage_cli::config::AuthSource;

    let Some(paths) =
        hermetic::enter("pi_opencode_go_api_key_keeps_its_typed_route_and_ignores_native_env")
    else {
        return;
    };
    // SAFETY: this mutation occurs only in the isolated hermetic child process.
    unsafe { std::env::set_var("OPENCODE_API_KEY", "native-env-key") };
    write(
        &paths,
        PI_AUTH,
        &json!({"opencode-go":{"type":"api_key","key":"pi-go-key"}}).to_string(),
    );
    let pi_auth_before = fs::read(paths.root.join(PI_AUTH)).unwrap();
    let (outputs, observed) =
        credential_fixture::probe_with_sources(&paths, "opencode-go", json!({}), &[AuthSource::Pi]);

    assert_eq!(outputs.len(), 1, "{outputs:?}");
    assert_eq!(outputs[0]["account"]["origin"], "pi");
    assert_eq!(outputs[0]["account"]["id"], "pi-0");
    assert_eq!(line(&outputs[0], "Session")["used"], 63.0);
    assert_eq!(observed["requests"].as_array().unwrap().len(), 1);
    assert_eq!(
        observed["requests"][0]["url"],
        "https://opencode.ai/zen/go/v1/usage"
    );
    assert_eq!(
        observed["requests"][0]["headers"]["Authorization"],
        "Bearer pi-go-key"
    );
    assert_eq!(observed["writes"], json!([]));
    assert_eq!(fs::read(paths.root.join(PI_AUTH)).unwrap(), pi_auth_before);
    assert!(
        observed["subscriptions"]
            .as_array()
            .unwrap()
            .contains(&json!(format!("~/{PI_AUTH}")))
    );
    assert!(
        observed["collectedSubscriptions"]
            .as_array()
            .unwrap()
            .iter()
            .any(
                |subscription| subscription["path"] == json!(paths.root.join(PI_AUTH))
                    && subscription["existed"] == true
            )
    );
}

#[test]
fn pi_openrouter_accepts_literal_api_keys_and_permanent_oauth_keys_only() {
    let Some(paths) =
        hermetic::enter("pi_openrouter_accepts_literal_api_keys_and_permanent_oauth_keys_only")
    else {
        return;
    };
    for entry in [
        json!({"type":"api_key","key":"pi-router"}),
        json!({"type":"oauth","access":"pi-router","refresh":"","expires":9007199254740991_u64}),
    ] {
        write(&paths, PI_AUTH, &json!({"openrouter":entry}).to_string());
        let (outputs, observed) = probe(&paths, "openrouter", json!({}));
        assert_eq!(outputs.len(), 1);
        assert_eq!(line(pi(&outputs), "Balance")["value"], "$4");
        assert_eq!(observed["requests"].as_array().unwrap().len(), 2);
        assert_eq!(observed["writes"], json!([]));
    }
    for key in ["!echo secret", "$OPENROUTER_API_KEY", "${KEY}", ""] {
        write(
            &paths,
            PI_AUTH,
            &json!({"openrouter":{"type":"api_key","key":key}}).to_string(),
        );
        let (outputs, observed) = probe(&paths, "openrouter", json!({}));
        assert!(!error(pi(&outputs)).is_empty());
        assert_eq!(
            observed["requests"],
            json!([]),
            "expressions are not credentials or executable input"
        );
    }
}

#[test]
fn pi_oauth_refresh_is_locked_and_preserves_other_sources_and_metadata() {
    let Some(paths) =
        hermetic::enter("pi_oauth_refresh_is_locked_and_preserves_other_sources_and_metadata")
    else {
        return;
    };
    native(&paths);
    let oc = auth();
    write(&paths, AUTH, &oc.to_string());
    let oc_bytes = fs::read(paths.root.join(AUTH)).unwrap();
    for (id, key) in [("claude", "anthropic"), ("codex", "openai-codex")] {
        for (reactive, no_rotation) in [(false, false), (true, false), (false, true)] {
            let mut doc = pi_auth();
            doc[key]["extra"] = json!({"preserved":true});
            if !reactive {
                doc[key]["expires"] = json!(0);
            }
            write(&paths, PI_AUTH, &doc.to_string());
            let before = chrono::Utc::now().timestamp_millis();
            let (outputs, observed) = probe(
                &paths,
                id,
                json!({"prefix":"pi","authPath":format!("~/{PI_AUTH}"),"providerKey":key,"retryPi":reactive,"noRotation":no_rotation,"changeDuringRefresh":true}),
            );
            assert_eq!(line(pi(&outputs), "Session")["used"], 63.0);
            let saved: Value =
                serde_json::from_slice(&fs::read(paths.root.join(PI_AUTH)).unwrap()).unwrap();
            assert_eq!(saved[key]["access"], "pi-renewed");
            assert_eq!(
                saved[key]["refresh"],
                if no_rotation {
                    doc[key]["refresh"].as_str().unwrap()
                } else {
                    "pi-rotated"
                }
            );
            assert_eq!(saved[key]["extra"], doc[key]["extra"]);
            let expires = saved[key]["expires"].as_i64().unwrap();
            let renewal_delay = if id == "claude" { 3_300_000 } else { 3_600_000 };
            assert!(
                expires >= before + renewal_delay
                    && expires <= chrono::Utc::now().timestamp_millis() + renewal_delay
            );
            assert_eq!(saved["concurrentSibling"]["key"], "preserve-latest");
            for other in doc
                .as_object()
                .unwrap()
                .keys()
                .filter(|other| *other != key)
            {
                assert_eq!(saved[other], doc[other]);
            }
            assert_eq!(fs::read(paths.root.join(AUTH)).unwrap(), oc_bytes);
            assert_eq!(
                observed["locks"],
                json!([{"path":format!("~/{PI_AUTH}"),"held":true}])
            );
            assert!(!paths.root.join(format!("{PI_AUTH}.lock")).exists());
            assert_eq!(observed["writes"].as_array().unwrap().len(), 1);
            assert_eq!(observed["writes"][0]["path"], format!("~/{PI_AUTH}"));
            let refresh = observed["requests"]
                .as_array()
                .unwrap()
                .iter()
                .find(|request| request["method"] == "POST")
                .unwrap();
            let body = refresh["bodyText"].as_str().unwrap();
            assert!(body.contains(doc[key]["refresh"].as_str().unwrap()));
            if id == "codex" {
                assert!(body.contains("client_id=app_EMoamEEZ73f0CkXaXp7hrann"));
            }
        }
    }
}

#[test]
fn pi_refresh_failures_are_visible_and_release_the_shared_lock() {
    let Some(paths) =
        hermetic::enter("pi_refresh_failures_are_visible_and_release_the_shared_lock")
    else {
        return;
    };
    for (id, key) in [("claude", "anthropic"), ("codex", "openai-codex")] {
        for failure in [
            "writeFailure",
            "corruptDuringRefresh",
            "replaceLoginDuringRefresh",
            "invalidExpiry",
        ] {
            let mut doc = pi_auth();
            doc[key]["expires"] = json!(0);
            write(&paths, PI_AUTH, &doc.to_string());
            let before = fs::read(paths.root.join(PI_AUTH)).unwrap();
            let mut options =
                json!({"prefix":"pi","authPath":format!("~/{PI_AUTH}"),"providerKey":key});
            options[failure] = json!(true);
            let (outputs, observed) = probe(&paths, id, options);
            assert!(
                !error(pi(&outputs)).is_empty(),
                "{id}/{failure}: {outputs:?}"
            );
            assert!(!paths.root.join(format!("{PI_AUTH}.lock")).exists());
            assert_eq!(
                observed["locks"],
                json!([{"path":format!("~/{PI_AUTH}"),"held":true}])
            );
            assert_eq!(
                observed["requests"].as_array().unwrap().len(),
                1,
                "no usage after failed refresh"
            );
            if ["writeFailure", "invalidExpiry"].contains(&failure) {
                assert_eq!(fs::read(paths.root.join(PI_AUTH)).unwrap(), before);
            }
            if failure == "replaceLoginDuringRefresh" {
                let saved: Value =
                    serde_json::from_slice(&fs::read(paths.root.join(PI_AUTH)).unwrap()).unwrap();
                assert_eq!(saved[key]["access"], "different-login");
                assert_eq!(observed["writes"], json!([]));
            }
        }
    }
}

#[test]
fn pi_refresh_rereads_after_lock_and_skips_only_already_fresh_credentials() {
    let Some(paths) =
        hermetic::enter("pi_refresh_rereads_after_lock_and_skips_only_already_fresh_credentials")
    else {
        return;
    };
    for (id, key) in [("claude", "anthropic"), ("codex", "openai-codex")] {
        for (reactive, updated_expired) in
            [(false, false), (true, false), (false, true), (true, true)]
        {
            let mut doc = pi_auth();
            if !reactive {
                doc[key]["expires"] = json!(0);
            }
            write(&paths, PI_AUTH, &doc.to_string());
            let (outputs, observed) = probe(
                &paths,
                id,
                json!({"prefix":"pi","authPath":format!("~/{PI_AUTH}"),"providerKey":key,"retryPi":reactive,"updateBeforeLock":true,"updatedExpired":updated_expired}),
            );
            assert_eq!(line(pi(&outputs), "Session")["used"], 63.0);
            let posts: Vec<_> = observed["requests"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|request| request["method"] == "POST")
                .collect();
            assert_eq!(
                posts.len(),
                usize::from(updated_expired),
                "{id}/reactive={reactive}/expired={updated_expired}: {observed}"
            );
            if updated_expired {
                assert!(
                    posts[0]["bodyText"]
                        .as_str()
                        .unwrap()
                        .contains("pi-latest-refresh")
                );
            }
            let saved: Value =
                serde_json::from_slice(&fs::read(paths.root.join(PI_AUTH)).unwrap()).unwrap();
            assert_eq!(
                saved[key]["access"],
                if updated_expired {
                    "pi-renewed"
                } else {
                    "pi-latest"
                }
            );
            assert_eq!(
                observed["writes"].as_array().unwrap().len(),
                usize::from(updated_expired)
            );
            assert!(!paths.root.join(format!("{PI_AUTH}.lock")).exists());
        }
    }
}

#[test]
fn pi_authentication_failures_never_retry_with_native_or_opencode() {
    let Some(paths) =
        hermetic::enter("pi_authentication_failures_never_retry_with_native_or_opencode")
    else {
        return;
    };
    native(&paths);
    write(&paths, AUTH, &auth().to_string());
    for (id, key) in PROVIDERS {
        write(&paths, PI_AUTH, &pi_auth().to_string());
        let (outputs, observed) = probe(
            &paths,
            id,
            json!({"prefix":"pi","authPath":format!("~/{PI_AUTH}"),"providerKey":key,"rejectPi":true}),
        );
        assert_eq!(outputs.len(), 3);
        assert!(!error(pi(&outputs)).is_empty());
        let requests = observed["requests"].as_array().unwrap();
        let offset = if id == "copilot" { 2 } else { 4 };
        for request in &requests[offset..] {
            if request["method"] == "POST" {
                assert!(request["bodyText"].as_str().unwrap().contains("pi-"));
            } else {
                assert!(
                    request["headers"]["Authorization"]
                        .as_str()
                        .unwrap()
                        .contains("pi-")
                );
            }
        }
    }
}

#[test]
fn pi_subscription_survives_the_daemon_discovery_lifecycle_with_probes_disabled() {
    let Some(paths) = hermetic::enter(
        "pi_subscription_survives_the_daemon_discovery_lifecycle_with_probes_disabled",
    ) else {
        return;
    };
    use openusage_cli::{
        daemon::DaemonState, plugin_engine::manifest, restart_watcher::ProviderWatchCommand,
    };
    use std::{path::Path, time::Duration};
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let plugins: Vec<_> = manifest::load_plugins_from_dir(&root.join("vendor/crossusage/plugins"))
        .into_iter()
        .filter(|plugin| {
            plugin.manifest.id == "opencode-go"
                || PROVIDERS.iter().any(|(id, _)| *id == plugin.manifest.id)
        })
        .collect();
    assert_eq!(plugins.len(), 5);
    for plugin in &plugins {
        let file = format!("{}.js", plugin.manifest.id);
        fs::copy(
            root.join("plugin-overrides").join(&file),
            paths.overrides.join(file),
        )
        .unwrap();
    }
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
        let path = paths.root.join(PI_AUTH);
        let accounts_path = paths.root.join(PI_ACCOUNTS);
        let monitor = tokio::spawn(async move {
            for exists in [false, true, false] {
                for _ in 0..5 {
                    let ProviderWatchCommand::ClearProvider { provider_id, ack } =
                        rx.recv().await.unwrap()
                    else {
                        panic!("clear before discovery");
                    };
                    ack.send(()).unwrap();
                    let ProviderWatchCommand::ReplaceProvider {
                        provider_id: replaced,
                        files,
                        ack,
                    } = rx.recv().await.unwrap()
                    else {
                        panic!("replace after discovery");
                    };
                    assert_eq!(replaced, provider_id);
                    assert_eq!(files.iter().filter(|file| file.path == path).count(), 1);
                    let pi = files
                        .iter()
                        .find(|file| file.path == path)
                        .expect("Pi subscription collected even without account probes");
                    assert_eq!(pi.existed_at_declaration, exists);
                    let accounts: Vec<_> = files
                        .iter()
                        .filter(|file| file.path == accounts_path)
                        .collect();
                    if matches!(provider_id.as_str(), "codex" | "copilot") {
                        assert_eq!(accounts.len(), 1, "{provider_id}");
                        assert_eq!(accounts[0].existed_at_declaration, exists);
                    } else {
                        assert!(accounts.is_empty(), "{provider_id}");
                    }
                    ack.send(()).unwrap();
                }
            }
        });
        tokio::time::timeout(Duration::from_secs(10), async {
            for exists in [false, true, false] {
                if exists {
                    write(&paths, PI_AUTH, &pi_auth().to_string());
                    write(&paths, PI_ACCOUNTS, "{}");
                } else {
                    let _ = fs::remove_file(paths.root.join(PI_AUTH));
                    let _ = fs::remove_file(paths.root.join(PI_ACCOUNTS));
                }
                assert!(state.refresh(None).await.unwrap().is_empty());
                assert!(state.cached(None).await.is_empty());
            }
            monitor.await.unwrap();
        })
        .await
        .expect("watch acknowledgements complete");
    });
}

#[test]
fn pi_opencode_go_key_is_separate_from_native_and_uses_official_usage_api() {
    let Some(paths) =
        hermetic::enter("pi_opencode_go_key_is_separate_from_native_and_uses_official_usage_api")
    else {
        return;
    };
    write(
        &paths,
        AUTH,
        r#"{"opencode-go":{"type":"api","key":"native-go"}}"#,
    );
    let contents =
        r#"{"opencode-go":{"type":"api_key","key":" pi-go "},"sibling":{"key":"untouched"}}"#;
    write(&paths, PI_AUTH, contents);
    let (outputs, observed) = probe(&paths, "opencode-go", json!({}));
    assert_eq!(outputs.len(), 2, "{outputs:?}");
    assert_eq!(outputs[0]["account"]["origin"], "native");
    assert_eq!(line(&outputs[0], "Session")["used"], 11.0);
    let output = pi(&outputs);
    assert_eq!(output["plan"], "Go");
    for (label, used, period) in [
        ("Session", 63.0, 18_000_000_u64),
        ("Weekly", 40.0, 604_800_000),
        ("Monthly", 8.0, 2_592_000_000),
    ] {
        let metric = line(output, label);
        assert_eq!(metric["used"], used);
        assert_eq!(metric["limit"], 100.0);
        assert_eq!(metric["format"], json!({"kind":"percent"}));
        assert_eq!(metric["periodDurationMs"], period);
    }
    assert_eq!(
        observed["requests"],
        json!([
            {"method":"GET","url":"https://opencode.ai/zen/go/v1/usage",
             "headers":{"Authorization":"Bearer native-go","Accept":"application/json"},"timeoutMs":15000},
            {"method":"GET","url":"https://opencode.ai/zen/go/v1/usage",
             "headers":{"Authorization":"Bearer pi-go","Accept":"application/json"},"timeoutMs":15000}
        ])
    );
    assert_eq!(observed["writes"], json!([]));
    assert_eq!(
        fs::read_to_string(paths.root.join(PI_AUTH)).unwrap(),
        contents
    );
    assert!(!paths.root.join(format!("{PI_AUTH}.lock")).exists());
    assert!(
        observed["collectedSubscriptions"]
            .as_array()
            .unwrap()
            .iter()
            .any(
                |subscription| subscription["path"] == json!(paths.root.join(PI_AUTH))
                    && subscription["existed"] == true
            )
    );
}

#[test]
fn pi_opencode_go_source_selection_never_relabels_native_opencode_credentials() {
    let Some(paths) = hermetic::enter(
        "pi_opencode_go_source_selection_never_relabels_native_opencode_credentials",
    ) else {
        return;
    };
    use openusage_cli::config::AuthSource;
    write(
        &paths,
        AUTH,
        r#"{"opencode-go":{"type":"api","key":"native-go"}}"#,
    );
    write(
        &paths,
        PI_AUTH,
        r#"{"opencode-go":{"type":"api_key","key":"pi-go"}}"#,
    );
    for (sources, expected) in [
        (vec![AuthSource::Pi], Some(("pi", "pi-go"))),
        (vec![AuthSource::Native], Some(("native", "native-go"))),
        (vec![AuthSource::Opencode], None),
        (vec![], None),
    ] {
        let (outputs, observed) =
            credential_fixture::probe_with_sources(&paths, "opencode-go", json!({}), &sources);
        assert_eq!(outputs.len(), usize::from(expected.is_some()));
        assert_eq!(
            observed["requests"].as_array().unwrap().len(),
            outputs.len()
        );
        if let Some((origin, key)) = expected {
            assert_eq!(outputs[0]["account"]["origin"], origin);
            assert_eq!(
                observed["requests"][0]["headers"]["Authorization"],
                format!("Bearer {key}")
            );
        }
        assert_eq!(observed["writes"], json!([]));
    }
}

#[test]
fn pi_opencode_go_missing_files_and_entries_do_not_add_accounts_or_create_files() {
    let Some(paths) = hermetic::enter(
        "pi_opencode_go_missing_files_and_entries_do_not_add_accounts_or_create_files",
    ) else {
        return;
    };
    write(
        &paths,
        AUTH,
        r#"{"opencode-go":{"type":"api","key":"native-go"}}"#,
    );
    for contents in [
        None,
        Some(""),
        Some(" \n\t"),
        Some("{}"),
        Some(r#"{"openrouter":{"type":"api_key","key":"wrong-provider"}}"#),
    ] {
        if let Some(contents) = contents {
            write(&paths, PI_AUTH, contents);
        } else {
            assert!(!paths.root.join(PI_AUTH).exists());
        }
        let (outputs, observed) = probe(&paths, "opencode-go", json!({}));
        assert_eq!(outputs.len(), 1, "{outputs:?}");
        assert_eq!(outputs[0]["account"]["origin"], "native");
        assert_eq!(line(&outputs[0], "Session")["used"], 11.0);
        assert_eq!(observed["requests"].as_array().unwrap().len(), 1);
        assert_eq!(observed["writes"], json!([]));
        assert_eq!(paths.root.join(PI_AUTH).exists(), contents.is_some());
    }
    fs::remove_file(paths.root.join(PI_AUTH)).unwrap();
    write(
        &paths,
        PI_AUTH,
        r#"{"opencode-go":{"type":"api_key","key":"pi-go"}}"#,
    );
    fs::remove_file(paths.root.join(AUTH)).unwrap();
    let (outputs, observed) = probe(&paths, "opencode-go", json!({}));
    assert_eq!(
        outputs.len(),
        1,
        "absent native error must not hide Pi: {outputs:?}"
    );
    assert_eq!(line(pi(&outputs), "Session")["used"], 63.0);
    assert_eq!(observed["requests"].as_array().unwrap().len(), 1);
}

#[test]
fn pi_opencode_go_invalid_credentials_are_visible_without_native_fallback() {
    let Some(paths) =
        hermetic::enter("pi_opencode_go_invalid_credentials_are_visible_without_native_fallback")
    else {
        return;
    };
    write(
        &paths,
        AUTH,
        r#"{"opencode-go":{"type":"api","key":"native-go"}}"#,
    );
    let mut documents = vec!["{bad".to_owned(), "null".into(), "[]".into(), "42".into()];
    for entry in [
        Value::Null,
        json!({}),
        json!({"type":"api", "key":"wrong-format"}),
        json!({"type":"oauth", "access":"wrong-format"}),
        json!({"type":"api_key", "key":42}),
        json!({"type":"api_key", "key":" "}),
        json!({"type":"api_key", "key":"!echo secret"}),
        json!({"type":"api_key", "key":"$OPENCODE_GO_API_KEY"}),
        json!({"type":"api_key", "key":"${KEY}"}),
    ] {
        documents.push(json!({"opencode-go":entry}).to_string());
    }
    for contents in documents {
        write(&paths, PI_AUTH, &contents);
        let (outputs, observed) = probe(&paths, "opencode-go", json!({}));
        assert_eq!(outputs.len(), 2, "{contents}: {outputs:?}");
        assert!(!error(pi(&outputs)).is_empty());
        assert_eq!(line(&outputs[0], "Session")["used"], 11.0);
        assert_eq!(observed["requests"].as_array().unwrap().len(), 1);
        assert_eq!(observed["writes"], json!([]));
        assert_eq!(
            fs::read_to_string(paths.root.join(PI_AUTH)).unwrap(),
            contents
        );
        assert!(!paths.root.join(format!("{PI_AUTH}.lock")).exists());
    }
    fs::remove_file(paths.root.join(PI_AUTH)).unwrap();
    fs::create_dir(paths.root.join(PI_AUTH)).unwrap();
    let (outputs, observed) = probe(&paths, "opencode-go", json!({}));
    assert_eq!(outputs.len(), 2);
    assert!(!error(pi(&outputs)).is_empty());
    assert_eq!(observed["requests"].as_array().unwrap().len(), 1);
}

#[test]
fn pi_opencode_go_rejected_key_does_not_retry_with_native_credentials() {
    let Some(paths) =
        hermetic::enter("pi_opencode_go_rejected_key_does_not_retry_with_native_credentials")
    else {
        return;
    };
    write(
        &paths,
        AUTH,
        r#"{"opencode-go":{"type":"api","key":"native-go"}}"#,
    );
    write(
        &paths,
        PI_AUTH,
        r#"{"opencode-go":{"type":"api_key","key":"pi-go"}}"#,
    );
    let (outputs, observed) = credential_fixture::probe_with_sources(
        &paths,
        "opencode-go",
        json!({"rejectPi":true}),
        &[openusage_cli::config::AuthSource::Pi],
    );
    assert_eq!(outputs.len(), 1);
    assert!(error(pi(&outputs)).contains("key was rejected"));
    assert_eq!(observed["requests"].as_array().unwrap().len(), 1);
    assert_eq!(
        observed["requests"][0]["headers"]["Authorization"],
        "Bearer pi-go"
    );
    assert_eq!(observed["writes"], json!([]));
}
