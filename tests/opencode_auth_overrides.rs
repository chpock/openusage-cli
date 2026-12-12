mod support;

use openusage_cli::{config::EnabledAuthSources, plugin_engine::manifest};
use serde_json::{Value, json};
use std::{fs, path::Path};
use support::credential_fixture::{AUTH, auth, probe, probe_with_sources, write};
use support::hermetic::{self, HermeticPaths};

fn native(paths: &HermeticPaths) {
    write(paths, ".claude/.credentials.json", &json!({"claudeAiOauth":{
        "accessToken":"native-claude", "refreshToken":"native-refresh", "expiresAt":4102444800000_u64
    }}).to_string());
    write(
        paths,
        ".config/openusage/openrouter.json",
        r#"{"apiKey":"native-router"}"#,
    );
}

fn line<'a>(output: &'a Value, label: &str) -> &'a Value {
    output["lines"]
        .as_array()
        .unwrap()
        .iter()
        .find(|line| line["label"] == label)
        .unwrap_or_else(|| panic!("missing {label}: {output}"))
}

fn error(output: &Value) -> &str {
    line(output, "Error")["text"].as_str().unwrap()
}

fn assert_accounts(outputs: &[Value], origins: &[&str]) {
    assert_eq!(outputs.len(), origins.len(), "{outputs:?}");
    for (output, origin) in outputs.iter().zip(origins) {
        assert_eq!(output["account"]["origin"], *origin);
        assert_eq!(
            output["account"]["id"],
            if *origin == "native" {
                "default"
            } else {
                "opencode-0"
            }
        );
    }
}

#[test]
fn opencode_credentials_keep_native_accounts_and_metrics_separate() {
    let Some(paths) =
        hermetic::enter("opencode_credentials_keep_native_accounts_and_metrics_separate")
    else {
        return;
    };
    native(&paths);
    write(&paths, AUTH, &auth().to_string());
    for id in ["claude", "openrouter"] {
        let (outputs, obs) = probe(&paths, id, json!({}));
        assert_accounts(&outputs, &["native", "opencode"]);
        let (label, native_used, oc_used) = if id == "claude" {
            ("Session", 11.0, 37.0)
        } else {
            ("Credits", 2.5, 4.0)
        };
        assert_eq!(line(&outputs[0], label)["used"], native_used);
        assert_eq!(line(&outputs[1], label)["used"], oc_used);
        assert_eq!(obs["writes"], json!([]));
        if id == "claude" {
            assert_eq!(
                obs["localUsage"].as_array().unwrap().len(),
                1,
                "only native may scan Claude Code logs"
            );
            assert!(
                outputs[1]["lines"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .all(|l| l["label"] != "Today")
            );
        } else {
            assert_eq!(line(&outputs[0], "Balance")["value"], "$7.5");
            assert_eq!(line(&outputs[0], "Today")["value"], "$1.25");
            assert_eq!(line(&outputs[1], "Balance")["value"], "$6");
            assert_eq!(line(&outputs[1], "Today")["value"], "$1.25");
        }
        let tokens: Vec<_> = obs["requests"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["headers"]["Authorization"].as_str().unwrap())
            .collect();
        assert_eq!(
            tokens,
            if id == "claude" {
                vec![
                    "Bearer native-claude",
                    "Bearer native-claude",
                    "Bearer oc-claude",
                    "Bearer oc-claude",
                ]
            } else {
                vec![
                    "Bearer native-router",
                    "Bearer native-router",
                    "Bearer oc-router",
                    "Bearer oc-router",
                ]
            }
        );
    }
}

#[test]
fn opencode_sources_filter_before_probe_and_never_fall_back() {
    let Some(paths) = hermetic::enter("opencode_sources_filter_before_probe_and_never_fall_back")
    else {
        return;
    };
    native(&paths);
    for (id, provider) in [("claude", "claude"), ("openrouter", "router")] {
        write(&paths, AUTH, &auth().to_string());
        let selected = |selection: &str, options| {
            let sources: EnabledAuthSources = serde_yaml::from_str(selection).unwrap();
            probe_with_sources(&paths, id, options, sources.for_plugin(id))
        };
        for (selection, origins) in [
            ("{default: [native, opencode]}", vec!["native", "opencode"]),
            ("{default: [native]}", vec!["native"]),
            ("{default: [opencode]}", vec!["opencode"]),
            ("{default: []}", vec![]),
        ] {
            let (outputs, obs) = selected(selection, json!({}));
            assert_accounts(&outputs, &origins);
            let expected = origins
                .iter()
                .flat_map(|origin| {
                    let prefix = if *origin == "native" { "native" } else { "oc" };
                    // Claude reads usage and profile; OpenRouter reads credits and key details.
                    std::iter::repeat_n(format!("Bearer {prefix}-{provider}"), 2)
                })
                .collect::<Vec<_>>();
            let tokens = obs["requests"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| r["headers"]["Authorization"].as_str().unwrap())
                .collect::<Vec<_>>();
            assert_eq!(tokens, expected);
            assert_eq!(obs["writes"], json!([]));
        }
        let (outputs, obs) = selected("{default: [opencode]}", json!({"reject":true}));
        assert_accounts(&outputs, &["opencode"]);
        assert!(!error(&outputs[0]).is_empty());
        let requests = obs["requests"].as_array().unwrap();
        assert_eq!(requests.len(), if id == "claude" { 3 } else { 2 });
        assert!(requests.iter().all(|r| !r.to_string().contains("native-")));
    }
}

#[test]
fn opencode_only_credentials_work_without_native_login() {
    let Some(paths) = hermetic::enter("opencode_only_credentials_work_without_native_login") else {
        return;
    };
    write(&paths, AUTH, &auth().to_string());
    for id in ["claude", "openrouter"] {
        let (outputs, _) = probe(&paths, id, json!({}));
        // Claude can still display unauthenticated local spend; only native errors are suppressed.
        let output = outputs
            .iter()
            .find(|o| o["account"]["origin"] == "opencode")
            .unwrap();
        assert_eq!(output["account"]["id"], "opencode-0");
        assert!(
            output["lines"]
                .as_array()
                .unwrap()
                .iter()
                .all(|l| l["label"] != "Error")
        );
    }
}

#[test]
fn opencode_missing_empty_and_invalid_inputs_are_source_scoped() {
    let Some(paths) =
        hermetic::enter("opencode_missing_empty_and_invalid_inputs_are_source_scoped")
    else {
        return;
    };
    native(&paths);
    for id in ["claude", "openrouter"] {
        for text in [
            None,
            Some(""),
            Some("   "),
            Some("{}"),
            Some(r#"{"other":{}}"#),
        ] {
            if let Some(text) = text {
                write(&paths, AUTH, text);
            } else {
                let _ = fs::remove_file(paths.root.join(AUTH));
            }
            let (outputs, obs) = probe(&paths, id, json!({}));
            assert_accounts(&outputs, &["native"]);
            assert_eq!(obs["writes"], json!([]));
        }
        let key = if id == "claude" {
            "anthropic"
        } else {
            "openrouter"
        };
        for block in [
            Value::Null,
            json!([]),
            json!({}),
            json!({"type":"wrong","key":"secret","access":"secret"}),
            json!({"type":"api","key":"   "}),
            json!({"type":"oauth","access":"a","refresh":"r","expires":"1793493586905"}),
        ] {
            write(&paths, AUTH, &json!({key:block}).to_string());
            let (outputs, obs) = probe(&paths, id, json!({}));
            assert_accounts(&outputs, &["native", "opencode"]);
            assert!(!error(&outputs[1]).contains("secret"));
            assert_eq!(
                obs["requests"].as_array().unwrap().len(),
                2,
                "invalid source makes no requests"
            );
        }
        for text in ["{bad", "[]", "null"] {
            write(&paths, AUTH, text);
            let (outputs, _) = probe(&paths, id, json!({}));
            assert_accounts(&outputs, &["native", "opencode"]);
            assert!(!error(&outputs[1]).is_empty());
        }
    }
}

#[test]
fn claude_opencode_refresh_preserves_file_and_native_credentials() {
    let Some(paths) =
        hermetic::enter("claude_opencode_refresh_preserves_file_and_native_credentials")
    else {
        return;
    };
    native(&paths);
    let native_path = paths.root.join(".claude/.credentials.json");
    let native_before = fs::read(&native_path).unwrap();
    for (retry, no_rotation) in [(false, false), (true, false), (false, true)] {
        let mut doc = auth();
        doc["anthropic"]["extra"] = json!("preserve-entry");
        if !retry {
            doc["anthropic"]["expires"] = json!(0);
        }
        write(&paths, AUTH, &doc.to_string());
        let (outputs, obs) = probe(
            &paths,
            "claude",
            json!({"retry":retry,"noRotation":no_rotation,"changeDuringRefresh":true}),
        );
        assert_accounts(&outputs, &["native", "opencode"]);
        assert_eq!(line(&outputs[1], "Session")["used"], 37.0);
        let saved: Value =
            serde_json::from_str(&fs::read_to_string(paths.root.join(AUTH)).unwrap()).unwrap();
        assert_eq!(saved["anthropic"]["access"], "oc-renewed");
        assert_eq!(
            saved["anthropic"]["refresh"],
            if no_rotation {
                "oc-refresh"
            } else {
                "oc-rotated"
            }
        );
        let expiry = saved["anthropic"]["expires"].as_u64().unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        assert!(expiry > now + 3_500_000 && expiry <= now + 3_600_000);
        assert_eq!(saved["anthropic"]["extra"], "preserve-entry");
        assert_eq!(saved["openrouter"], doc["openrouter"]);
        assert_eq!(saved["unrelated"], doc["unrelated"]);
        assert_eq!(saved["concurrentSibling"]["key"], "preserve-latest");
        assert_eq!(fs::read(&native_path).unwrap(), native_before);
        let writes = obs["writes"].as_array().unwrap();
        assert_eq!(writes.len(), 1);
        assert_eq!(writes[0]["path"], format!("~/{AUTH}"));
        let requests = obs["requests"].as_array().unwrap();
        let refresh: Vec<_> = requests.iter().filter(|r| r["method"] == "POST").collect();
        assert_eq!(refresh.len(), 1);
        let body: Value = serde_json::from_str(refresh[0]["bodyText"].as_str().unwrap()).unwrap();
        assert_eq!(body["grant_type"], "refresh_token");
        assert_eq!(body["refresh_token"], "oc-refresh");
        assert!(
            requests
                .iter()
                .any(|r| r["headers"]["Authorization"] == "Bearer oc-renewed")
        );
    }
}

#[test]
fn claude_opencode_refresh_persistence_failure_is_visible() {
    let Some(paths) = hermetic::enter("claude_opencode_refresh_persistence_failure_is_visible")
    else {
        return;
    };
    for options in [
        json!({"writeFailure":true}),
        json!({"corruptDuringRefresh":true}),
    ] {
        let mut doc = auth();
        doc["anthropic"]["expires"] = json!(0);
        write(&paths, AUTH, &doc.to_string());
        let (outputs, obs) = probe(&paths, "claude", options.clone());
        let output = outputs
            .iter()
            .find(|o| o["account"]["origin"] == "opencode")
            .unwrap();
        assert!(error(output).contains("OpenCode"));
        assert!(!error(output).contains("oc-refresh"));
        assert!(
            !obs["requests"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["url"] == "https://api.anthropic.com/api/oauth/usage")
        );
        if options["writeFailure"] == true {
            let saved: Value =
                serde_json::from_str(&fs::read_to_string(paths.root.join(AUTH)).unwrap()).unwrap();
            assert_eq!(saved, doc);
        } else {
            assert_eq!(fs::read_to_string(paths.root.join(AUTH)).unwrap(), "{bad");
        }
    }
}

#[test]
fn claude_native_refresh_keeps_its_original_destination() {
    let Some(paths) = hermetic::enter("claude_native_refresh_keeps_its_original_destination")
    else {
        return;
    };
    native(&paths);
    write(&paths, AUTH, &auth().to_string());
    let native_path = paths.root.join(".claude/.credentials.json");
    let mut native_doc: Value = serde_json::from_slice(&fs::read(&native_path).unwrap()).unwrap();
    native_doc["claudeAiOauth"]["expiresAt"] = json!(0);
    native_doc["nativeExtra"] = json!("preserved");
    fs::write(&native_path, native_doc.to_string()).unwrap();
    let opencode_before = fs::read(paths.root.join(AUTH)).unwrap();
    let (outputs, obs) = probe(&paths, "claude", json!({}));
    assert_accounts(&outputs, &["native", "opencode"]);
    assert!(
        outputs[0]["lines"]
            .as_array()
            .unwrap()
            .iter()
            .all(|line| line["label"] != "Error")
    );
    assert_eq!(fs::read(paths.root.join(AUTH)).unwrap(), opencode_before);
    let saved: Value = serde_json::from_slice(&fs::read(native_path).unwrap()).unwrap();
    assert_eq!(saved["nativeExtra"], "preserved");
    assert_eq!(saved["claudeAiOauth"]["accessToken"], "oc-renewed");
    let writes = obs["writes"].as_array().unwrap();
    assert_eq!(writes.len(), 1);
    assert_eq!(writes[0]["path"], "~/.claude/.credentials.json");
    let request = obs["requests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["method"] == "POST")
        .unwrap();
    let body: Value = serde_json::from_str(request["bodyText"].as_str().unwrap()).unwrap();
    assert_eq!(body["refresh_token"], "native-refresh");
}

#[test]
fn opencode_watch_survives_daemon_clear_discover_replace_lifecycle() {
    let Some(paths) =
        hermetic::enter("opencode_watch_survives_daemon_clear_discover_replace_lifecycle")
    else {
        return;
    };
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let plugins: Vec<_> = manifest::load_plugins_from_dir(&root.join("vendor/crossusage/plugins"))
        .into_iter()
        .filter(|p| ["claude", "openrouter"].contains(&p.manifest.id.as_str()))
        .collect();
    assert_eq!(plugins.len(), 2);
    for plugin in &plugins {
        let file = format!("{}.js", plugin.manifest.id);
        fs::copy(
            root.join("plugin-overrides").join(&file),
            paths.overrides.join(file),
        )
        .unwrap();
    }
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(async {
        use openusage_cli::{daemon::DaemonState, restart_watcher::ProviderWatchCommand};
        use std::time::Duration;
        use tokio::sync::mpsc;

        use openusage_cli::plugin_engine::executor::{
            PluginExecutor, PluginExecutorConfig, SandboxExecutorOptions,
        };
        let (tx, mut rx) = mpsc::unbounded_channel();
        let executor = PluginExecutor::spawn(
            PluginExecutorConfig::new(&paths.app_data, "test")
                .with_plugin_overrides_dir(Some(paths.overrides.clone()))
                .with_sandbox(SandboxExecutorOptions::new(&paths.root)),
        )
        .expect("sandboxed plugin executor");
        let state = DaemonState::new(plugins, executor, Some(tx))
            .with_enabled_auth_sources(serde_yaml::from_str("default: []").unwrap());
        let expected_path = paths.root.join(AUTH);
        let monitor = tokio::spawn(async move {
            for exists in [false, true, false] {
                for _ in 0..2 {
                    let clear = rx.recv().await.unwrap();
                    let ProviderWatchCommand::ClearProvider { provider_id, ack } = clear else {
                        panic!("clear before discovery");
                    };
                    ack.send(()).unwrap();
                    let replace = rx.recv().await.unwrap();
                    let ProviderWatchCommand::ReplaceProvider {
                        provider_id: replaced,
                        files,
                        ack,
                    } = replace
                    else {
                        panic!("replace after discovery");
                    };
                    assert_eq!(replaced, provider_id);
                    assert_eq!(
                        files
                            .iter()
                            .filter(|file| file.path == expected_path)
                            .count(),
                        1
                    );
                    let auth = files
                        .iter()
                        .find(|file| file.path == expected_path)
                        .unwrap();
                    assert_eq!(auth.existed_at_declaration, exists);
                    let pi = files
                        .iter()
                        .find(|file| file.path.ends_with(".pi/agent/auth.json"))
                        .unwrap();
                    assert!(!pi.existed_at_declaration);
                    ack.send(()).unwrap();
                }
            }
        });
        tokio::time::timeout(Duration::from_secs(10), async {
            for exists in [false, true, false] {
                if exists {
                    write(&paths, AUTH, &auth().to_string());
                } else {
                    let _ = fs::remove_file(paths.root.join(AUTH));
                }
                assert!(state.refresh(None).await.unwrap().is_empty());
                assert!(state.cached(None).await.is_empty());
            }
            monitor.await.unwrap();
        })
        .await
        .expect("discovery/monitor acknowledgements must finish");
    });
}

#[test]
fn claude_refresh_does_not_overwrite_a_replaced_opencode_login() {
    let Some(paths) =
        hermetic::enter("claude_refresh_does_not_overwrite_a_replaced_opencode_login")
    else {
        return;
    };
    let mut doc = auth();
    doc["anthropic"]["expires"] = json!(0);
    write(&paths, AUTH, &doc.to_string());
    // Keep an unauthenticated native result without adding a second HTTP login.
    write(
        &paths,
        ".claude/projects/test/session.jsonl",
        &json!({
            "timestamp":chrono::Utc::now().to_rfc3339(), "requestId":"r-local", "costUSD":0.75,
            "message":{"id":"local", "model":"claude-sonnet-4-20250514", "usage":{"input_tokens":32,"output_tokens":8}}
        }).to_string(),
    );
    let (outputs, obs) = probe(&paths, "claude", json!({"replaceLoginDuringRefresh":true}));
    assert_accounts(&outputs, &["native", "opencode"]);
    assert_eq!(
        line(&outputs[0], "Last 30 Days")["value"],
        "$0.75 · 40 tokens"
    );
    assert_eq!(
        error(&outputs[1]),
        "OpenCode anthropic credentials changed during refresh."
    );
    let saved: Value = serde_json::from_slice(&fs::read(paths.root.join(AUTH)).unwrap()).unwrap();
    assert_eq!(saved["anthropic"]["access"], "different-login");
    assert_eq!(saved["anthropic"]["refresh"], "different-refresh");
    assert_eq!(saved["openrouter"], doc["openrouter"]);
    assert_eq!(obs["writes"], json!([]));
    assert_eq!(obs["requests"].as_array().unwrap().len(), 1);
}

#[test]
fn pinned_providers_reject_opencode_credentials_without_native_fallback() {
    let Some(paths) =
        hermetic::enter("pinned_providers_reject_opencode_credentials_without_native_fallback")
    else {
        return;
    };
    native(&paths);
    for id in ["claude", "openrouter"] {
        write(&paths, AUTH, &auth().to_string());
        let (outputs, obs) = probe(&paths, id, json!({"reject":true}));
        assert_accounts(&outputs, &["native", "opencode"]);
        assert!(
            outputs[0]["lines"]
                .as_array()
                .unwrap()
                .iter()
                .all(|line| line["label"] != "Error")
        );
        assert!(!error(&outputs[1]).is_empty());
        let requests = obs["requests"].as_array().unwrap();
        assert_eq!(requests.len(), if id == "claude" { 5 } else { 4 });
        for request in &requests[2..] {
            assert!(
                !request["headers"]["Authorization"]
                    .as_str()
                    .unwrap_or_default()
                    .contains("native")
            );
        }
        if id == "claude" {
            let refresh: Value =
                serde_json::from_str(requests[3]["bodyText"].as_str().unwrap()).unwrap();
            assert_eq!(refresh["refresh_token"], "oc-refresh");
        } else {
            assert_eq!(obs["writes"], json!([]));
        }
    }
}

#[test]
fn unreadable_opencode_auth_is_an_error_without_hiding_native_success() {
    let Some(paths) =
        hermetic::enter("unreadable_opencode_auth_is_an_error_without_hiding_native_success")
    else {
        return;
    };
    native(&paths);
    // A directory at the auth-file path deterministically exercises a read error, even as root.
    fs::create_dir_all(paths.root.join(AUTH)).unwrap();
    for id in ["claude", "openrouter"] {
        let (outputs, obs) = probe(&paths, id, json!({}));
        assert_accounts(&outputs, &["native", "opencode"]);
        assert_eq!(error(&outputs[1]), "Failed to read OpenCode auth.json.");
        assert_eq!(obs["requests"].as_array().unwrap().len(), 2);
        assert_eq!(obs["writes"], json!([]));
    }
}
