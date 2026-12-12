use super::*;

use super::test_peer::{Peer, private_dir};

mod boundary {
    use super::*;
    use serde_json::json;

    #[test]
    fn missing_enrollment_does_not_connect() {
        let dir = private_dir();
        assert!(
            discover("claude", &dir.path().join("missing"), &[])
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn enrollment_token_requires_ts_grammar() {
        for value in [
            json!({"token":"a".repeat(64),"token_generation":0}),
            json!({"token":"A".repeat(64),"token_generation":1}),
            json!({"token":"a".repeat(64),"token_generation":9007199254740992_u64}),
            json!("a".repeat(64)),
        ] {
            assert!(parse_token(&serde_json::to_vec(&value).unwrap()).is_err());
        }
        assert!(
            parse_token(
                &serde_json::to_vec(&json!({"token":"a".repeat(64),"token_generation":1})).unwrap()
            )
            .is_ok()
        );
    }

    #[test]
    fn inventory_selects_native_protocol_and_read_grants_not_serves() {
        let row = |id: &str,
                   adapter: Option<&str>,
                   kind: &str,
                   providers: Vec<&str>,
                   operations: Vec<&str>,
                   method: &str| json!({"id":id,"type":kind,"auth_method":method,"refresh_adapter":adapter,"provider_ids":providers,"operations":operations,"categories":[],"serves":["anthropic","openai"],"state":"needs_reauth","record_version":7});
        let rows = json!({"credentials":[
            row("custom-claude",Some("anthropic"),"unknown",vec![],vec!["read"],"oauth"),
            row("oauth:openai",Some("openai"),"oauth",vec![],vec!["read"],"chatgpt"),
            row("apikey:openrouter:work",None,"apikey",vec![],vec!["read"],"apikey"),
            row("apikey:custom",None,"apikey",vec!["openrouter"],vec!["read"],"apikey"),
            row("apikey:anthropic",None,"apikey",vec![],vec!["read"],"apikey"),
            row("oauth:claude-list",Some("anthropic"),"oauth",vec![],vec!["list"],"oauth"),
            row("apikey:oauth-label",Some("openai"),"apikey",vec!["openrouter"],vec!["read"],"chatgpt"),
            row("apikey:openai",None,"apikey",vec!["openai"],vec!["read"],"apikey")
        ],"grants":7,"grant_tuples":[],"view":"enrolled"});
        let list: Inventory = serde_json::from_value(rows).unwrap();
        assert_eq!(
            accounts("claude", &list)
                .unwrap()
                .iter()
                .map(|a| a.credential_id.as_str())
                .collect::<Vec<_>>(),
            ["custom-claude"]
        );
        assert_eq!(
            accounts("codex", &list)
                .unwrap()
                .iter()
                .map(|a| a.credential_id.as_str())
                .collect::<Vec<_>>(),
            ["oauth:openai", "apikey:oauth-label"]
        );
        assert_eq!(
            accounts("openrouter", &list)
                .unwrap()
                .iter()
                .map(|a| a.credential_id.as_str())
                .collect::<Vec<_>>(),
            ["apikey:openrouter:work", "apikey:custom"]
        );
        assert!(accounts("copilot", &list).unwrap().is_empty());
    }

    #[test]
    fn served_token_rejects_invalid_utf8_empty_and_control_bytes() {
        for payload in [
            vec![],
            vec![255],
            b"bad\nheader".to_vec(),
            b"bad\x7fheader".to_vec(),
        ] {
            let result = json!({"credential_id":"oauth:openai","payload":payload,"record_version":7,"expires_at_ms":null});
            assert!(decode_credential("oauth:openai", result).is_err());
        }
        let credential = decode_credential("oauth:openai", json!({"credential_id":"oauth:openai","payload":b"synthetic-token".to_vec(),"record_version":7,"expires_at_ms":123,"account_id":"acct"})).unwrap();
        assert_eq!(
            serde_json::to_value(credential).unwrap(),
            json!({"accessToken":"synthetic-token","expiresAt":123,"accountId":"acct","recordVersion":7})
        );
    }
}

#[cfg(unix)]
#[test]
fn private_files_refuse_public_files_symlinks_and_unsafe_parents() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let dir = private_dir();
    let path = dir.path().join("token");
    private_files::write(&path, b"private", false).unwrap();
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(private_files::read(&path).unwrap().unwrap(), b"private");
    assert!(private_files::write(&path, b"replacement", false).is_err());
    assert_eq!(private_files::read(&path).unwrap().unwrap(), b"private");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(private_files::read(&path).is_err());
    let link = dir.path().join("link");
    symlink(&path, &link).unwrap();
    assert!(private_files::read(&link).is_err());
    assert!(private_files::write(&link, b"replacement", true).is_err());
    let unsafe_parent = dir.path().join("unsafe");
    std::fs::create_dir(&unsafe_parent).unwrap();
    std::fs::set_permissions(&unsafe_parent, std::fs::Permissions::from_mode(0o777)).unwrap();
    assert!(private_files::write(&unsafe_parent.join("token"), b"secret", false).is_err());
}

#[test]
fn malformed_existing_token_is_an_error_without_connection() {
    let dir = private_dir();
    let token = dir.path().join("token");
    private_files::write(&token, b"raw-secret", false).unwrap();
    let error = discover("claude", &token, &[]).err().unwrap();
    assert!(!format!("{error:#}").contains("raw-secret"));
}

#[test]
fn refusal_classes_are_typed_and_messages_never_echoed() {
    for class in [
        "permanent",
        "transient",
        "auth_required",
        "context_overflow",
    ] {
        let error = unwrap_result(json!({"result":{"error":{"code":"needs_reauth","class":class,"message":"sensitive-echo"}}})).unwrap_err();
        assert!(matches!(
            error,
            Error::Refused {
                code: "needs_reauth",
                ..
            }
        ));
        assert!(!error.to_string().contains("sensitive-echo"));
    }
    for result in [
        json!({}),
        json!({"error":"sensitive-echo"}),
        json!({"result":{"error":{"code":"not_found","class":"sensitive-echo"}}}),
    ] {
        let error = unwrap_result(result).unwrap_err();
        assert_eq!(error.to_string(), "invalid Claustrum response");
    }
}

#[test]
fn non_auth_failure_is_rejected_before_any_file_or_network_access() {
    for status in [200, 400, 404, 429, 500] {
        let error =
            report_auth_failure("oauth:openai", 7, status, Path::new("missing"), &[]).unwrap_err();
        assert!(error.to_string().contains("401/403"));
    }
}

#[test]
fn wire_discovery_reads_inventory_without_fetching_tokens() {
    let peer = Peer::start(vec![(
        "credential.list_scoped",
        Box::new(|params| {
            assert_eq!(params, json!({"enrollment_token":"a".repeat(64)}));
            inventory_result(vec![
                json!({"id":"custom","type":"unknown","auth_method":"oauth","refresh_adapter":"anthropic","provider_ids":[],"operations":["read"],"email":"fixture@example.test","account_id":"acct","categories":[],"serves":["anthropic"],"state":"active","record_version":1}),
                json!({"id":"oauth:anthropic:backup","type":"oauth","auth_method":"oauth","refresh_adapter":"anthropic","provider_ids":[],"operations":["read"],"categories":[],"serves":["anthropic"],"state":"active","record_version":1}),
            ])
        }),
    )]);
    let accounts = discover(
        "claude",
        &peer.token(),
        std::slice::from_ref(&peer.connection),
    )
    .unwrap();
    assert_eq!(
        serde_json::to_value(&accounts).unwrap(),
        json!([
            {"credentialId":"custom","name":"fixture@example.test","accountId":"acct"},
            {"credentialId":"oauth:anthropic:backup","name":"oauth:anthropic:backup"}
        ])
    );
    peer.task.join().unwrap();
}

#[test]
fn wire_get_and_report_use_scoped_token_and_served_version() {
    let peer = Peer::start(vec![
        (
            "credential.get_scoped",
            Box::new(|params| {
                assert_eq!(
                    params,
                    json!({"credential_id":"oauth:openai","enrollment_token":"a".repeat(64)})
                );
                json!({"result":{"credential_id":"oauth:openai","payload":b"synthetic-access".to_vec(),"record_version":123,"expires_at_ms":1700000000000_i64,"account_id":"account-123"}})
            }),
        ),
        (
            "credential.report_auth_failure",
            Box::new(|params| {
                assert_eq!(
                    params,
                    json!({"credential_id":"oauth:openai","enrollment_token":"a".repeat(64),"provider_status":401,"record_version":123,"reporter_source":"direct"})
                );
                json!({"result":{"accepted":true}})
            }),
        ),
    ]);
    let token = peer.token();
    let credential = get(
        "oauth:openai",
        &token,
        std::slice::from_ref(&peer.connection),
    )
    .unwrap();
    assert_eq!(credential.access_token, "synthetic-access");
    assert_eq!(credential.record_version, 123);
    report_auth_failure(
        "oauth:openai",
        credential.record_version,
        401,
        &token,
        std::slice::from_ref(&peer.connection),
    )
    .unwrap();
    peer.task.join().unwrap();
}

#[test]
fn enrollment_persists_before_poll_and_resumes_without_reproposal() {
    let request_id = "b".repeat(64);
    let peer = Peer::start(vec![
        (
            "auth.enroll_propose",
            Box::new(|params| {
                assert_eq!(params["proposed_name"], "openusage-cli");
                assert!(lower_hex_32(
                    params["request_secret_hash"].as_str().unwrap()
                ));
                assert!(params.get("request_secret").is_none());
                json!({"result":{"request_id":"b".repeat(64)}})
            }),
        ),
        (
            "auth.enroll_poll",
            Box::new(|params| {
                assert_eq!(params["request_id"], "b".repeat(64));
                assert!(lower_hex_32(params["request_secret"].as_str().unwrap()));
                json!({"result":{"status":"pending"}})
            }),
        ),
        (
            "auth.enroll_poll",
            Box::new(|params| {
                assert_eq!(params["request_id"], "b".repeat(64));
                json!({"result":{"status":"approved","name":"openusage-cli","token":"c".repeat(64),"token_generation":2}})
            }),
        ),
    ]);
    let token = peer.dir.path().join("enrollment.json");
    let connections = [peer.connection.clone()];
    let mut output = Vec::new();
    assert!(enroll_at(&token, &connections, std::time::Duration::ZERO, &mut output).is_err());
    let pending = enrollment::pending_path(&token);
    let state: Value =
        serde_json::from_slice(&private_files::read(&pending).unwrap().unwrap()).unwrap();
    assert_eq!(state["request_id"], request_id);
    let instructions = String::from_utf8(output).unwrap();
    assert!(instructions.contains(&format!(
        "ck auth enroll approve --request-id {} --name openusage-cli",
        "b".repeat(64)
    )));
    assert!(instructions.contains("entire 'llm-provider' category, including future members"));
    assert!(!instructions.contains(state["request_secret"].as_str().unwrap()));
    enroll_at(
        &token,
        &connections,
        std::time::Duration::ZERO,
        &mut Vec::new(),
    )
    .unwrap();
    assert_eq!(require_token(&token).unwrap().token, "c".repeat(64));
    assert!(!pending.exists());
    let before = std::fs::read(&token).unwrap();
    enroll_at(&token, &[], std::time::Duration::ZERO, &mut Vec::new()).unwrap();
    assert_eq!(std::fs::read(&token).unwrap(), before);
    peer.task.join().unwrap();
}

fn inventory_row() -> Value {
    json!({"id":"oauth:openai","type":"oauth","auth_method":"chatgpt","refresh_adapter":"openai","provider_ids":[],"operations":["read"],"categories":[],"serves":["openai"],"state":"active","record_version":1})
}
fn inventory_result(rows: Vec<Value>) -> Value {
    json!({"result":{"credentials":rows,"grants":1,"grant_tuples":[{"selector_kind":"category","selector":"llm-provider","operation":"read"}],"view":"enrolled"}})
}

#[test]
fn malformed_inventory_and_refusals_are_errors_not_empty_discovery() {
    let mut row = inventory_row();
    row["state"] = json!("active\nsecret");
    let mut bad_type = inventory_row();
    bad_type["record_version"] = json!("secret");
    let mut bad_provider = inventory_row();
    bad_provider["provider_ids"] = json!(["open\nrouter"]);
    let mut missing_field = inventory_row();
    missing_field.as_object_mut().unwrap().remove("operations");
    let responses = vec![
        inventory_result(vec![row]),
        inventory_result(vec![bad_type]),
        inventory_result(vec![bad_provider]),
        inventory_result(vec![missing_field]),
        inventory_result(vec![inventory_row(), inventory_row()]),
        json!({"result":{"error":{"code":"not_found","class":"permanent","message":"secret"}}}),
    ];
    let steps = responses
        .into_iter()
        .map(|response| {
            (
                "credential.list_scoped",
                Box::new(move |_| response.clone()) as Box<dyn Fn(Value) -> Value + Send>,
            )
        })
        .collect();
    let peer = Peer::start(steps);
    let token = peer.token();
    let before = std::fs::read(&token).unwrap();
    for _ in 0..6 {
        let error = discover("codex", &token, std::slice::from_ref(&peer.connection))
            .err()
            .expect("malformed inventory must fail");
        assert!(!format!("{error:#}").contains("secret"));
        assert_eq!(std::fs::read(&token).unwrap(), before);
    }
    peer.task.join().unwrap();
}

#[test]
fn denied_expired_consumed_and_unknown_enrollment_preserve_pending_state() {
    for response in [
        json!({"result":{"status":"denied"}}),
        json!({"result":{"error":{"code":"superseded","class":"permanent"}}}),
        json!({"result":{"error":{"code":"already_consumed","class":"permanent"}}}),
        json!({"result":{"error":{"code":"not_found","class":"permanent"}}}),
    ] {
        let peer = Peer::start(vec![(
            "auth.enroll_poll",
            Box::new(move |_| response.clone()),
        )]);
        let token = peer.dir.path().join("enrollment.json");
        let pending = enrollment::pending_path(&token);
        let bytes = serde_json::to_vec(
            &json!({"request_id":"b".repeat(64),"request_secret":"d".repeat(64)}),
        )
        .unwrap();
        private_files::write(&pending, &bytes, false).unwrap();
        assert!(
            enroll_at(
                &token,
                std::slice::from_ref(&peer.connection),
                std::time::Duration::ZERO,
                &mut Vec::new()
            )
            .is_err()
        );
        assert!(!token.exists());
        assert_eq!(std::fs::read(&pending).unwrap(), bytes);
        peer.task.join().unwrap();
    }
}

#[test]
fn connection_discovery_and_token_path_are_hermetic_and_override_is_exclusive() {
    const CASE: &str = "claustrum::tests::connection_discovery_and_token_path_are_hermetic_and_override_is_exclusive";
    if let Some(named) = std::env::var_os("OPENUSAGE_CLAUSTRUM_EXPLICIT_TEST") {
        assert_eq!(connection_candidates().unwrap(), vec![PathBuf::from(named)]);
        return;
    }
    let Some(paths) = crate::hermetic::enter(CASE) else {
        return;
    };
    assert_eq!(
        connection_candidates().unwrap(),
        vec![
            paths.root.join(".run/subc-connection.json"),
            paths
                .root
                .join(".local/share/cortexkit/run/subc-connection.json"),
            paths.root.join(format!(
                "tmp/subc-{}.connection.json",
                subc_transport::user_connection_token()
            ))
        ]
    );
    assert_eq!(
        token_path().unwrap(),
        crate::config::config_path()
            .unwrap()
            .with_file_name("claustrum")
            .join("enrollment.json")
    );
    assert!(!crate::config::config_path().unwrap().exists());
    let named = paths.root.join("missing-explicit.json");
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", CASE, "--nocapture"])
        .env("OPENUSAGE_CLAUSTRUM_EXPLICIT_TEST", &named)
        .env("SUBC_CONNECTION_FILE", &named)
        .status()
        .unwrap();
    assert!(status.success());
}

#[test]
fn get_rejects_mismatched_binding_and_malformed_optional_fields() {
    for result in [
        json!({"credential_id":"other","payload":[97],"record_version":1}),
        json!({"credential_id":"oauth:openai","payload":[97],"record_version":1,"account_id":"bad\nheader"}),
        json!({"credential_id":"oauth:openai","payload":[97],"record_version":1,"expires_at_ms":"secret"}),
    ] {
        assert!(decode_credential("oauth:openai", result).is_err());
    }
}

#[cfg(unix)]
#[test]
fn private_path_refuses_replaceable_symlink_ancestor() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let dir = private_dir();
    let unsafe_parent = dir.path().join("unsafe");
    std::fs::create_dir(&unsafe_parent).unwrap();
    std::fs::set_permissions(&unsafe_parent, std::fs::Permissions::from_mode(0o777)).unwrap();
    let target = dir.path().join("private");
    std::fs::create_dir(&target).unwrap();
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o700)).unwrap();
    symlink(&target, unsafe_parent.join("link")).unwrap();
    assert!(
        private_files::write(
            &unsafe_parent.join("link/token"),
            b"synthetic-secret",
            false
        )
        .is_err()
    );
    assert!(!target.join("token").exists());
}

#[test]
fn real_handshake_rejects_wrong_server_key_without_secret_echo() {
    use subc_transport::connection_file::{ConnectionInfo, Endpoint, write_atomic};
    let dir = private_dir();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let info = ConnectionInfo {
        schema: 1,
        wire_version: Some(subc_protocol::PROTOCOL_VERSION),
        endpoints: vec![Endpoint {
            host: "127.0.0.1".into(),
            port: listener.local_addr().unwrap().port(),
        }],
        key: vec![42; 32],
        daemon_id: [23; 16],
        pid: std::process::id(),
        daemon_ver: "sensitive-server-version".into(),
    };
    let connection = dir.path().join("connection.json");
    write_atomic(&connection, &info).unwrap();
    let task = std::thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                let (mut stream, _) = listener.accept().await.unwrap();
                assert!(
                    subc_transport::authenticate_server(
                        &mut stream,
                        &[99; 32],
                        &info.daemon_id,
                        &info.daemon_ver,
                        std::time::Duration::from_secs(2)
                    )
                    .await
                    .is_err()
                );
            });
    });
    let token = dir.path().join("token.json");
    private_files::write(
        &token,
        &serde_json::to_vec(&json!({"token":"a".repeat(64),"token_generation":1})).unwrap(),
        false,
    )
    .unwrap();
    let error = get("oauth:openai", &token, &[connection]).err().unwrap();
    assert_eq!(
        error.to_string(),
        "Claustrum transport authentication failed"
    );
    assert!(!format!("{error:#?}").contains("sensitive-server-version"));
    task.join().unwrap();
}

#[test]
fn operation_deadline_cancels_a_nonresponding_operation() {
    let error = wire::run(std::future::pending::<Result<()>>()).unwrap_err();
    assert!(matches!(
        error.downcast_ref::<Error>(),
        Some(Error::Timeout)
    ));
}

#[test]
fn private_files_are_size_bounded_and_create_missing_parents_without_config() {
    let dir = private_dir();
    let token = dir.path().join("new/config/enrollment.json");
    private_files::write(&token, b"private", false).unwrap();
    assert!(!token.with_file_name("config.yaml").exists());
    private_files::write(&token, &vec![b'a'; 16385], true).unwrap();
    assert!(private_files::read(&token).is_err());
}

#[test]
fn enrollment_resumes_preproposal_secret_and_hashes_decoded_bytes() {
    let dir = private_dir();
    let token = dir.path().join("enrollment.json");
    let pending = enrollment::pending_path(&token);
    let secret = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    let bytes = serde_json::to_vec(&json!({"request_id":null,"request_secret":secret})).unwrap();
    private_files::write(&pending, &bytes, false).unwrap();
    let saved_pending = pending.clone();
    let poll_pending = pending.clone();
    let peer = Peer::start(vec![
        (
            "auth.enroll_propose",
            Box::new(move |params| {
                assert_eq!(std::fs::read(&saved_pending).unwrap(), bytes);
                assert_eq!(
                    params,
                    json!({"proposed_name":"openusage-cli","request_secret_hash":"630dcd2966c4336691125448bbb25b4ff412a49c732db2c8abc1b8581bd710dd"})
                );
                json!({"result":{"request_id":"b".repeat(64)}})
            }),
        ),
        (
            "auth.enroll_poll",
            Box::new(move |params| {
                let saved: Value =
                    serde_json::from_slice(&std::fs::read(&poll_pending).unwrap()).unwrap();
                assert_eq!(saved["request_id"], params["request_id"]);
                assert_eq!(saved["request_secret"], params["request_secret"]);
                assert_eq!(params["request_secret"], secret);
                json!({"result":{"status":"pending"}})
            }),
        ),
    ]);
    assert!(
        enroll_at(
            &token,
            std::slice::from_ref(&peer.connection),
            std::time::Duration::ZERO,
            &mut Vec::new()
        )
        .is_err()
    );
    peer.task.join().unwrap();
}

#[test]
fn enrollment_refuses_malformed_existing_token_without_replacement() {
    let dir = private_dir();
    let token = dir.path().join("enrollment.json");
    private_files::write(&token, b"malformed-sensitive", false).unwrap();
    let error = enroll_at(&token, &[], std::time::Duration::ZERO, &mut Vec::new()).unwrap_err();
    assert!(!format!("{error:#}").contains("malformed-sensitive"));
    assert_eq!(std::fs::read(&token).unwrap(), b"malformed-sensitive");
    assert!(!enrollment::pending_path(&token).exists());
}

#[cfg(unix)]
#[test]
fn connection_fifo_is_refused_without_opening_it() {
    use std::os::unix::ffi::OsStrExt;
    let dir = private_dir();
    let token = dir.path().join("token.json");
    private_files::write(
        &token,
        &serde_json::to_vec(&json!({"token":"a".repeat(64),"token_generation":1})).unwrap(),
        false,
    )
    .unwrap();
    let fifo = dir.path().join("connection.fifo");
    let filename = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(filename.as_ptr(), 0o600) }, 0);
    let (sender, receiver) = std::sync::mpsc::channel();
    let task = std::thread::spawn(move || {
        // No writer exists: opening this FIFO would block before Tokio can time out.
        let error = get("oauth:openai", &token, &[fifo])
            .err()
            .map(|error| error.to_string());
        sender.send(error).unwrap();
    });
    assert_eq!(
        receiver
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("connection file must be rejected without opening the FIFO"),
        Some("no usable Claustrum connection file".to_owned())
    );
    task.join().unwrap();
}

#[test]
fn future_refusal_codes_preserve_the_documented_error_class_without_echoing_peer_data() {
    for (wire_class, class) in [
        ("permanent", RefusalClass::Permanent),
        ("transient", RefusalClass::Transient),
        ("auth_required", RefusalClass::AuthRequired),
        ("context_overflow", RefusalClass::ContextOverflow),
    ] {
        let error = unwrap_result(json!({"result":{"error":{
            "code":"future-code-containing-sensitive-data","class":wire_class,
            "message":"peer-secret"
        }}}))
        .unwrap_err();
        assert!(matches!(error, Error::Refused { class: actual, .. } if actual == class));
        assert!(!error.to_string().contains("sensitive-data"));
        assert!(!error.to_string().contains("peer-secret"));
    }
}

#[test]
fn inventory_uses_actual_auth_method_instead_of_operator_chosen_id_prefix() {
    let row = |id: &str, kind: &str, method: Option<&str>, adapter: Option<&str>| {
        let mut row = json!({
            "id":id,"type":kind,
            "provider_ids":["openrouter"],"operations":["read"],"categories":[],
            "serves":[],"state":"active","record_version":1
        });
        if let Some(method) = method {
            row["auth_method"] = json!(method);
        }
        if let Some(adapter) = adapter {
            row["refresh_adapter"] = json!(adapter);
        }
        row
    };
    let inventory: Inventory = serde_json::from_value(json!({
        "credentials":[
            row("router-team", "unknown", Some("apikey"), None),
            row("apikey:openrouter:opaque", "apikey", None, None),
            row("apikey:openrouter:dsn", "apikey", None, None),
            row("apikey:adapter-anthropic", "apikey", Some("apikey"), Some("anthropic")),
            row("apikey:adapter-openai", "apikey", Some("apikey"), Some("openai")),
            row("apikey:custom-oauth", "apikey", Some("oauth"), Some("anthropic")),
            row("oauth:custom-codex", "oauth", Some("chatgpt"), Some("openai"))
        ],"grants":7,"grant_tuples":[],"view":"enrolled"
    }))
    .unwrap();
    for (provider, expected) in [
        ("openrouter", "router-team"),
        ("claude", "apikey:custom-oauth"),
        ("codex", "oauth:custom-codex"),
    ] {
        let accounts = accounts(provider, &inventory).unwrap();
        assert_eq!(
            accounts
                .iter()
                .map(|account| account.credential_id.as_str())
                .collect::<Vec<_>>(),
            [expected]
        );
    }
}

#[test]
fn discovery_reports_limited_grants_without_changing_them() {
    const CASE: &str = "claustrum::tests::discovery_reports_limited_grants_without_changing_them";
    let Some(paths) = crate::hermetic::enter(CASE) else {
        return;
    };
    if std::env::var_os("OPENUSAGE_TEST_CK_ARGS").is_none() {
        #[path = "../../tests/support/claustrum_operator.rs"]
        mod operator;
        let operator = operator::Operator::install(&paths.root);
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command.args(["--exact", CASE, "--nocapture"]);
        operator.configure(&mut command, &paths.root.join("must-not-enroll"));
        assert!(command.status().unwrap().success());
        assert!(
            !operator.arguments.exists(),
            "discovery must never grant permissions"
        );
        return;
    }
    struct Recorder(std::sync::Mutex<Vec<String>>);
    impl log::Log for Recorder {
        fn enabled(&self, _: &log::Metadata<'_>) -> bool {
            true
        }
        fn log(&self, record: &log::Record<'_>) {
            self.0.lock().unwrap().push(record.args().to_string());
        }
        fn flush(&self) {}
    }
    let recorder = Box::leak(Box::new(Recorder(std::sync::Mutex::new(Vec::new()))));
    log::set_logger(recorder).unwrap();
    log::set_max_level(log::LevelFilter::Warn);
    for (grants, operations, expected_accounts, limited) in [
        (json!([]), None, 0, true),
        (
            json!([{"selector_kind":"exact","selector":"oauth:openai","operation":"read"}]),
            Some("read"),
            1,
            true,
        ),
        (
            json!([{"selector_kind":"category","selector":"llm-provider","operation":"read"}]),
            Some("read"),
            1,
            false,
        ),
        (
            json!([{"selector_kind":"category","selector":"llm-provider","operation":"list"}]),
            Some("list"),
            0,
            true,
        ),
        (
            json!([{"selector_kind":"category","selector":"anthropic-native","operation":"read"}]),
            None,
            0,
            true,
        ),
    ] {
        recorder.0.lock().unwrap().clear();
        let mut rows = Vec::new();
        if let Some(operation) = operations {
            let mut row = inventory_row();
            row["operations"] = json!([operation]);
            rows.push(row);
        }
        let peer = Peer::start(vec![(
            "credential.list_scoped",
            Box::new(
                move |_| json!({"result":{"credentials":rows,"grants":grants.as_array().unwrap().len(),"grant_tuples":grants,"view":"scoped"}}),
            ),
        )]);
        let token = peer.token();
        let before = std::fs::read(&token).unwrap();
        let accounts = discover("codex", &token, std::slice::from_ref(&peer.connection)).unwrap();
        peer.task.join().unwrap();
        assert_eq!(accounts.len(), expected_accounts);
        assert_eq!(std::fs::read(token).unwrap(), before);
        let messages = recorder.0.lock().unwrap();
        let warnings: Vec<_> = messages
            .iter()
            .filter(|text| text.contains("Claustrum access is limited"))
            .collect();
        assert_eq!(warnings.len(), usize::from(limited), "{messages:?}");
        if limited {
            assert!(warnings[0].contains("llm-provider"));
            assert!(warnings[0].contains("claustrum-enroll"));
            assert!(warnings[0].contains("visible"));
        }
    }
    assert!(!std::path::Path::new(&std::env::var_os("OPENUSAGE_TEST_CK_ARGS").unwrap()).exists());
}

fn enroll_at(
    token: &std::path::Path,
    connections: &[std::path::PathBuf],
    window: std::time::Duration,
    output: &mut impl std::io::Write,
) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let ck = token.with_file_name("synthetic-operator");
    std::fs::write(&ck, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&ck, std::fs::Permissions::from_mode(0o700)).unwrap();
    enrollment::enroll_at(token, connections, &ck, window, output)
}
