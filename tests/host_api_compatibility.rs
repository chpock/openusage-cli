#[path = "support/hermetic.rs"]
mod hermetic;

use hermetic::HermeticPaths;
use openusage_cli::plugin_engine::{manifest, runtime};
use serde_json::{Value, json};
use std::fs;

fn probe(paths: &HermeticPaths, body: &str) -> Value {
    let plugin = manifest::LoadedPlugin {
        manifest: manifest::PluginManifest {
            schema_version: 1,
            id: "host-contract".into(),
            name: "Host Contract".into(),
            version: "0.0.0".into(),
            entry: "plugin.js".into(),
            icon: "icon.svg".into(),
            brand_color: None,
            lines: vec![],
            links: vec![],
        },
        plugin_dir: paths.root.clone(),
        entry_script: format!(
            "globalThis.__openusage_plugin={{probe(ctx){{ {body} ;return {{lines:[ctx.line.text({{label:'Result',value:JSON.stringify(result)}})]}};}}}};"
        ),
        icon_data_url: "data:image/svg+xml;base64,".into(),
    };
    let output = runtime::run_probe_in_sandbox(
        &plugin,
        &paths.app_data,
        "test",
        Some(&paths.overrides),
        &paths.root,
    );
    assert_eq!(output.outputs.len(), 1);
    match &output.outputs[0].lines[..] {
        [runtime::MetricLine::Text { label, value, .. }] if label == "Result" => {
            serde_json::from_str(value).expect("decode host result")
        }
        lines => panic!("host contract failed: {lines:?}"),
    }
}

#[test]
fn host_paths_preserve_candidate_order_and_supplied_paths() {
    let Some(paths) = hermetic::enter("host_paths_preserve_candidate_order_and_supplied_paths")
    else {
        return;
    };
    fs::create_dir_all(paths.root.join("first")).unwrap();
    fs::create_dir_all(paths.root.join("second")).unwrap();
    fs::write(paths.root.join("first/state.json"), "").unwrap();
    fs::write(paths.root.join("second/state.json"), "second").unwrap();
    let result = probe(
        &paths,
        r#"
        var result = {
            home: ctx.host.fs.homeDir,
            selected: ctx.host.fs.firstExisting(['~/missing', '~/first/state.json', '~/second/state.json']),
            directory: ctx.host.fs.firstExisting(['~/missing', '~/first']),
            absent: typeof ctx.host.fs.firstExisting(['~/missing']),
            empty: typeof ctx.host.fs.firstExisting([])
        };
    "#,
    );
    assert_eq!(
        result,
        json!({
            "home": paths.root.to_string_lossy(), "selected":"~/first/state.json",
            "directory":"~/first", "absent":"undefined", "empty":"undefined"
        })
    );
}

#[test]
fn host_app_support_discovery_uses_upstream_order() {
    let Some(paths) = hermetic::enter("host_app_support_discovery_uses_upstream_order") else {
        return;
    };
    let candidates = [
        ".config/Fixture/settings.json",
        "Library/Application Support/Fixture/settings.json",
        "AppData/Roaming/Fixture/settings.json",
    ];
    for candidate in candidates {
        let path = paths.root.join(candidate);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, candidate).unwrap();
    }
    for candidate in candidates {
        assert_eq!(
            probe(
                &paths,
                "var result=ctx.host.fs.firstExistingAppSupport('Fixture/settings.json')"
            ),
            format!("~/{candidate}")
        );
        fs::remove_file(paths.root.join(candidate)).unwrap();
    }
    assert_eq!(
        probe(
            &paths,
            "var result=typeof ctx.host.fs.firstExistingAppSupport('Fixture/settings.json')"
        ),
        "undefined"
    );
}

#[test]
fn host_nested_writes_are_private_and_preserve_overwrite_behavior() {
    let Some(paths) =
        hermetic::enter("host_nested_writes_are_private_and_preserve_overwrite_behavior")
    else {
        return;
    };
    let script = r#"
        ctx.host.fs.writeText('~/cache/new/nested/state.json', 'first');
        var first = ctx.host.fs.readText('~/cache/new/nested/state.json');
        ctx.host.fs.writeText('~/cache/new/nested/state.json', 'new');
        var result = {first:first, final:ctx.host.fs.readText('~/cache/new/nested/state.json')};
    "#;
    assert_eq!(
        probe(&paths, script),
        json!({"first":"first", "final":"new"})
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let file = paths.root.join("cache/new/nested/state.json");
        assert_eq!(
            fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        probe(&paths, script);
        assert_eq!(
            fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}

#[test]
fn host_nested_write_failures_do_not_mask_errors_or_escape_sandbox() {
    let Some(paths) =
        hermetic::enter("host_nested_write_failures_do_not_mask_errors_or_escape_sandbox")
    else {
        return;
    };
    fs::write(paths.root.join("blocker"), "unchanged").unwrap();
    let result = probe(
        &paths,
        r#"
        function denied(path) {
            try { ctx.host.fs.writeText(path, 'changed'); return false; }
            catch (_) { return true; }
        }
        var result={blocked:denied('~/blocker/state.json'),
            traversal:denied('~/../must-not-be-created/state.json'),
            outside:typeof ctx.host.fs.firstExisting(['/etc/passwd']),
            traversalDiscovery:typeof ctx.host.fs.firstExistingAppSupport('../blocker')};
    "#,
    );
    assert_eq!(
        result,
        json!({"blocked":true, "traversal":true, "outside":"undefined", "traversalDiscovery":"undefined"})
    );
    assert_eq!(
        fs::read_to_string(paths.root.join("blocker")).unwrap(),
        "unchanged"
    );
}

#[cfg(unix)]
#[test]
fn host_nested_writes_and_discovery_deny_symlink_escape() {
    use std::os::unix::fs::symlink;
    let Some(paths) = hermetic::enter("host_nested_writes_and_discovery_deny_symlink_escape")
    else {
        return;
    };
    // TMPDIR is inside the sandbox; use a second owned fixture beside its root.
    let outside = tempfile::tempdir_in(paths.root.parent().unwrap()).unwrap();
    fs::write(outside.path().join("sentinel"), "untouched").unwrap();
    symlink(outside.path(), paths.root.join("escape")).unwrap();
    let result = probe(
        &paths,
        r#"
        var denied=false;
        try {ctx.host.fs.writeText('~/escape/new/nested/state.json','bad');}
        catch (_) {denied=true;}
        var result={denied:denied, selected:typeof ctx.host.fs.firstExisting(['~/escape/sentinel'])};
    "#,
    );
    assert_eq!(result, json!({"denied":true, "selected":"undefined"}));
    assert_eq!(
        fs::read_to_string(outside.path().join("sentinel")).unwrap(),
        "untouched"
    );
    assert!(!outside.path().join("new").exists());
}

#[test]
fn host_json_helpers_accept_initial_bom_without_weakening_errors() {
    let Some(paths) =
        hermetic::enter("host_json_helpers_accept_initial_bom_without_weakening_errors")
    else {
        return;
    };
    let result = probe(
        &paths,
        r#"
        var result={value:ctx.util.tryParseJson('\uFEFF {"key":42} '),
            safe:ctx.util.safeJsonParse('\uFEFF [0,false,null]'),
            bad:ctx.util.safeJsonParse('\uFEFF {bad}'),
            empty:ctx.util.tryParseJson('\uFEFF '),
            scalar:ctx.util.safeJsonParse('\uFEFF false')};
    "#,
    );
    assert_eq!(
        result,
        json!({"value":{"key":42}, "safe":{"ok":true,"value":[0,false,null]},
        "bad":{"ok":false}, "empty":null, "scalar":{"ok":true,"value":false}})
    );
}

#[test]
fn host_hashes_use_utf8_and_lowercase_hex() {
    let Some(paths) = hermetic::enter("host_hashes_use_utf8_and_lowercase_hex") else {
        return;
    };
    let result = probe(
        &paths,
        r#"
        var result=['','abc','Hello 🌍'].map(function(text){return {
            sha256:ctx.host.crypto.sha256Hex(text), sha1:ctx.host.crypto.sha1Hex(text)};});
    "#,
    );
    assert_eq!(
        result,
        json!([
            {"sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "sha1":"da39a3ee5e6b4b0d3255bfef95601890afd80709"},
            {"sha256":"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "sha1":"a9993e364706816aba3e25717850c26c9cd0d89d"},
            {"sha256":"6e2de92e24e019c3d3e5df9f616b0472f0b9a98925b8e4e6e576172545160c4a", "sha1":"b50c11e3a51d356b83deb4a51e2b3bf86ed6fd22"}
        ])
    );
}

#[test]
fn host_process_environment_exposes_only_approved_provider_inputs() {
    let Some(paths) =
        hermetic::enter("host_process_environment_exposes_only_approved_provider_inputs")
    else {
        return;
    };
    let names = [
        "CROFAI_API_KEY",
        "COMMAND_CODE_API_KEY",
        "DEEPSEEK_API_KEY",
        "DEEPSEEK_INITIAL_BALANCE",
        "OLLAMA_API_KEY",
        "OLLAMA_HOST",
        "OLLAMA_SESSION_COOKIE",
        "OLLAMA_COOKIE",
        "GEMINI_COOKIE",
        "NEURALWATT_API_KEY",
        "FIREWORKS_API_KEY",
        "OPENROUTER_API_KEY",
        "OPENROUTER_KEY",
    ];
    let plugin_dir = paths.root.join("cli-plugins/host-contract");
    fs::create_dir_all(&plugin_dir).unwrap();
    fs::write(
        plugin_dir.join("plugin.json"),
        json!({
            "schemaVersion":1,"id":"host-contract","name":"Host Contract",
            "version":"0.0.0","entry":"plugin.js","icon":"icon.svg","lines":[]
        })
        .to_string(),
    )
    .unwrap();
    fs::write(
        plugin_dir.join("icon.svg"),
        "<svg xmlns=\"http://www.w3.org/2000/svg\"/>",
    )
    .unwrap();
    fs::write(
        plugin_dir.join("plugin.js"),
        format!(
            r#"
        globalThis.__openusage_plugin={{probe(ctx){{
            var values={{}};
            {}.forEach(function(name){{ values[name]=ctx.host.env.get(name); }});
            values.denied=typeof ctx.host.env.get('UNRELATED_SECRET');
            values.absent=typeof ctx.host.env.get('ZAI_API_KEY');
            return {{lines:[ctx.line.text({{label:'Environment',value:JSON.stringify(values)}})]}};
        }}}};
    "#,
            serde_json::to_string(&names).unwrap()
        ),
    )
    .unwrap();
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_openusage-cli"));
    command
        .args([
            "query",
            "--use-daemon=false",
            "--enabled-plugins=host-contract",
        ])
        .arg("--plugins-dir")
        .arg(paths.root.join("cli-plugins"))
        .arg("--app-data-dir")
        .arg(&paths.app_data)
        .arg("--plugin-overrides-dir")
        .arg(&paths.overrides)
        .env("UNRELATED_SECRET", "must-not-be-visible");
    let mut expected = serde_json::Map::new();
    for name in names {
        command.env(name, format!("  fixture-{name}\n "));
        expected.insert(name.into(), json!(format!("fixture-{name}")));
    }
    expected.insert("denied".into(), json!("undefined"));
    expected.insert("absent".into(), json!("undefined"));
    let output = command.output().expect("run synthetic environment query");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let snapshots: Value = serde_json::from_slice(&output.stdout).expect("decode usage output");
    let values: Value = serde_json::from_str(
        snapshots[0]["lines"][0]["value"]
            .as_str()
            .expect("environment result"),
    )
    .expect("decode environment values");
    assert_eq!(values, Value::Object(expected));
}

fn tls_negotiation_case(paths: &HermeticPaths, http1_only: bool) -> (Value, String) {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    // These public test-only credentials are never trusted by the default client.
    let cert = CertificateDer::from(include_bytes!("support/tls/localhost-cert.der").to_vec());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        include_bytes!("support/tls/test-only-key.der").to_vec(),
    ));
    let mut config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .expect("configure fixture TLS");
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut socket = loop {
            match listener.accept() {
                Ok((socket, _)) => break socket,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < deadline, "no TLS fixture connection");
                    std::thread::sleep(Duration::from_millis(2));
                }
                Err(error) => panic!("TLS fixture accept failed: {error}"),
            }
        };
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        socket
            .set_write_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut connection = rustls::ServerConnection::new(Arc::new(config)).unwrap();
        while connection.is_handshaking() {
            connection
                .complete_io(&mut socket)
                .expect("fixture TLS handshake");
        }
        let protocol = String::from_utf8(connection.alpn_protocol().unwrap().to_vec()).unwrap();
        if protocol == "http/1.1" {
            let mut stream = rustls::StreamOwned::new(connection, socket);
            let mut request = Vec::new();
            let mut buffer = [0; 1024];
            while !request.windows(4).any(|bytes| bytes == b"\r\n\r\n") {
                let count = stream.read(&mut buffer).expect("read fixture request");
                assert!(
                    count > 0 && request.len() < 8192,
                    "incomplete fixture request"
                );
                request.extend_from_slice(&buffer[..count]);
            }
            assert!(request.starts_with(b"GET /fixture HTTP/1.1\r\n"));
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .unwrap();
            stream.flush().unwrap();
        }
        // For h2, TLS negotiation itself is the oracle; no HTTP/2 server is needed.
        protocol
    });
    let result = probe(
        paths,
        &format!(
            r#"
        var result;
        try {{
            var response=ctx.host.http.request({{url:'https://{address}/fixture',
                timeoutMs:2000,dangerouslyIgnoreTls:true,http1Only:{http1_only}}});
            result={{ok:true,status:response.status,body:response.bodyText}};
        }} catch (error) {{result={{ok:false,error:String(error)}};}}
    "#
        ),
    );
    let protocol = server
        .join()
        .unwrap_or_else(|_| panic!("TLS fixture failed; host result: {result}"));
    (result, protocol)
}

#[test]
fn host_http1_only_controls_actual_tls_protocol_negotiation() {
    let Some(paths) = hermetic::enter("host_http1_only_controls_actual_tls_protocol_negotiation")
    else {
        return;
    };
    let (_, default_protocol) = tls_negotiation_case(&paths, false);
    assert_eq!(default_protocol, "h2");
    let (response, forced_protocol) = tls_negotiation_case(&paths, true);
    assert_eq!(forced_protocol, "http/1.1");
    assert_eq!(response, json!({"ok":true,"status":200,"body":"ok"}));
}

#[test]
fn host_http_and_plugin_logs_redact_current_provider_credentials() {
    let Some(paths) =
        hermetic::enter("host_http_and_plugin_logs_redact_current_provider_credentials")
    else {
        return;
    };
    use std::io::{Read, Write};
    use std::sync::{Arc, Mutex};

    for key in [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
    ] {
        unsafe { std::env::remove_var(key) };
    }
    let logs = Arc::new(Mutex::new(Vec::new()));
    struct Capture(Arc<Mutex<Vec<u8>>>);
    impl Write for Capture {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    env_logger::Builder::new()
        .filter_level(log::LevelFilter::Info)
        .format_timestamp(None)
        .target(env_logger::Target::Pipe(Box::new(Capture(Arc::clone(
            &logs,
        )))))
        .try_init()
        .unwrap();

    let cookie = "cookie-private-middle-0123456789";
    let account = "account-private-middle-0123456789";
    let devin = "devin-session-token$private-middle-0123456789";
    let email = "operator-private-middle@example.invalid";
    let identity = "identity-private-middle-0123456789";
    let organization = "org-private-middle-0123456789";
    let session = "eyJhbGciOiJkaXIifQ..ivBytes.ciphertextMarker.authTagMarker";
    let body = json!({
        "note":format!("__Secure-1PSID={cookie}; theme=light"),
        "cookie":session, "username":identity, "rpc_token":identity, "simpleToken":identity,
        "session":devin, "owner":email, "org_id":identity,
        "accountDisplayName":identity, "uuid":identity, "count":7,
        "name":"See \"/orgs/acme\" hidden-name-middle-1234",
        "billing":format!("https://example.invalid/orgs/{organization}/repos")
    });
    let wire = body.to_string().replace('/', r#"\/"#);
    let response_body = wire.clone();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        let mut request = Vec::new();
        let mut buffer = [0; 1024];
        while !request.windows(4).any(|window| window == b"\r\n\r\n") {
            let count = stream.read(&mut buffer).unwrap();
            assert_ne!(count, 0, "request ended before headers");
            request.extend_from_slice(&buffer[..count]);
        }
        write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", response_body.len(), response_body).unwrap();
        String::from_utf8(request).unwrap()
    });
    let url = format!(
        "http://{address}/accounts/{account}/organizations/{organization}/usage?cookie={cookie}&sid={cookie}&sapisid={cookie}&mode=total"
    );
    let message =
        format!("session __Secure-1PSID={cookie}; credential={devin}; owner={email}; count=7");
    let result = probe(
        &paths,
        &format!(
            r#"
        var response = ctx.host.http.request({{url:{url}, method:'GET', timeoutMs:5000}});
        ctx.host.log.info({message});
        var result = {{received:ctx.util.tryParseJson(response.bodyText), raw:response.bodyText}};
    "#,
            url = serde_json::to_string(&url).unwrap(),
            message = serde_json::to_string(&message).unwrap()
        ),
    );
    let request = server.join().unwrap();
    assert!(request.starts_with(&format!("GET /accounts/{account}/organizations/{organization}/usage?cookie={cookie}&sid={cookie}&sapisid={cookie}&mode=total HTTP/1.1\r\n")));
    assert_eq!(
        result["raw"], wire,
        "only the diagnostic copy may be decoded"
    );
    assert_eq!(
        result["received"], body,
        "redaction must not alter the actual HTTP payload"
    );
    let output = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
    assert!(output.contains("[plugin:host-contract] HTTP GET"));
    assert!(output.contains(" -> 200 | ") && output.contains("/orgs/org-...6789/repos"));
    assert!(!output.contains("hidden-name-middle"), "{output}");
    assert!(output.contains("See ...1234"), "{output}");
    assert!(output.contains("__Secure-1PSID="));
    assert!(output.contains("count=7"));
    assert!(output.contains("&mode=total"));
    for secret in [
        cookie,
        account,
        devin,
        email,
        identity,
        organization,
        "ciphertextMarker",
    ] {
        assert!(
            !output.contains(secret),
            "synthetic credential leaked: {output}"
        );
    }
}

#[test]
fn host_auth_file_lock_wraps_synchronous_work_and_releases_after_exceptions() {
    let Some(paths) =
        hermetic::enter("host_auth_file_lock_wraps_synchronous_work_and_releases_after_exceptions")
    else {
        return;
    };
    let result = probe(
        &paths,
        r#"
        ctx.host.fs.writeText('auth.json', '{}');
        var during = false, calls = 0;
        var value = ctx.host.fs.withAuthFileLock('auth.json', function() {
            calls++; during = ctx.host.fs.exists('auth.json.lock');
            return 42;
        });
        var afterSuccess = ctx.host.fs.exists('auth.json.lock');
        var message = '';
        try {
            ctx.host.fs.withAuthFileLock('./auth.json', function() {
                calls++; throw 'callback failure';
            });
        } catch (error) { message = String(error); }
        var result = {value:value, during:during, afterSuccess:afterSuccess,
            afterError:ctx.host.fs.exists('auth.json.lock'), calls:calls, message:message};
    "#,
    );
    assert_eq!(
        result,
        json!({"value":42,"during":true,"afterSuccess":false,"afterError":false,"calls":2,"message":"callback failure"})
    );
}

#[test]
fn host_auth_file_lock_does_not_escape_probe_sandbox() {
    let Some(paths) = hermetic::enter("host_auth_file_lock_does_not_escape_probe_sandbox") else {
        return;
    };
    let result = probe(
        &paths,
        r#"
        var calls = 0, rejected = [];
        ['../outside-auth.json','/outside-auth.json'].forEach(function(path) {
            try {ctx.host.fs.withAuthFileLock(path, function() {calls++;});}
            catch (error) {rejected.push(String(error));}
        });
        var result = {calls:calls,rejected:rejected};
    "#,
    );
    assert_eq!(result["calls"], 0);
    let rejected = result["rejected"].as_array().unwrap();
    assert_eq!(rejected.len(), 2);
    assert!(
        rejected
            .iter()
            .all(|error| error.as_str().unwrap().contains("sandbox denied"))
    );
}

#[test]
fn host_auth_file_lock_rejects_reentry_and_async_callbacks() {
    let Some(paths) = hermetic::enter("host_auth_file_lock_rejects_reentry_and_async_callbacks")
    else {
        return;
    };
    let result = probe(
        &paths,
        r#"
        ctx.host.fs.writeText('auth.json','{}');
        var nested = 0, errors = [];
        ctx.host.fs.withAuthFileLock('auth.json',function() {
            try {ctx.host.fs.withAuthFileLock('./auth.json',function() {nested++;});}
            catch(error) {errors.push(String(error));}
        });
        try {ctx.host.fs.withAuthFileLock('auth.json',async function() {});}
        catch(error) {errors.push(String(error));}
        try {ctx.host.fs.withAuthFileLock('auth.json',function() {throw new Error('failure');});}
        catch(error) {errors.push(String(error));}
        var result = {nested:nested,errors:errors,held:ctx.host.fs.exists('auth.json.lock')};
    "#,
    );
    assert_eq!(result["nested"], 0);
    assert_eq!(result["held"], false);
    let errors = result["errors"].as_array().unwrap();
    assert_eq!(errors.len(), 3);
    assert!(errors[0].as_str().unwrap().contains("already held"));
    assert!(errors[1].as_str().unwrap().contains("must be synchronous"));
    assert!(errors[2].as_str().unwrap().contains("failure"));
}

#[test]
fn host_auth_file_lock_checks_ownership_before_write_even_if_callback_catches_error() {
    let Some(paths) = hermetic::enter(
        "host_auth_file_lock_checks_ownership_before_write_even_if_callback_catches_error",
    ) else {
        return;
    };
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let lock_path = paths.root.join("auth.json.lock");
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut request = [0_u8; 1];
        stream.read_exact(&mut request).unwrap();
        fs::remove_dir(&lock_path).unwrap();
        fs::create_dir(&lock_path).unwrap();
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .unwrap();
    });
    let result = probe(
        &paths,
        &format!(
            r#"
        ctx.host.fs.writeText('auth.json','original');
        var writeFailed = false, operationFailed = false;
        try {{ctx.host.fs.withAuthFileLock('auth.json',function() {{
            ctx.host.http.request({{url:'http://{address}/replace-lock',method:'GET'}});
            try {{ctx.host.fs.writeText('auth.json','corrupted');}}
            catch(error) {{writeFailed = true;}}
        }});}} catch(error) {{operationFailed = true;}}
        var result = {{writeFailed:writeFailed,operationFailed:operationFailed,
            content:ctx.host.fs.readText('auth.json'),replacementIntact:ctx.host.fs.exists('auth.json.lock')}};
    "#
        ),
    );
    server.join().unwrap();
    assert_eq!(
        result,
        json!({"writeFailed":true,"operationFailed":true,"content":"original","replacementIntact":true})
    );
}

fn http_rate_limit_fixture(paths: &HermeticPaths, response: Vec<u8>) -> Value {
    use std::io::{Read, Write};
    use std::time::{Duration, Instant};

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut stream = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(
                        Instant::now() < deadline,
                        "no rate-limit fixture connection"
                    );
                    std::thread::sleep(Duration::from_millis(2));
                }
                Err(error) => panic!("rate-limit fixture accept failed: {error}"),
            }
        };
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut request = Vec::new();
        let mut buffer = [0; 1024];
        while !request.windows(4).any(|window| window == b"\r\n\r\n") {
            let count = stream.read(&mut buffer).unwrap();
            assert!(
                count > 0 && request.len() < 8192,
                "incomplete fixture request"
            );
            request.extend_from_slice(&buffer[..count]);
        }
        stream.write_all(&response).unwrap();
        stream.flush().unwrap();
        let request = String::from_utf8(request).unwrap();
        assert!(request.starts_with(
            "GET /fixture?api_key=request-private-0123456789&mode=diagnostic HTTP/1.1\r\n"
        ));
        assert!(request.contains("authorization: Bearer request-private-0123456789\r\n"));
    });
    let result = probe(
        paths,
        &format!(
            r#"
        var result;
        try {{
            var response = ctx.host.http.request({{
                url:'http://{address}/fixture?api_key=request-private-0123456789&mode=diagnostic',
                headers:{{Authorization:'Bearer request-private-0123456789'}}, timeoutMs:2000
            }});
            result = {{ok:true,response:response}};
        }} catch (error) {{ result = {{ok:false,error:String(error)}}; }}
    "#
        ),
    );
    server.join().unwrap();
    result
}

#[test]
fn host_http_429_logs_diagnostic_values_and_other_names_without_changing_response() {
    let Some(paths) = hermetic::enter(
        "host_http_429_logs_diagnostic_values_and_other_names_without_changing_response",
    ) else {
        return;
    };
    use std::io::Write;
    use std::sync::{Arc, Mutex};

    for key in [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
    ] {
        unsafe { std::env::remove_var(key) };
    }
    let logs = Arc::new(Mutex::new(Vec::new()));
    struct Capture(Arc<Mutex<Vec<u8>>>);
    impl Write for Capture {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    env_logger::Builder::new()
        .filter_level(log::LevelFilter::Warn)
        .format_timestamp(None)
        .target(env_logger::Target::Pipe(Box::new(Capture(Arc::clone(
            &logs,
        )))))
        .try_init()
        .unwrap();

    let long_policy = format!(
        "\"minute\";q=100;w=60;description=\"{}\"",
        "complete-policy-".repeat(50)
    );
    let diagnostic_headers = [
        ("Retry-After", "Sat, 14 Nov 2026 15:00:00 GMT"),
        ("retry-after-ms", "1500"),
        ("x-ms-retry-after-ms", "2500"),
        ("X-Should-Retry", "true"),
        ("RateLimit", "\"minute\";r=0;t=60"),
        ("RateLimit-Policy", long_policy.as_str()),
        ("RateLimit-Limit", "100"),
        ("X-RateLimit-Used", "100"),
        ("X-Rate-Limit-Remaining", "0"),
        ("anthropic-ratelimit-tokens-remaining", "0"),
        ("anthropic-ratelimit-unified-status", "rejected"),
        ("anthropic-priority-input-tokens-limit", "10000"),
        ("X-Vendor-Quota-Remaining", "0"),
        ("X-Vendor-Throttle-Reason", "quoted \"value\"\tremaining=0"),
        ("X-Vendor-Backoff-Ms", "500"),
        ("request-id", "req_fixture"),
        ("X-Request-Id", "request-fixture"),
        ("x-correlation-id", "correlation-fixture"),
        ("x-amzn-requestid", "aws-request-fixture"),
        ("x-amzn-errortype", "ThrottlingException"),
        ("cf-ray", "ray-fixture"),
        ("Date", "Sat, 14 Nov 2026 14:59:00 GMT"),
    ];
    let private = "response-private-0123456789";
    let secret_headers = [
        "Set-Cookie",
        "Authorization",
        "X-Api-Key",
        "X-RateLimit-Auth-Token",
        "X-Quota-Secret",
        "X-Backoff-Cookie",
        "X-Rate-Limit-Api-Key",
        "anthropic-ratelimit-refresh-token",
    ];
    let email = "operator-private@example.invalid";
    let api_key = "sk-private0123456789abcdef";
    let description = format!("owner={email} credential={api_key}");
    let body = r#"{"error":"rate_limit_error"}"#;
    let mut response = format!(
        "HTTP/1.1 429 Too Many Requests\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (name, value) in diagnostic_headers {
        response.push_str(&format!("{name}: {value}\r\n"));
    }
    for name in secret_headers {
        response.push_str(&format!("{name}: {private}\r\n"));
    }
    response.push_str(&format!("X-Acme-Budget-Left: unknown-private-0123456789\r\nX-RateLimit-Description: {description}\r\nX-RateLimit-Resource: requests\r\nX-RateLimit-Resource: tokens\r\n\r\n{body}"));
    let result = http_rate_limit_fixture(&paths, response.into_bytes());
    assert_eq!(result["ok"], true);
    assert_eq!(result["response"]["status"], 429);
    assert_eq!(result["response"]["bodyText"], body);
    assert_eq!(
        result["response"]["headers"]["x-ratelimit-resource"],
        "tokens"
    );
    assert_eq!(result["response"]["headers"]["set-cookie"], private);
    assert_eq!(
        result["response"]["headers"]["x-acme-budget-left"],
        "unknown-private-0123456789"
    );
    assert_eq!(
        result["response"]["headers"]["x-ratelimit-description"],
        description
    );

    let output = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
    let lines: Vec<_> = output
        .lines()
        .filter_map(|line| line.split_once("rate-limit response (429): "))
        .collect();
    assert_eq!(lines.len(), 1, "missing or split diagnostic: {output}");
    assert!(lines[0].0.contains("[plugin:host-contract] HTTP GET"));
    assert!(lines[0].0.contains("&mode=diagnostic"));
    let diagnostics: Value = serde_json::from_str(lines[0].1).unwrap();
    for (name, value) in diagnostic_headers {
        assert_eq!(
            diagnostics["headers"][name.to_ascii_lowercase()],
            json!([value]),
            "missing {name}: {output}"
        );
        assert_eq!(
            result["response"]["headers"][name.to_ascii_lowercase()],
            value
        );
    }
    assert_eq!(
        diagnostics["headers"]["x-ratelimit-resource"],
        json!(["requests", "tokens"])
    );
    let other = diagnostics["otherHeaderNames"].as_array().unwrap();
    for name in
        secret_headers
            .into_iter()
            .chain(["X-Acme-Budget-Left", "Content-Length", "Connection"])
    {
        assert!(
            other.contains(&json!(name.to_ascii_lowercase())),
            "missing name {name}: {output}"
        );
        assert!(
            diagnostics["headers"]
                .get(name.to_ascii_lowercase())
                .is_none()
        );
    }
    for secret in [
        private,
        "unknown-private-0123456789",
        "request-private-0123456789",
        email,
        api_key,
    ] {
        assert!(
            !output.contains(secret),
            "synthetic secret leaked: {output}"
        );
    }

    for status in [200, 401, 403, 500] {
        logs.lock().unwrap().clear();
        let result = http_rate_limit_fixture(&paths, format!("HTTP/1.1 {status} Fixture\r\nRetry-After: 120\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").into_bytes());
        assert_eq!(result["response"]["status"], status);
        assert_eq!(result["response"]["headers"]["retry-after"], "120");
        assert!(
            logs.lock().unwrap().is_empty(),
            "non-429 response gained warning diagnostics"
        );
    }
    for (extra_header, declared_length, body, expected_ok) in [
        (b"".as_slice(), 2, "ok", true),
        (b"Retry-After: 120\r\n".as_slice(), 100, "short", false),
        (b"X-RateLimit-Reason: \xff\r\n".as_slice(), 2, "ok", false),
    ] {
        logs.lock().unwrap().clear();
        let mut response = format!("HTTP/1.1 429 Too Many Requests\r\nContent-Length: {declared_length}\r\nConnection: close\r\n").into_bytes();
        response.extend_from_slice(extra_header);
        response.extend_from_slice(format!("\r\n{body}").as_bytes());
        let result = http_rate_limit_fixture(&paths, response);
        assert_eq!(result["ok"], expected_ok);
        let output = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
        let line = output
            .lines()
            .find_map(|line| {
                line.split_once("rate-limit response (429): ")
                    .map(|(_, value)| value)
            })
            .expect("429 diagnostics must precede header validation and body read");
        let diagnostics: Value = serde_json::from_str(line).unwrap();
        if extra_header.is_empty() {
            assert_eq!(diagnostics["headers"], json!({}));
        } else if declared_length == 100 {
            assert_eq!(diagnostics["headers"]["retry-after"], json!(["120"]));
        } else {
            assert_eq!(
                diagnostics["headers"]["x-ratelimit-reason"],
                json!(["\u{fffd}"])
            );
        }
    }
}
