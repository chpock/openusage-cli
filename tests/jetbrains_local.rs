#[path = "support/hermetic.rs"]
mod hermetic;

use hermetic::HermeticPaths;
use openusage_cli::config::DEFAULT_AUTH_SOURCES;
use openusage_cli::plugin_engine::{
    executor::{PluginExecutor, PluginExecutorConfig, SandboxExecutorOptions},
    manifest, runtime,
};
use serde_json::{Value, json};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

const ID: &str = "jetbrains-ai-assistant";
const QUOTA: &str = ".config/JetBrains/IntelliJIdea2025.3/options/AIAssistantQuotaManager2.xml";
const XML: &str = r#"<application><option name="quotaInfo" value="{&quot;current&quot;:725000,&quot;maximum&quot;:1000000}"/></application>"#;
const INSTANCE: &str = ".junie/instances/idea.json";
const LOG: &str = ".cache/JetBrains/IntelliJIdea2025.3/log/idea.log";
const EVENTS: &str = ".junie/sessions/one/events.jsonl";

fn write(paths: &HermeticPaths, name: &str, contents: &str) {
    let path = paths.root.join(name);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, contents).unwrap();
}

fn plugin() -> manifest::LoadedPlugin {
    manifest::load_plugins_from_dir(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("vendor/crossusage/plugins"),
    )
    .into_iter()
    .find(|p| p.manifest.id == ID)
    .unwrap()
}

fn run(paths: &HermeticPaths, plugin: &manifest::LoadedPlugin, overrides: Option<&Path>) -> Value {
    let result =
        runtime::run_probe_in_sandbox(plugin, &paths.app_data, "test", overrides, &paths.root);
    assert_eq!(result.outputs.len(), 1);
    serde_json::to_value(&result.outputs[0]).unwrap()
}

fn quota(out: &Value, percent: f64) {
    let line = &out["lines"][0];
    assert_eq!(line["label"], "Quota", "{out}");
    assert_eq!(line["used"], percent);
    assert_eq!(line["limit"], 100.0);
    assert_eq!(line["format"], json!({"kind":"percent"}));
}

#[test]
fn jetbrains_observes_only_local_access_with_and_without_an_override() {
    let Some(paths) =
        hermetic::enter("jetbrains_observes_only_local_access_with_and_without_an_override")
    else {
        return;
    };
    let plugin = plugin();
    let unrelated = r#"
        globalThis.__openusage_ast_patch = {functions:[{
            target:'resolvePlanLabel', mode:'inline', with:function(){ return 'Fixture Plan'; }
        }]};
    "#;
    // Install spies before the exact shipped script, independently of optional overrides.
    // A swallowed exception must not hide an attempted file, keyring or network access.
    let recorder = r#"
        (function(host){
            const save = host.fs.writeText, calls = [];
            function record(call) { calls.push(call); save('calls.json', JSON.stringify(calls)); }
            save('calls.json', '[]');
            for (const op of ['readText', 'exists', 'listDir']) {
                const original = host.fs[op];
                host.fs[op] = function(path) {
                    if (path.includes('secure_credentials')) record([op,path]);
                    return original(path);
                };
            }
            host.fs.writeText = (path) => record(['write',path]);
            host.keychain = {readGenericPassword(...args) {record(['keychain',...args]); return null;}};
            host.http.request = function(req) { record(req); throw new Error('Offline fixture'); };
        })(globalThis.__openusage_ctx.host);
    "#;
    fs::write(paths.overrides.join(format!("{ID}.js")), unrelated).unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let observe = |expected: Value, used| {
        for overrides in [None, Some(paths.overrides.clone())] {
            let sandbox =
                SandboxExecutorOptions::new(&paths.root).with_before_plugin(Arc::new(move |ctx| {
                    ctx.eval::<(), _>(recorder).map_err(|e| e.to_string())
                }));
            let with_override = overrides.is_some();
            let executor = PluginExecutor::spawn(
                PluginExecutorConfig::new(&paths.app_data, "test")
                    .with_plugin_overrides_dir(overrides)
                    .with_sandbox(sandbox),
            )
            .unwrap();
            let result = runtime
                .block_on(executor.refresh(plugin.clone(), DEFAULT_AUTH_SOURCES.to_vec()))
                .unwrap();
            runtime.block_on(executor.close()).unwrap();
            assert_eq!(result.outputs.len(), 1);
            let out = serde_json::to_value(&result.outputs[0]).unwrap();
            let calls: Value =
                serde_json::from_slice(&fs::read(paths.root.join("calls.json")).unwrap()).unwrap();
            assert_eq!(calls, expected, "{out}");
            quota(&out, used);
            assert_eq!(out["plan"] == "Fixture Plan", with_override);
        }
    };
    write(&paths, QUOTA, XML);
    observe(json!([]), 72.5);
    let cloud = json!({"jbAccount":{"id_token":"cloud-id", "refresh_token":"cloud-refresh"}});
    write(
        &paths,
        ".junie/secure_credentials.json",
        &json!({"secrets":[{"key":"jb-account-stored","secret":cloud.to_string()}]}).to_string(),
    );
    observe(json!([]), 72.5);
    write(
        &paths,
        INSTANCE,
        r#"{"port":42337,"rpc_token":"local-only"}"#,
    );
    let rpc = json!([{"method":"POST","url":"http://127.0.0.1:42337/rpc",
        "headers":{"Content-Type":"application/json","Authorization":"local-only"},
        "bodyText":r#"{"jsonrpc":"2.0","id":1,"method":"JunieSystemService.getQuotaInfo","params":{}}"#,"timeoutMs":1500}]);
    observe(rpc.clone(), 72.5);
    for path in [".junie/sessions/index.jsonl", EVENTS, LOG] {
        fs::create_dir_all(paths.root.join(path)).unwrap();
    }
    observe(rpc, 72.5);
    for path in [".junie/sessions/index.jsonl", EVENTS, LOG] {
        fs::remove_dir(paths.root.join(path)).unwrap();
    }
    fs::remove_file(paths.root.join(INSTANCE)).unwrap();
    fs::remove_file(paths.root.join(QUOTA)).unwrap();
    write(
        &paths,
        EVENTS,
        r#"{"completion":{"quota":{"current":15,"maximum":100}}}"#,
    );
    observe(json!([]), 15.0);
    write(
        &paths,
        LOG,
        r#"2026-02-02 00:00:00,000 INFO QuotaManager2Impl - New quota info is received: {"current":30,"maximum":100}"#,
    );
    observe(json!([]), 30.0);
}

#[test]
fn jetbrains_without_overrides_contacts_only_the_ide_and_never_follows_redirects() {
    let Some(paths) = hermetic::enter(
        "jetbrains_without_overrides_contacts_only_the_ide_and_never_follows_redirects",
    ) else {
        return;
    };
    let plugin = plugin();
    let ide = TcpListener::bind("127.0.0.1:0").unwrap();
    let trap = TcpListener::bind("127.0.0.1:0").unwrap();
    let trap_url = format!("http://{}", trap.local_addr().unwrap());
    // The hermetic child starts without HTTP_PROXY, HTTPS_PROXY or NO_PROXY.
    unsafe { std::env::set_var("ALL_PROXY", &trap_url) };
    for listener in [&ide, &trap] {
        listener.set_nonblocking(true).unwrap();
    }
    write(&paths, QUOTA, XML);
    write(
        &paths,
        INSTANCE,
        &json!({"port":ide.local_addr().unwrap().port(), "rpc_token":"rpc-private-token"})
            .to_string(),
    );
    // No cloud credentials in the transport fixture, even if a future plugin regresses.
    let body = json!({"jsonrpc":"2.0","id":1,"result":{"creditsUsed":250000,"creditsMaximum":1000000,"creditsAvailable":750000,"licenseName":"JetBrains AI Pro"}}).to_string();
    for (response, expected) in [
        (
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            ),
            25.0,
        ),
        (
            format!(
                "HTTP/1.1 307 Temporary Redirect\r\nLocation: {trap_url}/forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            ),
            72.5,
        ),
        (String::new(), 72.5),
    ] {
        let out = std::thread::scope(|s| {
            let probe = s.spawn(|| run(&paths, &plugin, None));
            let deadline = Instant::now() + Duration::from_secs(5);
            let stream = loop {
                assert!(trap.accept().is_err(), "RPC reached the system proxy");
                match ide.accept() {
                    Ok((stream, _)) => break stream,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(
                            !probe.is_finished() && Instant::now() < deadline,
                            "missing IDE connection"
                        );
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    Err(e) => panic!("accept: {e}"),
                }
            };
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut reader = BufReader::new(stream);
            let mut headers = String::new();
            while !headers.ends_with("\r\n\r\n") {
                assert!(reader.read_line(&mut headers).unwrap() > 0 && headers.len() < 8192);
            }
            let lower = headers.to_ascii_lowercase();
            assert!(headers.starts_with("POST /rpc HTTP/1.1\r\n"));
            assert!(lower.contains("\r\nauthorization: rpc-private-token\r\n"));
            assert!(!lower.contains("x-accept-"));
            let size: usize = lower
                .lines()
                .find_map(|v| v.strip_prefix("content-length: "))
                .unwrap()
                .parse()
                .unwrap();
            assert!(size < 1024);
            let mut body = vec![0; size];
            reader.read_exact(&mut body).unwrap();
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap(),
                json!({"jsonrpc":"2.0","id":1,"method":"JunieSystemService.getQuotaInfo","params":{}})
            );
            reader.get_mut().write_all(response.as_bytes()).unwrap();
            drop(reader);
            probe.join().unwrap()
        });
        for listener in [&ide, &trap] {
            assert_eq!(
                listener.accept().unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock,
                "unexpected followup"
            );
        }
        quota(&out, expected);
    }
}

#[test]
fn custom_jetbrains_script_keeps_its_own_probe() {
    let Some(paths) = hermetic::enter("custom_jetbrains_script_keeps_its_own_probe") else {
        return;
    };
    let mut custom = plugin();
    custom.entry_script = "globalThis.__openusage_plugin = {probe: () => ({lines: [{type:'text',label:'Custom',value:'ok'}]})};".into();
    assert_eq!(run(&paths, &custom, None)["lines"][0]["label"], "Custom");
}
