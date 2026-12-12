use super::*;
use crate::plugin_engine::{host_api, override_lifecycle};
use std::sync::{Arc, Mutex, atomic::AtomicU64};

#[test]
fn shipped_exports_follow_the_successful_login_not_an_independent_reader() {
    let Some(paths) = hermetic::enter(concat!(
        "plugin_engine::cursor_remote::tests::selected_login::",
        "shipped_exports_follow_the_successful_login_not_an_independent_reader"
    )) else {
        return;
    };
    let desktop = token("auth|desktop", 4102444800);
    let keyring = token("auth|paid", 4102444800);
    let cli = token("auth|cli", 4102444800);
    let renewed = token("auth|cli", 4102444900);
    let csv = CSV
        .replace("2026-01-02", &Local::now().format("%Y-%m-%d").to_string())
        .replace("2026-01-01", "1999-01-01");
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let plugins = manifest::load_plugins_from_dir(&root.join("vendor/crossusage/plugins"));
    let cli_file = paths.root.join(".config/Cursor/auth.json");
    fs::create_dir_all(cli_file.parent().unwrap()).unwrap();
    let cli_doc = json!({"accessToken":cli,"refreshToken":"cli-refresh"}).to_string();
    fs::write(&cli_file, &cli_doc).unwrap();

    for (id, db_access, key, retry, selected, dollars) in [
        (
            "cursor",
            desktop.as_str(),
            Some(&keyring),
            false,
            &keyring,
            2,
        ),
        (
            "cursor-nightly",
            desktop.as_str(),
            Some(&keyring),
            false,
            &keyring,
            3,
        ),
        (
            "cursor",
            "cursor-safe-storage:v1:opaque",
            Some(&keyring),
            false,
            &keyring,
            2,
        ),
        (
            "cursor",
            "cursor-safe-storage:v1:opaque",
            None,
            false,
            &cli,
            4,
        ),
        (
            "cursor",
            "cursor-safe-storage:v1:opaque",
            None,
            true,
            &renewed,
            5,
        ),
    ] {
        let plugin = plugins.iter().find(|p| p.manifest.id == id).unwrap();
        let app = if id == "cursor" {
            "Cursor"
        } else {
            "Cursor Nightly"
        };
        let db = paths
            .root
            .join(format!(".config/{app}/User/globalStorage/state.vscdb"));
        database(&db, db_access);
        let conn = Connection::open(&db).unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO ItemTable VALUES ('cursorAuth/stripeMembershipType','free')",
            [],
        )
        .unwrap();
        // Force the CSV branch, so one cold probe has exactly two remote calls.
        let cached = key.is_some() && db_access != desktop;
        let body = csv.replace("$1.25", &format!("${}.25", dollars - 1));
        // Keep the listener open for the entire warm read: a refused connection
        // would not distinguish a cache hit from an attempted failed request.
        let trap = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        trap.set_nonblocking(true).unwrap();
        let (url, server) = if cached {
            (format!("http://{}", trap.local_addr().unwrap()), None)
        } else {
            let (url, server) = peer(vec![(200, body); 2]);
            (url, Some(server))
        };
        let mut backend = fixture(&paths, &url);
        backend.backfill_elapsed_ms = Some(Arc::new(AtomicU64::new(20_000)));
        let rt = rquickjs::Runtime::new().unwrap();
        let context = rquickjs::Context::full(&rt).unwrap();
        let result: Value = context.with(|ctx| {
            host_api::inject_host_api_in_sandbox(&ctx, id, &paths.app_data, "fixture", Arc::new(Mutex::new(vec![])), &paths.root).unwrap();
            host_api::inject_utils(&ctx).unwrap();
            let probe_ctx: Object = ctx.globals().get("__openusage_ctx").unwrap();
            let host: Object = probe_ctx.get("host").unwrap();
            inject_with_backend(&ctx, &host, id, backend.clone()).unwrap();
            // Only the synthetic state database and the loopback export peer are real.
            let expected_db = db.clone();
            let sqlite: Object = host.get("sqlite").unwrap();
            sqlite.set("query", Function::new(ctx.clone(), move |path: String, sql: String| {
                assert_eq!(Path::new(&path), expected_db);
                let value: Option<String> = conn.query_row(&sql, [], |r| r.get(0)).ok();
                json!(value.map(|v| json!({"value":v})).into_iter().collect::<Vec<_>>()).to_string()
            }).unwrap()).unwrap();
            ctx.globals().set("fixture",ctx.json_parse(json!({"key":key,"retry":retry,"renewed":renewed}).to_string()).unwrap()).unwrap();
            ctx.eval::<(),_>(r#"
                var usage = [], refreshes = [], writes = [], reads = [];
                (function(host) {
                    const read = host.fs.readText;
                    host.fs.readText = p => { reads.push(p); return read(p); };
                    host.fs.writeText = host.sqlite.exec = (...args) => writes.push(args);
                    host.keychain = {
                        readGenericPassword: s => s === 'cursor-access-token' ? fixture.key : null,
                        writeGenericPassword: (...args) => writes.push(args)
                    };
                    host.http.request = o => {
                        let response = {};
                        if (o.url.endsWith('/oauth/token')) {
                            refreshes.push(JSON.parse(o.bodyText).refresh_token);
                            response = {access_token:fixture.renewed};
                        } else if (o.url.endsWith('GetCurrentPeriodUsage')) {
                            usage.push(o.headers.Authorization);
                            if (fixture.retry && usage.length === 1) return {status:401,bodyText:'{}'};
                            response = {enabled:true,planUsage:{limit:2000,totalSpend:500}};
                        } else if (o.url.endsWith('GetPlanInfo')) response = {planInfo:{planName:'pro'}};
                        return {status:200,bodyText:JSON.stringify(response)};
                    };
                })(__openusage_ctx.host);
            "#).unwrap();
            let patch = fs::read_to_string(root.join(format!("plugin-overrides/{id}.js"))).unwrap();
            let external = (!cached).then_some(patch.as_str());
            override_lifecycle::run_with_host(&ctx, id, &plugin.entry_script, external, None, None, Some(backend)).unwrap();
            let raw: String = ctx.eval(r#"JSON.stringify({output:__openusage_plugin.probe(__openusage_ctx),usage,refreshes,writes,reads})"#).unwrap();
            serde_json::from_str(&raw).unwrap()
        });
        let requests = server.map(|s| s.join().unwrap()).unwrap_or_default();
        assert_eq!(requests.len(), if cached { 0 } else { 2 });
        assert_eq!(
            trap.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        let expected = format!("Bearer {selected}");
        assert_eq!(
            result["usage"],
            if retry {
                json!([format!("Bearer {cli}"), expected])
            } else {
                json!([expected])
            }
        );
        assert_eq!(
            result["refreshes"],
            if retry {
                json!(["cli-refresh"])
            } else {
                json!([])
            }
        );
        assert_eq!(result["writes"], json!([]));
        assert_eq!(
            result["reads"],
            if key.is_none() {
                json!(["~/.config/Cursor/auth.json"])
            } else {
                json!([])
            }
        );
        assert_eq!(result["output"]["lines"][0]["used"], 25);
        let expected_cookie = cookie(selected).unwrap();
        for req in &requests {
            assert!(req.starts_with("GET /export?"));
            assert!(
                req.contains(&expected_cookie),
                "{id} exported another login"
            );
        }
        for label in ["Today", "MTD usage"] {
            let line = result["output"]["lines"]
                .as_array()
                .unwrap()
                .iter()
                .find(|l| l["label"] == label)
                .unwrap();
            assert!(
                line["value"]
                    .as_str()
                    .unwrap()
                    .ends_with(&format!("${dollars}.00")),
                "{line}"
            );
            assert_eq!(line["subtitle"], "On-demand usage billed by Cursor");
        }
        assert_eq!(fs::read_to_string(&cli_file).unwrap(), cli_doc);
        assert_eq!(read_auth(&db).unwrap().access.as_deref(), Some(db_access));
        for entry in fs::read_dir(paths.app_data.join("cursor-remote")).unwrap() {
            let data = fs::read_to_string(entry.unwrap().path()).unwrap();
            assert!(!data.contains(selected) && !data.contains("cli-refresh"));
        }
    }
}
