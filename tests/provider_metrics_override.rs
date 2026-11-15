#[path = "support/hermetic.rs"]
mod hermetic;
#[allow(dead_code)]
#[path = "support/shared_fixture.rs"]
mod shared_fixture;

use hermetic::HermeticPaths;
use openusage_cli::{
    config::DEFAULT_AUTH_SOURCES,
    plugin_engine::{
        executor::{PluginExecutor, PluginExecutorConfig, SandboxExecutorOptions},
        manifest,
    },
};
use serde_json::{Value, json};
use shared_fixture::SharedFixture;
use std::fs;
use std::path::Path;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

fn probe(paths: &HermeticPaths, id: &str, replies: &[Value], rounds: usize) -> (Vec<Value>, Value) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut plugin = manifest::load_plugins_from_dir(&root.join("vendor/crossusage/plugins"))
        .into_iter()
        .find(|plugin| plugin.manifest.id == id)
        .expect("load the actual pinned provider");
    let source = root.join("plugin-overrides").join(format!("{id}.js"));
    fs::copy(source, paths.overrides.join(format!("{id}.js")))
        .expect("install the maintained provider correction");
    plugin.entry_script.push_str(r#"
        ;(function () {
            var ctx = globalThis.__openusage_ctx;
            var nativeCall = globalThis.__fixture_native_call;
            function call(command) {
                var result = JSON.parse(nativeCall(JSON.stringify(command)));
                if (!result.ok) throw new Error(result.error);
                return result.value;
            }
            var write = ctx.host.fs.writeText;
            ctx.host.fs.writeText = function (path, value) {
                call({op:'record', kind:'write', value:{path:path, text:value}});
                return write(path, value);
            };
            ctx.host.http.request = function (request) {
                call({op:'record', kind:'request', value:request});
                var reply = call({op:'responseShift', pool:'http'});
                if (!reply) throw new Error('Unexpected fixture request');
                return reply;
            };
            var previous = globalThis.__openusage_plugin.probe;
            globalThis.__openusage_plugin.probe = function (ctx) {
                try {
                    var result = previous(ctx);
                    result.lines.push(ctx.line.progress({
                        label:'Independent USD', used:1.25, limit:10, format:{kind:'dollars'}
                    }));
                    return result;
                } finally {
                    call({op:'record', kind:'log', value:JSON.stringify({centsFormatter:ctx.fmt.dollars(125)})});
                }
            };
        })();
    "#);
    let fixture = SharedFixture::default();
    let observations = fixture.clone();
    let seed = format!(
        "globalThis.__test_state = {};",
        json!({"responses":{"http":replies}})
    );
    let initializations = Arc::new(AtomicU64::new(0));
    let sandbox =
        SandboxExecutorOptions::new(&paths.root).with_before_plugin(Arc::new(move |ctx| {
            ctx.eval::<(), _>(seed.as_str())
                .map_err(|error| error.to_string())?;
            let instance = initializations.fetch_add(1, Ordering::SeqCst) + 1;
            if !fixture.is_initialized() {
                fixture.initialize_from_setup(ctx)?;
            }
            fixture.attach(ctx, instance)
        }));
    let executor = PluginExecutor::spawn(
        PluginExecutorConfig::new(&paths.app_data, "test")
            .with_plugin_overrides_dir(Some(paths.overrides.clone()))
            .with_sandbox(sandbox),
    )
    .expect("sandboxed persistent metric executor");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut outputs = Vec::new();
    for _ in 0..rounds {
        let result = runtime
            .block_on(executor.refresh(plugin.clone(), DEFAULT_AUTH_SOURCES.to_vec()))
            .expect("persistent metric refresh");
        assert_eq!(result.outputs.len(), 1, "one native account per refresh");
        outputs.extend(
            result
                .outputs
                .iter()
                .map(|output| serde_json::to_value(output).unwrap()),
        );
    }
    runtime
        .block_on(executor.close())
        .expect("close metric executor");
    let observed = observations.snapshot().unwrap();
    assert!(
        observed["writes"].as_array().unwrap().is_empty(),
        "native credentials must not be written"
    );
    let formatters = observed["logs"].as_array().unwrap();
    assert_eq!(
        formatters.len(),
        rounds,
        "every probe checks the independent formatter"
    );
    for formatter in formatters {
        let formatter: Value = serde_json::from_str(formatter.as_str().unwrap()).unwrap();
        assert_eq!(
            formatter["centsFormatter"], 1.25,
            "shared formatter still accepts cents"
        );
    }
    (outputs, observed)
}

fn reply(status: u16, body: Value) -> Value {
    json!({"status": status, "headers": {}, "bodyText": body.to_string()})
}

fn text(label: &str, value: &str) -> Value {
    json!({"type":"text", "label":label, "value":value, "color":null, "subtitle":null})
}

fn progress(label: &str, used: f64, limit: f64, format: Value) -> Value {
    json!({"type":"progress", "label":label, "used":used, "limit":limit,
        "format":format, "resetsAt":null, "periodDurationMs":null, "color":null})
}

fn lines(output: &Value) -> Vec<Value> {
    let mut lines = output["lines"].as_array().unwrap().clone();
    assert_eq!(
        lines.pop().unwrap(),
        progress("Independent USD", 1.25, 10.0, json!({"kind":"dollars"})),
        "currency corrections must not alter unrelated USD metrics"
    );
    assert!(
        lines.iter().all(|line| line["label"] != "Error"),
        "{output}"
    );
    lines
}

fn set_credentials(id: &str, initial: Option<&str>) {
    // Every caller is already in a fresh, single-case hermetic child.
    unsafe {
        std::env::set_var(format!("{}_API_KEY", id.to_uppercase()), "synthetic-key");
        match initial {
            Some(value) => std::env::set_var("DEEPSEEK_INITIAL_BALANCE", value),
            None => std::env::remove_var("DEEPSEEK_INITIAL_BALANCE"),
        }
    }
}

fn assert_requests(observed: &Value, urls: &[&str], key: &str, timeout: u64) {
    let expected: Vec<Value> = urls
        .iter()
        .map(|url| {
            json!({
                "method":"GET", "url":url,
                "headers":{"Authorization":format!("Bearer {key}"), "Accept":"application/json"},
                "timeoutMs":timeout
            })
        })
        .collect();
    assert_eq!(observed["requests"], json!(expected));
}

#[test]
fn openrouter_override_preserves_usd_units_and_native_requests() {
    let Some(paths) =
        hermetic::enter("openrouter_override_preserves_usd_units_and_native_requests")
    else {
        return;
    };
    set_credentials("openrouter", None);
    let (outputs, observed) = probe(
        &paths,
        "openrouter",
        &[
            reply(200, json!({"data":{"total_credits":10, "total_usage":2.5}})),
            reply(
                200,
                json!({"data":{"usage_daily":1.25, "usage_weekly":2.5,
            "usage_monthly":3.75, "limit":20, "limit_remaining":15, "is_free_tier":false}}),
            ),
        ],
        1,
    );
    assert_eq!(outputs.len(), 1);
    assert_eq!(outputs[0]["plan"], "Pay as you go");
    assert_eq!(
        lines(&outputs[0]),
        vec![
            progress("Credits", 2.5, 10.0, json!({"kind":"dollars"})),
            text("Balance", "$7.5"),
            text("Today", "$1.25"),
            text("This Week", "$2.5"),
            text("This Month", "$3.75"),
            progress("Key Limit", 5.0, 20.0, json!({"kind":"dollars"})),
        ]
    );
    assert_requests(
        &observed,
        &[
            "https://openrouter.ai/api/v1/credits",
            "https://openrouter.ai/api/v1/key",
        ],
        "synthetic-key",
        15000,
    );
}

#[test]
fn openrouter_override_keeps_source_priority_clamping_and_partial_data() {
    let Some(paths) =
        hermetic::enter("openrouter_override_keeps_source_priority_clamping_and_partial_data")
    else {
        return;
    };
    set_credentials("openrouter", None);
    let config = paths.root.join(".config/openusage/openrouter.json");
    fs::create_dir_all(config.parent().unwrap()).unwrap();
    let bytes = r#"{"apiKey":"synthetic-config-key"}"#;
    fs::write(&config, bytes).unwrap();
    let (outputs, observed) = probe(
        &paths,
        "openrouter",
        &[
            reply(
                200,
                json!({"data":{"total_credits":"10", "total_usage":"12.5"}}),
            ),
            reply(
                200,
                json!({"data":{"usage_daily":"NaN", "usage_weekly":-2.5,
            "usage_monthly":"0", "is_free_tier":true}}),
            ),
        ],
        1,
    );
    assert_eq!(
        lines(&outputs[0]),
        vec![
            progress("Credits", 12.5, 10.0, json!({"kind":"dollars"})),
            text("Balance", "$0"),
            text("This Week", "$0"),
            text("This Month", "$0"),
        ]
    );
    assert_eq!(outputs[0]["plan"], "Free tier");
    assert_requests(
        &observed,
        &[
            "https://openrouter.ai/api/v1/credits",
            "https://openrouter.ai/api/v1/key",
        ],
        "synthetic-config-key",
        15000,
    );
    assert_eq!(fs::read_to_string(config).unwrap(), bytes);
    let (outputs, _) = probe(
        &paths,
        "openrouter",
        &[
            reply(500, json!({"error":"unavailable"})),
            reply(200, json!({"data":{"usage_daily":"4.25"}})),
        ],
        1,
    );
    assert_eq!(lines(&outputs[0]), vec![text("Today", "$4.25")]);
}

#[test]
fn deepseek_override_preserves_cny_without_conversion() {
    let Some(paths) = hermetic::enter("deepseek_override_preserves_cny_without_conversion") else {
        return;
    };
    set_credentials("deepseek", Some("20"));
    let (outputs, observed) = probe(
        &paths,
        "deepseek",
        &[reply(
            200,
            json!({"balance_infos":[{"currency":"CNY", "total_balance":"12.50"}]}),
        )],
        1,
    );
    assert_eq!(outputs.len(), 1);
    assert_eq!(
        lines(&outputs[0]),
        vec![progress(
            "Balance",
            7.5,
            20.0,
            json!({"kind":"currency", "currency":"CNY"})
        )]
    );
    assert_requests(
        &observed,
        &["https://api.deepseek.com/user/balance"],
        "synthetic-key",
        15000,
    );
}

#[test]
fn deepseek_override_preserves_usd_priority_and_per_probe_currency() {
    let Some(paths) =
        hermetic::enter("deepseek_override_preserves_usd_priority_and_per_probe_currency")
    else {
        return;
    };
    set_credentials("deepseek", Some("20"));
    let balances = [
        json!([{"currency":"CNY", "total_balance":10}]),
        json!([{"currency":"CNY", "total_balance":12}, {"currency":"USD", "total_balance":"5.5"}]),
        json!([{"currency":"EUR", "total_balance":8}, {"currency":"CNY", "total_balance":"invalid"}]),
        json!([null, {"currency":"USD", "total_balance":"NaN"}, {"currency":"CNY", "total_balance":"15"}]),
    ];
    let replies: Vec<Value> = balances
        .into_iter()
        .map(|infos| reply(200, json!({"balance_infos":infos})))
        .collect();
    let (outputs, observed) = probe(&paths, "deepseek", &replies, 4);
    assert_eq!(outputs.len(), 4);
    assert_eq!(
        lines(&outputs[0]),
        vec![progress(
            "Balance",
            10.0,
            20.0,
            json!({"kind":"currency", "currency":"CNY"})
        )]
    );
    assert_eq!(
        lines(&outputs[1]),
        vec![progress("Balance", 14.5, 20.0, json!({"kind":"dollars"}))]
    );
    assert_eq!(outputs[2]["lines"][0]["label"], "Error");
    assert!(
        outputs[2]["lines"][0]["text"]
            .as_str()
            .unwrap()
            .contains("Could not find balance")
    );
    assert_eq!(
        lines(&outputs[3]),
        vec![progress(
            "Balance",
            5.0,
            20.0,
            json!({"kind":"currency", "currency":"CNY"})
        )]
    );
    for output in &outputs {
        assert_eq!(output["account"]["id"], "default");
    }
    let request_instances: Vec<_> = observed["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|event| event["kind"] == "request")
        .map(|event| event["instanceId"].as_u64().unwrap())
        .collect();
    assert_eq!(request_instances.len(), 4);
    assert_eq!(
        request_instances[0], request_instances[1],
        "currency changes inside the retained instance"
    );
    assert_eq!(request_instances[1], request_instances[2]);
    assert_ne!(
        request_instances[2], request_instances[3],
        "the uncaught balance error retires its instance"
    );
    assert_requests(
        &observed,
        &["https://api.deepseek.com/user/balance"; 4],
        "synthetic-key",
        15000,
    );
}

#[test]
fn provider_metric_overrides_preserve_native_failures() {
    let Some(paths) = hermetic::enter("provider_metric_overrides_preserve_native_failures") else {
        return;
    };
    set_credentials("deepseek", None);
    let (outputs, observed) = probe(&paths, "deepseek", &[], 1);
    assert!(
        outputs[0]["lines"][0]["text"]
            .as_str()
            .unwrap()
            .contains("initial balance missing or invalid")
    );
    assert_eq!(observed["requests"], json!([]));
    set_credentials("deepseek", Some("20"));
    let (outputs, observed) = probe(
        &paths,
        "deepseek",
        &[reply(401, json!({"error":"unauthorized"}))],
        1,
    );
    assert!(
        outputs[0]["lines"][0]["text"]
            .as_str()
            .unwrap()
            .contains("Session expired")
    );
    assert_eq!(observed["requests"].as_array().unwrap().len(), 1);
    set_credentials("openrouter", None);
    let (outputs, observed) = probe(
        &paths,
        "openrouter",
        &[
            reply(401, json!({"error":"unauthorized"})),
            reply(403, json!({"error":"unauthorized"})),
        ],
        1,
    );
    assert!(
        outputs[0]["lines"][0]["text"]
            .as_str()
            .unwrap()
            .contains("API key invalid")
    );
    assert_eq!(observed["requests"].as_array().unwrap().len(), 2);
}

#[test]
fn openrouter_override_rounds_major_units_without_overflow() {
    let Some(paths) = hermetic::enter("openrouter_override_rounds_major_units_without_overflow")
    else {
        return;
    };
    set_credentials("openrouter", None);
    let (outputs, _) = probe(
        &paths,
        "openrouter",
        &[
            reply(200, json!({"data":{}})),
            reply(
                200,
                json!({"data":{"usage_daily":2.675, "usage_weekly":0.004,
            "usage_monthly":1e308}}),
            ),
        ],
        1,
    );
    assert_eq!(
        lines(&outputs[0]),
        vec![
            text("Today", "$2.68"),
            text("This Week", "$0"),
            text("This Month", "$1e+308"),
        ]
    );
}
