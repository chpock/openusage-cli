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
    probe_with_override_and_round_hook(paths, id, replies, rounds, None, |_| {})
}

fn probe_with_override_and_round_hook<F>(
    paths: &HermeticPaths,
    id: &str,
    replies: &[Value],
    rounds: usize,
    override_source: Option<&str>,
    mut before_refresh: F,
) -> (Vec<Value>, Value)
where
    F: FnMut(usize),
{
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut plugin = manifest::load_plugins_from_dir(&root.join("vendor/crossusage/plugins"))
        .into_iter()
        .find(|plugin| plugin.manifest.id == id)
        .expect("load the actual pinned provider");
    let override_path = paths.overrides.join(format!("{id}.js"));
    if let Some(source) = override_source {
        fs::write(&override_path, source).expect("install the fixture override");
    } else {
        fs::copy(
            root.join("plugin-overrides").join(format!("{id}.js")),
            &override_path,
        )
        .expect("install the maintained provider correction");
    }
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
    for round in 0..rounds {
        before_refresh(round);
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

fn line_with_label<'a>(lines: &'a [Value], label: &str) -> &'a Value {
    lines
        .iter()
        .find(|line| line["label"] == label)
        .unwrap_or_else(|| panic!("missing {label}: {lines:?}"))
}

fn set_openrouter_api_key(key: &str) {
    unsafe { std::env::set_var("OPENROUTER_API_KEY", key) };
}

fn openrouter_override_without_usd_correction() -> String {
    let source = include_str!("../plugin-overrides/openrouter.js");
    let registration = r#"{ target: "formatUsd", with: "patchFormatUsd", mode: "wrap" },"#;
    assert_eq!(source.matches(registration).count(), 1);
    source.replace(registration, "")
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

fn assert_openrouter_request_sequence(observed: &Value, expected: &[(String, String)]) {
    let expected: Vec<Value> = expected
        .iter()
        .map(|(url, key)| {
            json!({
                "method":"GET",
                "url":url,
                "headers":{"Authorization":format!("Bearer {key}"), "Accept":"application/json"},
                "timeoutMs":15000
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
                json!({"data":{"usage_daily":1.25, "byok_usage_daily":0.75, "usage_weekly":2.5,
            "usage_monthly":3.75, "limit":20, "limit_remaining":15, "is_management_key":false, "is_free_tier":false}}),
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
            text("Today", "$1.25 · $0.75 BYOK"),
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
fn openrouter_candidate_usd_output_needs_only_finite_overflow_correction() {
    let Some(paths) =
        hermetic::enter("openrouter_candidate_usd_output_needs_only_finite_overflow_correction")
    else {
        return;
    };
    set_credentials("openrouter", None);
    let without_correction = openrouter_override_without_usd_correction();

    let (outputs, observed) = probe_with_override_and_round_hook(
        &paths,
        "openrouter",
        &[
            reply(200, json!({"data":{"total_credits":10, "total_usage":2.5}})),
            reply(
                200,
                json!({"data":{"usage_daily":1.25, "byok_usage_daily":0.75, "is_management_key":false}}),
            ),
        ],
        1,
        Some(&without_correction),
        |_| {},
    );
    let native_lines = lines(&outputs[0]);
    assert_eq!(outputs[0]["account"]["id"], "default");
    assert_eq!(line_with_label(&native_lines, "Balance")["value"], "$7.5");
    assert_eq!(
        line_with_label(&native_lines, "Today")["value"],
        "$1.25 · $0.75 BYOK"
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

    let config = paths.root.join(".config/openusage/openrouter.json");
    fs::create_dir_all(config.parent().unwrap()).unwrap();
    let config_bytes = r#"{"apiKey":"synthetic-config-key"}"#;
    fs::write(&config, config_bytes).unwrap();
    let (partial_outputs, partial_observed) = probe_with_override_and_round_hook(
        &paths,
        "openrouter",
        &[
            reply(500, json!({"error":"credits unavailable"})),
            reply(
                200,
                json!({"data":{"usage_daily":4.25, "is_management_key":false}}),
            ),
        ],
        1,
        Some(&without_correction),
        |_| {},
    );
    assert_eq!(lines(&partial_outputs[0]), vec![text("Today", "$4.25")]);
    assert_requests(
        &partial_observed,
        &[
            "https://openrouter.ai/api/v1/credits",
            "https://openrouter.ai/api/v1/key",
        ],
        "synthetic-config-key",
        15000,
    );
    assert_eq!(fs::read_to_string(&config).unwrap(), config_bytes);
    fs::remove_file(config).unwrap();

    let overflow_replies = [
        reply(
            200,
            json!({"data":{"total_credits":1e308, "total_usage":0}}),
        ),
        reply(
            200,
            json!({"data":{"usage_daily":1e308, "byok_usage_daily":1e308, "is_management_key":false}}),
        ),
    ];
    let (native_outputs, _) = probe_with_override_and_round_hook(
        &paths,
        "openrouter",
        &overflow_replies,
        1,
        Some(&without_correction),
        |_| {},
    );
    let native_lines = lines(&native_outputs[0]);
    assert_eq!(
        line_with_label(&native_lines, "Balance")["value"],
        "$Infinity"
    );
    assert_eq!(
        line_with_label(&native_lines, "Today")["value"],
        "$Infinity · $Infinity BYOK"
    );

    let (corrected_outputs, _) = probe(&paths, "openrouter", &overflow_replies, 1);
    let corrected_lines = lines(&corrected_outputs[0]);
    assert_eq!(
        line_with_label(&corrected_lines, "Balance")["value"],
        "$1e+308"
    );
    assert_eq!(
        line_with_label(&corrected_lines, "Today")["value"],
        "$1e+308 · $1e+308 BYOK"
    );
}

#[test]
fn openrouter_usd_correction_covers_activity_without_changing_native_formatting() {
    let Some(paths) = hermetic::enter(
        "openrouter_usd_correction_covers_activity_without_changing_native_formatting",
    ) else {
        return;
    };
    let key = "management-overflow-key";
    set_openrouter_api_key(key);
    let yesterday = (chrono::Utc::now().date_naive() - chrono::Duration::days(1)).to_string();
    let replies = [
        reply(403, json!({"error":"credits unavailable"})),
        reply(200, json!({"data":{"is_management_key":true}})),
        reply(200, json!({"data":[]})),
        reply(
            200,
            json!({"data":[{
                "date":yesterday,
                "model":"synthetic/model",
                "usage":1e308,
                "byok_usage_inference":1e308,
                "prompt_tokens":0,
                "completion_tokens":0,
                "requests":1
            }]}),
        ),
    ];
    let without_correction = openrouter_override_without_usd_correction();
    let (native_outputs, observed) = probe_with_override_and_round_hook(
        &paths,
        "openrouter",
        &replies,
        1,
        Some(&without_correction),
        |_| {},
    );
    let native_lines = lines(&native_outputs[0]);
    assert_eq!(
        line_with_label(&native_lines, "Yesterday")["value"],
        "$Infinity · $Infinity BYOK"
    );

    let (corrected_outputs, _) = probe(&paths, "openrouter", &replies, 1);
    let corrected_lines = lines(&corrected_outputs[0]);
    assert_eq!(
        line_with_label(&corrected_lines, "Yesterday")["value"],
        "$1e+308 · $1e+308 BYOK"
    );
    assert_eq!(
        line_with_label(&corrected_lines, "Prior 30 Days")["value"],
        "$1e+308 · $1e+308 BYOK"
    );
    assert_openrouter_request_sequence(
        &observed,
        &[
            ("https://openrouter.ai/api/v1/credits".to_owned(), key.to_owned()),
            ("https://openrouter.ai/api/v1/key".to_owned(), key.to_owned()),
            (
                "https://openrouter.ai/api/v1/keys?include_disabled=true&include_expired=true&offset=0".to_owned(),
                key.to_owned(),
            ),
            ("https://openrouter.ai/api/v1/activity".to_owned(), key.to_owned()),
        ],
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
fn openrouter_management_activity_cache_is_isolated_by_api_key() {
    let Some(paths) =
        hermetic::enter("openrouter_management_activity_cache_is_isolated_by_api_key")
    else {
        return;
    };
    let yesterday = (chrono::Utc::now().date_naive() - chrono::Duration::days(1)).to_string();
    let activity_reply =
        |spend: f64, byok: f64, prompt_tokens: u64, completion_tokens: u64, requests: u64| {
            reply(
                200,
                json!({"data":[{
                    "date":yesterday,
                    "model":"synthetic/model",
                    "usage":spend,
                    "byok_usage_inference":byok,
                    "prompt_tokens":prompt_tokens,
                    "completion_tokens":completion_tokens,
                    "requests":requests
                }]}),
            )
        };
    let mut replies = Vec::new();
    for (round, (usage, byok)) in [(1.25, 0.5), (3.5, 0.0), (4.0, 0.75)]
        .into_iter()
        .enumerate()
    {
        replies.push(reply(403, json!({"error":"credits unavailable"})));
        if round == 1 {
            replies.push(reply(
                200,
                json!({"data":{"is_management_key":true, "usage_daily":usage}}),
            ));
            replies.push(reply(500, json!({"error":"workspace unavailable"})));
        } else {
            replies.push(reply(200, json!({"data":{"is_management_key":true}})));
            replies.push(reply(
                200,
                json!({"data":[{"usage_daily":usage, "byok_usage_daily":byok}]}),
            ));
        }
        if round == 0 {
            replies.push(activity_reply(1.5, 0.25, 1000, 200, 7));
        } else if round == 2 {
            replies.push(activity_reply(6.25, 0.75, 8000, 2000, 9));
        }
    }
    let source_keys = ["management-key-a", "management-key-a", "management-key-b"];
    let (outputs, observed) = probe_with_override_and_round_hook(
        &paths,
        "openrouter",
        &replies,
        source_keys.len(),
        None,
        |round| set_openrouter_api_key(source_keys[round]),
    );
    assert_eq!(outputs.len(), source_keys.len());
    for output in &outputs {
        assert_eq!(output["account"]["id"], "default");
    }
    let first = lines(&outputs[0]);
    assert_eq!(
        line_with_label(&first, "Today")["value"],
        "$1.25 · $0.5 BYOK"
    );
    assert_eq!(
        line_with_label(&first, "Yesterday")["value"],
        "$1.5 · $0.25 BYOK · 1.2K tokens"
    );
    assert_eq!(line_with_label(&first, "Requests")["value"], "7 (30d)");
    let repeated = lines(&outputs[1]);
    assert_eq!(line_with_label(&repeated, "Today")["value"], "$3.5");
    assert_eq!(
        line_with_label(&repeated, "Yesterday")["value"],
        "$1.5 · $0.25 BYOK · 1.2K tokens",
        "the same key reuses the cached activity payload"
    );
    let changed = lines(&outputs[2]);
    assert_eq!(
        line_with_label(&changed, "Today")["value"],
        "$4 · $0.75 BYOK"
    );
    assert_eq!(
        line_with_label(&changed, "Yesterday")["value"],
        "$6.25 · $0.75 BYOK · 10K tokens",
        "a changed source key must not receive the previous key's cached activity"
    );
    assert_eq!(line_with_label(&changed, "Requests")["value"], "9 (30d)");

    let credits_url = "https://openrouter.ai/api/v1/credits";
    let key_url = "https://openrouter.ai/api/v1/key";
    let workspace_url =
        "https://openrouter.ai/api/v1/keys?include_disabled=true&include_expired=true&offset=0";
    let activity_url = "https://openrouter.ai/api/v1/activity";
    let mut expected = Vec::new();
    for (round, key) in source_keys.iter().enumerate() {
        for url in [credits_url, key_url, workspace_url] {
            expected.push((url.to_owned(), (*key).to_owned()));
        }
        if round != 1 {
            expected.push((activity_url.to_owned(), (*key).to_owned()));
        }
    }
    assert_eq!(
        expected.len(),
        11,
        "activity is fetched once per source key"
    );
    assert_openrouter_request_sequence(&observed, &expected);
}

#[test]
fn openrouter_activity_shares_use_one_unrounded_basis_for_the_entire_window() {
    let Some(paths) =
        hermetic::enter("openrouter_activity_shares_use_one_unrounded_basis_for_the_entire_window")
    else {
        return;
    };
    let key = "management-activity-key";
    set_openrouter_api_key(key);
    let today = chrono::Utc::now().date_naive();
    let row = |age: i64, model: &str, usage: f64, tokens: u64| {
        json!({"date":(today - chrono::Duration::days(age)).to_string(),
            "model":model, "usage":usage, "prompt_tokens":tokens, "completion_tokens":0})
    };
    let check = |activity: Value| {
        let replies = [
            reply(403, json!({})),
            reply(200, json!({"data":{"is_management_key":true}})),
            reply(200, json!({"data":[]})),
            reply(200, json!({"data":activity})),
        ];
        let (outputs, observed) = probe(&paths, "openrouter", &replies, 1);
        assert_requests(
            &observed,
            &[
                "https://openrouter.ai/api/v1/credits",
                "https://openrouter.ai/api/v1/key",
                "https://openrouter.ai/api/v1/keys?include_disabled=true&include_expired=true&offset=0",
                "https://openrouter.ai/api/v1/activity",
            ],
            key,
            15000,
        );
        lines(&outputs[0])
    };
    let paid = check(json!([
        row(1, "paid", 0.00006, 10),
        row(1, "free", 0.0, 90),
        row(2, "small", 0.00002, 30),
    ]));
    assert_eq!(
        line_with_label(&paid, "Yesterday")["modelBreakdown"],
        json!([
            {"model":"paid", "tokens":10, "costUsd":0.0001, "percent":100.0},
            {"model":"free", "tokens":90, "percent":0.0}
        ])
    );
    assert_eq!(
        line_with_label(&paid, "Prior 30 Days")["modelBreakdown"],
        json!([
            {"model":"paid", "tokens":10, "costUsd":0.0001, "percent":75.0},
            {"model":"free", "tokens":90, "percent":0.0},
            {"model":"small", "tokens":30, "costUsd":0.0, "percent":25.0}
        ])
    );
    let free = check(json!([
        row(1, "first", 0.0, 30),
        row(1, "second", 0.0, 10),
        row(2, "second", 0.0, 50),
    ]));
    assert_eq!(
        line_with_label(&free, "Yesterday")["modelBreakdown"],
        json!([
            {"model":"first", "tokens":30, "percent":75.0},
            {"model":"second", "tokens":10, "percent":25.0}
        ])
    );
    assert_eq!(
        line_with_label(&free, "Prior 30 Days")["modelBreakdown"],
        json!([
            {"model":"second", "tokens":60, "percent":66.7},
            {"model":"first", "tokens":30, "percent":33.3}
        ])
    );
}

#[test]
fn openrouter_management_workspace_key_reads_are_bounded() {
    let Some(paths) = hermetic::enter("openrouter_management_workspace_key_reads_are_bounded")
    else {
        return;
    };
    set_openrouter_api_key("bounded-management-key");
    let mut replies = vec![
        reply(403, json!({"error":"credits unavailable"})),
        reply(200, json!({"data":{"is_management_key":true}})),
    ];
    for _ in 0..50 {
        let rows: Vec<Value> = (0..100)
            .map(|index| json!({"usage_daily":if index == 0 { 1.0 } else { 0.0 }}))
            .collect();
        replies.push(reply(200, json!({"data":rows})));
    }
    replies.push(reply(200, json!({"data":[]})));

    let (outputs, observed) = probe(&paths, "openrouter", &replies, 1);
    let output_lines = lines(&outputs[0]);
    assert_eq!(line_with_label(&output_lines, "Today")["value"], "$50");

    let key = "bounded-management-key";
    let mut expected = vec![
        (
            "https://openrouter.ai/api/v1/credits".to_owned(),
            key.to_owned(),
        ),
        (
            "https://openrouter.ai/api/v1/key".to_owned(),
            key.to_owned(),
        ),
    ];
    for page in 0..50 {
        expected.push((
            format!("https://openrouter.ai/api/v1/keys?include_disabled=true&include_expired=true&offset={}", page * 100),
            key.to_owned(),
        ));
    }
    expected.push((
        "https://openrouter.ai/api/v1/activity".to_owned(),
        key.to_owned(),
    ));
    assert_eq!(expected.len(), 53);
    assert_openrouter_request_sequence(&observed, &expected);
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
