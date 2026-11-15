#[path = "support/shared_fixture.rs"]
mod shared_fixture;

use rquickjs::{Context, Ctx, Runtime};
use serde_json::{Value, json};
use shared_fixture::{BRIDGE, SharedFixture};

fn local_context(ctx: &Ctx<'_>, state: Value) {
    ctx.eval::<(), _>(format!(
        "globalThis.__test_state = {state}; var privateCalls = 0;"
    ))
    .unwrap();
    ctx.eval::<(), _>(BRIDGE).unwrap();
}

fn initialize(ctx: &Ctx<'_>, fixture: &SharedFixture, id: u64, seed: Value) {
    local_context(ctx, seed);
    fixture.initialize_from_setup(ctx).unwrap();
    fixture.attach(ctx, id).unwrap();
}

fn attach(ctx: &Ctx<'_>, fixture: &SharedFixture, id: u64, local_state: Value) {
    local_context(ctx, local_state);
    fixture.attach(ctx, id).unwrap();
}

#[test]
fn independent_contexts_share_only_external_files_and_ordered_responses() {
    let fixture = SharedFixture::default();
    let runtime_a = Runtime::new().unwrap();
    let context_a = Context::full(&runtime_a).unwrap();
    let runtime_b = Runtime::new().unwrap();
    let context_b = Context::full(&runtime_b).unwrap();
    context_a.with(|ctx| {
        initialize(
            &ctx,
            &fixture,
            1,
            json!({
                "files":{"auth.json":"initial"},
                "responses":{"usage":[{"value":1},{"value":2}]}
            }),
        );
        let first: i32 = ctx
            .eval(
                r#"
            privateCalls++;
            __fixture_external_write("auth.json", "external replacement");
            var response = __fixture_call({op:"responseShift",pool:"usage"});
            __fixture_call({op:"record",kind:"request",value:{ordinal:response.value}});
            response.value;
        "#,
            )
            .unwrap();
        assert_eq!(first, 1);
    });
    context_b.with(|ctx| {
        attach(
            &ctx,
            &fixture,
            2,
            json!({
                "files":{"auth.json":"must not replace the shared file"},
                "responses":{"usage":[{"value":99}]}
            }),
        );
        let file: String = ctx
            .eval(r#"__fixture_call({op:"fileRead",path:"auth.json"})"#)
            .unwrap();
        assert_eq!(file, "external replacement");
        let second: i32 = ctx
            .eval(
                r#"
            var response = __fixture_call({op:"responseShift",pool:"usage"});
            __fixture_call({op:"record",kind:"request",value:{ordinal:response.value}});
            __fixture_call({op:"record",kind:"write",value:"auth.json"});
            __fixture_call({op:"fileSet",path:"auth.json",text:"saved credential"});
            response.value;
        "#,
            )
            .unwrap();
        assert_eq!(second, 2);
        assert_eq!(ctx.eval::<i32, _>("privateCalls").unwrap(), 0);
    });
    context_a.with(|ctx| {
        fixture.prepare_assertion(&ctx).unwrap();
        assert_eq!(
            ctx.eval::<String, _>("__test_state.files['auth.json']")
                .unwrap(),
            "saved credential"
        );
        assert_eq!(ctx.eval::<i32, _>("privateCalls").unwrap(), 1);
    });
    let snapshot = fixture.snapshot().unwrap();
    assert_eq!(snapshot["requests"], json!([{"ordinal":1},{"ordinal":2}]));
    assert_eq!(
        snapshot["writes"],
        json!(["auth.json"]),
        "external replacement is not a plugin save"
    );
    assert_eq!(snapshot["responses"]["usage"], json!([]));
    assert_eq!(snapshot["events"][0]["instanceId"], 1);
    assert_eq!(snapshot["events"][0]["kind"], "externalFileWrite");
    assert_eq!(snapshot["events"][2]["instanceId"], 2);
}

#[test]
fn subscription_set_preserves_first_order_but_events_keep_each_context() {
    let fixture = SharedFixture::default();
    for (id, paths) in [(1, ["first", "second"]), (2, ["second", "first"])] {
        let runtime = Runtime::new().unwrap();
        let context = Context::full(&runtime).unwrap();
        context.with(|ctx| {
            if id == 1 {
                initialize(&ctx, &fixture, id, json!({}));
            } else {
                attach(&ctx, &fixture, id, json!({}));
            }
            for path in paths {
                ctx.eval::<(), _>(format!(
                    "__fixture_call({{op:'record',kind:'subscribe',value:{}}});",
                    json!(path)
                ))
                .unwrap();
            }
        });
    }
    let snapshot = fixture.snapshot().unwrap();
    assert_eq!(snapshot["subscriptions"], json!(["first", "second"]));
    let events = snapshot["events"].as_array().unwrap();
    assert_eq!(events.len(), 4);
    assert_eq!(
        events
            .iter()
            .map(|event| event["instanceId"].as_u64().unwrap())
            .collect::<Vec<_>>(),
        vec![1, 1, 2, 2]
    );
}

#[test]
fn external_read_failures_and_heterogeneous_write_events_remain_observable() {
    let fixture = SharedFixture::default();
    let runtime = Runtime::new().unwrap();
    let context = Context::full(&runtime).unwrap();
    context.with(|ctx| {
        initialize(
            &ctx,
            &fixture,
            1,
            json!({
                "files":{"unreadable":"data"}, "readErrors":{"unreadable":true},
                "keychain":{"service":"old credential"}
            }),
        );
        let error: String = ctx
            .eval(
                r#"
            try { __fixture_call({op:'fileRead',path:'unreadable'}); }
            catch(error) { error.message; }
        "#,
            )
            .unwrap();
        assert_eq!(error, "read error: unreadable");
        ctx.eval::<(), _>(
            r#"
            __fixture_call({op:'record',kind:'write',value:'auth.json'});
            __fixture_call({op:'record',kind:'write',value:{kind:'keychain',service:'service'}});
            __fixture_call({op:'keychainSet',service:'service',text:'new credential'});
        "#,
        )
        .unwrap();
    });
    let snapshot = fixture.snapshot().unwrap();
    assert_eq!(
        snapshot["writes"],
        json!(["auth.json",{"kind":"keychain","service":"service"}])
    );
    assert_eq!(snapshot["keychain"]["service"], "new credential");
}

#[test]
fn attach_requires_explicit_external_store_initialization() {
    let fixture = SharedFixture::default();
    let runtime = Runtime::new().unwrap();
    let context = Context::full(&runtime).unwrap();
    context.with(|ctx| {
        local_context(&ctx, json!({"files":{"auth.json":"seed"}}));
        assert!(
            fixture
                .attach(&ctx, 1)
                .unwrap_err()
                .contains("not initialized")
        );
        assert!(!fixture.is_initialized());
        fixture.initialize_from_setup(&ctx).unwrap();
        fixture.attach(&ctx, 1).unwrap();
        assert_eq!(
            ctx.eval::<String, _>("__fixture_call({op:'fileRead',path:'auth.json'})")
                .unwrap(),
            "seed"
        );
    });
}

#[test]
fn second_initialization_cannot_replace_mutated_external_state() {
    let fixture = SharedFixture::default();
    let runtime = Runtime::new().unwrap();
    let first = Context::full(&runtime).unwrap();
    first.with(|ctx| {
        initialize(
            &ctx,
            &fixture,
            1,
            json!({"files":{"auth.json":"initial"},"responses":{"usage":[1,2]}}),
        );
        ctx.eval::<(), _>(
            "__fixture_call({op:'fileSet',path:'auth.json',text:'saved'}); \
             if (__fixture_call({op:'responseShift',pool:'usage'}) !== 1) throw 'wrong first reply';",
        )
        .unwrap();
    });
    let second = Context::full(&runtime).unwrap();
    second.with(|ctx| {
        local_context(
            &ctx,
            json!({"files":{"auth.json":"replacement"},"responses":{"usage":[99]}}),
        );
        assert!(
            fixture
                .initialize_from_setup(&ctx)
                .unwrap_err()
                .contains("already initialized")
        );
        fixture.attach(&ctx, 2).unwrap();
        assert_eq!(
            ctx.eval::<String, _>("__fixture_call({op:'fileRead',path:'auth.json'})")
                .unwrap(),
            "saved"
        );
        assert_eq!(
            ctx.eval::<i32, _>("__fixture_call({op:'responseShift',pool:'usage'})")
                .unwrap(),
            2
        );
    });
}
