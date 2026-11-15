use openusage_cli::plugin_engine::script_patch::transform_plugin_script;
use rquickjs::{Context, Runtime};
use serde_json::{Value, json};

fn run(source: &str, declaration: &str, assertion: &str) -> Value {
    let transformed = transform_plugin_script("fixture", source, Some(declaration)).unwrap();
    let runtime = Runtime::new().unwrap();
    let context = Context::full(&runtime).unwrap();
    context.with(|ctx| {
        ctx.eval::<(), _>(transformed.script.as_str()).unwrap();
        ctx.eval::<(), _>(declaration).unwrap();
        let value: String = ctx.eval(format!("JSON.stringify(({assertion}))")).unwrap();
        serde_json::from_str(&value).unwrap()
    })
}

#[test]
fn inline_function_uses_target_lexical_state_this_arguments_and_recursion() {
    let source = r#"
        (function () {
            var privateValue = 40;
            function helper(value) { throw new Error('old implementation'); }
            globalThis.probe = function () { return helper.call({offset: 2}, 2); };
        })();
    "#;
    let declaration = r#"
        globalThis.__openusage_ast_patch = {functions: [{
            target: 'helper', mode: 'inline', with: function (value) {
                if (value > 0) return helper.call(this, value - 1) + 1;
                helper.calls = (helper.calls || 0) + 1;
                return privateValue + this.offset + arguments.length + helper.calls;
            }
        }]};
    "#;
    assert_eq!(
        run(
            source,
            declaration,
            "[probe(), probe(), typeof helper, typeof privateValue, typeof __openusage_original_helper]"
        ),
        json!([46, 47, "undefined", "undefined", "undefined"])
    );
}

#[test]
fn expression_rules_change_only_the_named_function_own_scope() {
    let source = r#"
        Date.now = function () { return 10; };
        globalThis.ctx = {host: {time: {monotonicMs: function () { return 20; }}}};
        function other() { return Date.now(); }
        function probe() {
            var own = Date.now();
            function nested() { return Date.now(); }
            var arrow = () => Date.now();
            var object = {method() { return Date.now(); }};
            return [own, nested(), arrow(), object.method(), other()];
        }
    "#;
    let declaration = r#"
        globalThis.__openusage_ast_patch = {expressions: [{
            target: 'probe', match: 'Date.now()', with: 'ctx.host.time.monotonicMs()', count: 1
        }]};
    "#;
    assert_eq!(
        run(source, declaration, "probe()"),
        json!([20, 10, 10, 10, 10])
    );
}

#[test]
fn expression_rules_match_pristine_input_without_rewriting_inserted_expressions() {
    let declaration = r#"
        globalThis.__openusage_ast_patch = {expressions: [
            {target: 'probe', match: 'one()', with: 'two()', count: 1},
            {target: 'probe', match: 'two()', with: '3', count: 1}
        ]};
    "#;
    assert_eq!(
        run(
            "function one() {return 1;} function two() {return 2;} function probe() {return [one(), two()];}",
            declaration,
            "probe()"
        ),
        json!([2, 3])
    );
}

#[test]
fn expression_count_or_overlapping_targets_fail_before_execution() {
    let source = "function probe() { return outer(inner()); }";
    for rules in [
        "[{target:'probe', match:'inner()', with:'1', count:2}]",
        "[{target:'missing', match:'inner()', with:'1', count:1}]",
        "[{target:'probe', match:'outer(inner())', with:'1', count:1}, \
          {target:'probe', match:'inner()', with:'2', count:1}]",
        "[{target:'probe', match:'inner()', with:'1', count:1}, \
          {target:'probe', match:'inner()', with:'2', count:1}]",
    ] {
        let declaration = format!("globalThis.__openusage_ast_patch = {{expressions:{rules}}};");
        assert!(transform_plugin_script("fixture", source, Some(&declaration)).is_err());
    }
}

#[test]
fn inline_declaration_rejects_nonordinary_function_forms() {
    for implementation in [
        "function named() {}",
        "async function () {}",
        "function* () {}",
        "() => 1",
        "'globalCallback'",
    ] {
        let declaration = format!(
            "globalThis.__openusage_ast_patch = {{functions:[{{target:'probe',mode:'inline',with:{implementation}}}]}};"
        );
        assert!(
            transform_plugin_script("fixture", "function probe() {}", Some(&declaration)).is_err()
        );
    }
}

#[test]
fn ambiguous_function_targets_fail_instead_of_replacing_an_arbitrary_scope() {
    let source =
        "(function(){function probe(){return 1;}})(); (function(){function probe(){return 2;}})();";
    let declaration = "globalThis.__openusage_ast_patch = {functions:[{target:'probe',mode:'inline',with:function(){return 3;}}]};";
    let error = transform_plugin_script("fixture", source, Some(declaration)).unwrap_err();
    assert!(error.contains("ambiguous"), "{error}");
}
