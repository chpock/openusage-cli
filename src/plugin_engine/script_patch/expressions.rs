use swc_core::common::{EqIgnoreSpan, SourceMap, sync::Lrc};
use swc_core::ecma::ast::{ArrowExpr, Expr, FnDecl, Function, Lit, ObjectLit, Script};
use swc_core::ecma::visit::{Visit, VisitMut, VisitMutWith, VisitWith};

use super::{get_object_property_expr, get_object_property_string, parse_script};

#[derive(Debug, Clone)]
pub(super) struct ExpressionPatchSpec {
    pub target: String,
    from: Box<Expr>,
    to: Box<Expr>,
    count: usize,
}

pub(super) fn parse_specs(
    cm: &Lrc<SourceMap>,
    manifest: &ObjectLit,
) -> Result<Vec<ExpressionPatchSpec>, String> {
    let Some(value) = get_object_property_expr(manifest, "expressions") else {
        return Ok(Vec::new());
    };
    let Expr::Array(array) = value else {
        return Err("__openusage_ast_patch.expressions must be an array".into());
    };
    let mut specs = Vec::new();
    for (index, element) in array.elems.iter().enumerate() {
        let object = match element {
            Some(element) if element.spread.is_none() => match element.expr.as_ref() {
                Expr::Object(object) => object,
                _ => return Err(format!("expressions[{index}] must be an object")),
            },
            _ => return Err(format!("expressions[{index}] must be an object")),
        };
        let string = |key| {
            get_object_property_string(object, key)
                .filter(|value| !value.trim().is_empty())
                .ok_or_else(|| format!("expressions[{index}].{key} must be a nonempty string"))
        };
        let target = string("target")?;
        let from = parse_expression(cm, &string("match")?)?;
        let to = parse_expression(cm, &string("with")?)?;
        let count = match get_object_property_expr(object, "count") {
            Some(Expr::Lit(Lit::Num(number)))
                if number.value >= 1.0
                    && number.value <= u32::MAX as f64
                    && number.value.fract() == 0.0 =>
            {
                number.value as usize
            }
            _ => {
                return Err(format!(
                    "expressions[{index}].count must be a positive integer literal"
                ));
            }
        };
        specs.push(ExpressionPatchSpec {
            target,
            from,
            to,
            count,
        });
    }
    Ok(specs)
}

fn parse_expression(cm: &Lrc<SourceMap>, source: &str) -> Result<Box<Expr>, String> {
    let parsed = parse_script(cm, "patch-expression.js", &format!("({source});"))?;
    if let [swc_core::ecma::ast::Stmt::Expr(statement)] = parsed.body.as_slice()
        && let Expr::Paren(expression) = statement.expr.as_ref()
    {
        return Ok(expression.expr.clone());
    }
    Err("AST expression patch must contain exactly one expression".into())
}

pub(super) fn apply(
    script: &mut Script,
    specs: &[ExpressionPatchSpec],
) -> Result<Vec<String>, String> {
    let mut patcher = TargetPatcher {
        specs,
        targets_found: vec![0; specs.len()],
        error: None,
    };
    script.visit_mut_with(&mut patcher);
    if let Some(error) = patcher.error {
        return Err(error);
    }
    for (spec, count) in specs.iter().zip(patcher.targets_found) {
        match count {
            1 => {}
            0 => return Err(format!("AST expression target not found: {}", spec.target)),
            _ => return Err(format!("ambiguous AST expression target: {}", spec.target)),
        }
    }
    let mut targets = Vec::new();
    for spec in specs {
        if !targets.contains(&spec.target) {
            targets.push(spec.target.clone());
        }
    }
    Ok(targets)
}

struct TargetPatcher<'a> {
    specs: &'a [ExpressionPatchSpec],
    targets_found: Vec<usize>,
    error: Option<String>,
}

impl VisitMut for TargetPatcher<'_> {
    fn visit_mut_fn_decl(&mut self, declaration: &mut FnDecl) {
        if self.error.is_some() {
            return;
        }
        declaration.visit_mut_children_with(self);
        let mut rules = Vec::new();
        for (index, spec) in self.specs.iter().enumerate() {
            if spec.target == declaration.ident.sym.as_ref() {
                self.targets_found[index] += 1;
                rules.push(spec);
            }
        }
        if rules.is_empty() {
            return;
        }
        let Some(body) = declaration.function.body.as_mut() else {
            self.error = Some(format!(
                "AST expression target has no body: {}",
                declaration.ident.sym
            ));
            return;
        };
        let mut counter = MatchCounter {
            counts: vec![0; rules.len()],
            rules: &rules,
            matched_ancestor: false,
            overlap: false,
        };
        body.visit_with(&mut counter);
        if counter.overlap {
            self.error = Some(format!(
                "overlapping AST expression patches in {}",
                declaration.ident.sym
            ));
            return;
        }
        for (rule, actual) in rules.iter().zip(counter.counts) {
            if actual != rule.count {
                self.error = Some(format!(
                    "AST expression patch in {} expected {} match(es), found {}",
                    rule.target, rule.count, actual
                ));
                return;
            }
        }
        body.visit_mut_with(&mut Replacer { rules: &rules });
    }
}

struct MatchCounter<'a> {
    rules: &'a [&'a ExpressionPatchSpec],
    counts: Vec<usize>,
    matched_ancestor: bool,
    overlap: bool,
}

impl Visit for MatchCounter<'_> {
    fn visit_expr(&mut self, expression: &Expr) {
        let previous = self.matched_ancestor;
        let mut matches = 0;
        for (index, rule) in self.rules.iter().enumerate() {
            if rule.from.as_ref().eq_ignore_span(expression) {
                self.counts[index] += 1;
                matches += 1;
            }
        }
        self.overlap |= matches > 1 || (matches > 0 && previous);
        self.matched_ancestor |= matches > 0;
        expression.visit_children_with(self);
        self.matched_ancestor = previous;
    }

    fn visit_function(&mut self, _: &Function) {}
    fn visit_arrow_expr(&mut self, _: &ArrowExpr) {}
}

struct Replacer<'a> {
    rules: &'a [&'a ExpressionPatchSpec],
}

impl VisitMut for Replacer<'_> {
    fn visit_mut_expr(&mut self, expression: &mut Expr) {
        if let Some(rule) = self
            .rules
            .iter()
            .find(|rule| rule.from.as_ref().eq_ignore_span(expression))
        {
            *expression = *rule.to.clone();
        } else {
            expression.visit_mut_children_with(self);
        }
    }

    fn visit_mut_function(&mut self, _: &mut Function) {}
    fn visit_mut_arrow_expr(&mut self, _: &mut ArrowExpr) {}
}
