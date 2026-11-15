use super::host_api::{FilesystemOperation, FilesystemPolicy};
use crate::claustrum;
use rquickjs::{Ctx, Exception, Function, Object};
use std::cell::RefCell;
use std::collections::HashSet;
use std::path::PathBuf;
use std::rc::Rc;

#[derive(Clone)]
struct Binding {
    token_file: PathBuf,
    connection_files: Vec<PathBuf>,
    credential_ids: HashSet<String>,
}

#[derive(Clone, Default)]
pub(super) struct DiscoverySnapshot {
    binding: Option<Binding>,
    failure: Option<String>,
}

impl DiscoverySnapshot {
    pub(super) fn failure(&self) -> Option<&str> {
        self.failure.as_deref()
    }
}

#[derive(Clone, Default)]
pub(super) struct ContextState {
    binding: Rc<RefCell<Option<Binding>>>,
    snapshot: Rc<RefCell<Option<DiscoverySnapshot>>>,
    selection: Rc<RefCell<Option<String>>>,
}

impl ContextState {
    pub(super) fn reset_round(&self) {
        self.clear_authority();
        *self.snapshot.borrow_mut() = None;
        *self.selection.borrow_mut() = None;
    }

    pub(super) fn clear_authority(&self) {
        *self.binding.borrow_mut() = None;
    }

    pub(super) fn snapshot(&self) -> Option<DiscoverySnapshot> {
        self.snapshot.borrow().clone()
    }

    pub(super) fn prepare_selected(
        &self,
        snapshot: &DiscoverySnapshot,
        selected_id: Option<&str>,
    ) -> Result<(), String> {
        self.clear_authority();
        let selected_id = selected_id.ok_or_else(|| {
            "Claustrum preparation requires its selected credential ID".to_string()
        })?;
        *self.selection.borrow_mut() = Some(selected_id.to_string());
        let bound = snapshot
            .binding
            .as_ref()
            .filter(|bound| bound.credential_ids.contains(selected_id))
            .ok_or_else(|| {
                "Claustrum selected credential was not discovered for this provider".to_string()
            })?;
        *self.binding.borrow_mut() = Some(Binding {
            token_file: bound.token_file.clone(),
            connection_files: bound.connection_files.clone(),
            credential_ids: HashSet::from([selected_id.to_string()]),
        });
        Ok(())
    }
}

fn subscribe(ctx: &Ctx<'_>, path: &std::path::Path) -> rquickjs::Result<()> {
    let probe: Object = ctx.globals().get("__openusage_ctx")?;
    let host: Object = probe.get("host")?;
    let fs: Object = host.get("fs")?;
    let function: Function = fs.get("subscribeFile")?;
    function.call((path.to_string_lossy().to_string(),))
}

fn failure(ctx: &Ctx<'_>, error: impl std::fmt::Display) -> rquickjs::Error {
    Exception::throw_message(ctx, &error.to_string())
}

pub(super) fn inject<'js>(
    ctx: &Ctx<'js>,
    host: &Object<'js>,
    plugin_id: &str,
    policy: FilesystemPolicy,
) -> rquickjs::Result<Option<ContextState>> {
    if !["claude", "codex", "openrouter"].contains(&plugin_id) {
        return Ok(None);
    }
    let bridge = Object::new(ctx.clone())?;
    let state = ContextState::default();
    let binding = Rc::clone(&state.binding);
    bridge.set(
        "discoverAccounts",
        Function::new(ctx.clone(), {
            let binding = Rc::clone(&binding);
            let snapshot = Rc::clone(&state.snapshot);
            let selection = Rc::clone(&state.selection);
            let plugin_id = plugin_id.to_owned();
            let policy = policy.clone();
            move |ctx: Ctx<'_>| -> rquickjs::Result<String> {
                *binding.borrow_mut() = None;
                let result = (|| -> rquickjs::Result<(String, Option<Binding>)> {
                    let token_file =
                        claustrum::token_path().map_err(|error| failure(&ctx, error))?;
                    subscribe(&ctx, &token_file)?;
                    let token_file = policy
                        .resolve(&token_file.to_string_lossy(), FilesystemOperation::Exists)
                        .map_err(|error| failure(&ctx, error))?;
                    match std::fs::symlink_metadata(&token_file) {
                        Ok(_) => {}
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                            return Ok(("[]".into(), None));
                        }
                        Err(_) => {
                            return Err(failure(
                                &ctx,
                                "Failed to inspect Claustrum enrollment file.",
                            ));
                        }
                    }
                    let connection_files = claustrum::connection_candidates()
                        .map_err(|error| failure(&ctx, error))?
                        .into_iter()
                        .map(|path| {
                            subscribe(&ctx, &path)?;
                            policy
                                .resolve(&path.to_string_lossy(), FilesystemOperation::Exists)
                                .map_err(|error| failure(&ctx, error))
                        })
                        .collect::<rquickjs::Result<Vec<_>>>()?;
                    let accounts = claustrum::discover(&plugin_id, &token_file, &connection_files)
                        .map_err(|error| failure(&ctx, error))?;
                    let serialized = serde_json::to_string(&accounts)
                        .map_err(|_| failure(&ctx, "Failed to encode Claustrum accounts."))?;
                    Ok((
                        serialized,
                        Some(Binding {
                            token_file,
                            connection_files,
                            credential_ids: accounts
                                .into_iter()
                                .map(|account| account.credential_id)
                                .collect(),
                        }),
                    ))
                })();
                match result {
                    Ok((serialized, mut current)) => {
                        if let Some(selected) = selection.borrow().as_deref()
                            && let Some(bound) = current.as_mut()
                        {
                            bound.credential_ids.retain(|id| id == selected);
                        }
                        *snapshot.borrow_mut() = Some(DiscoverySnapshot {
                            binding: current.clone(),
                            failure: None,
                        });
                        *binding.borrow_mut() = current;
                        Ok(serialized)
                    }
                    Err(error) => {
                        let message = if matches!(error, rquickjs::Error::Exception) {
                            super::runtime::extract_error_string(&ctx)
                        } else {
                            error.to_string()
                        };
                        *snapshot.borrow_mut() = Some(DiscoverySnapshot {
                            binding: None,
                            failure: Some(message.clone()),
                        });
                        Err(failure(&ctx, message))
                    }
                }
            }
        })?,
    )?;
    bridge.set(
        "getCredential",
        Function::new(ctx.clone(), {
            let binding = Rc::clone(&binding);
            let policy = policy.clone();
            move |ctx: Ctx<'_>, id: String| -> rquickjs::Result<String> {
                let binding = binding.borrow();
                let bound = authorized_binding(&ctx, &binding, &id)?;
                validate_paths(&ctx, &policy, bound)?;
                let credential = claustrum::get(&id, &bound.token_file, &bound.connection_files)
                    .map_err(|error| failure(&ctx, error))?;
                if credential.record_version > 9_007_199_254_740_991 {
                    return Err(failure(
                        &ctx,
                        "Claustrum record version exceeds JavaScript integer precision.",
                    ));
                }
                serde_json::to_string(&credential)
                    .map_err(|_| failure(&ctx, "Failed to encode Claustrum credential."))
            }
        })?,
    )?;
    bridge.set(
        "reportAuthFailure",
        Function::new(ctx.clone(), {
            move |ctx: Ctx<'_>, id: String, version: f64, status: u16| -> rquickjs::Result<()> {
                if !version.is_finite()
                    || version.fract() != 0.0
                    || !(1.0..=9_007_199_254_740_991.0).contains(&version)
                {
                    return Err(failure(&ctx, "Invalid Claustrum record version."));
                }
                let binding = binding.borrow();
                let bound = authorized_binding(&ctx, &binding, &id)?;
                validate_paths(&ctx, &policy, bound)?;
                claustrum::report_auth_failure(
                    &id,
                    version as u64,
                    status,
                    &bound.token_file,
                    &bound.connection_files,
                )
                .map_err(|error| failure(&ctx, error))
            }
        })?,
    )?;
    host.set("claustrum", bridge)?;
    Ok(Some(state))
}

fn authorized_binding<'a>(
    ctx: &Ctx<'_>,
    binding: &'a Option<Binding>,
    id: &str,
) -> rquickjs::Result<&'a Binding> {
    binding
        .as_ref()
        .filter(|bound| bound.credential_ids.contains(id))
        .ok_or_else(|| {
            failure(
                ctx,
                "Claustrum credential was not discovered for this provider.",
            )
        })
}

fn validate_paths(
    ctx: &Ctx<'_>,
    policy: &FilesystemPolicy,
    bound: &Binding,
) -> rquickjs::Result<()> {
    for path in std::iter::once(&bound.token_file).chain(&bound.connection_files) {
        policy
            .resolve(&path.to_string_lossy(), FilesystemOperation::Exists)
            .map_err(|error| failure(ctx, error))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_and_reports_are_denied_before_discovery() {
        let runtime = rquickjs::Runtime::new().unwrap();
        let context = rquickjs::Context::full(&runtime).unwrap();
        context.with(|ctx| {
            let host = Object::new(ctx.clone()).unwrap();
            inject(&ctx, &host, "claude", FilesystemPolicy::Unrestricted).unwrap();
            ctx.globals().set("testHost", host).unwrap();
            let errors: String = ctx.eval(r#"
                JSON.stringify([
                    function () { return testHost.claustrum.getCredential('oauth:anthropic'); },
                    function () { return testHost.claustrum.reportAuthFailure('oauth:anthropic', 7, 401); }
                ].map(function (operation) {
                    try { operation(); return 'unexpected success'; } catch (error) { return String(error); }
                }))
            "#).unwrap();
            let errors: Vec<String> = serde_json::from_str(&errors).unwrap();
            assert_eq!(errors.len(), 2);
            assert!(errors.iter().all(|error| error.contains("was not discovered for this provider")));
        });
    }

    #[test]
    fn sandbox_denies_an_enrollment_path_outside_its_root_before_reading_it() {
        let Some(paths) = crate::hermetic::enter(
            "plugin_engine::claustrum_host::tests::sandbox_denies_an_enrollment_path_outside_its_root_before_reading_it",
        ) else {
            return;
        };
        let runtime = rquickjs::Runtime::new().unwrap();
        let context = rquickjs::Context::full(&runtime).unwrap();
        context.with(|ctx| {
            let host = Object::new(ctx.clone()).unwrap();
            let fs = Object::new(ctx.clone()).unwrap();
            fs.set(
                "subscribeFile",
                Function::new(ctx.clone(), |_path: String| {}).unwrap(),
            )
            .unwrap();
            host.set("fs", fs).unwrap();
            inject(
                &ctx,
                &host,
                "claude",
                FilesystemPolicy::sandbox(&paths.root.join(".run")).unwrap(),
            )
            .unwrap();
            let probe = Object::new(ctx.clone()).unwrap();
            probe.set("host", host).unwrap();
            ctx.globals().set("__openusage_ctx", probe).unwrap();
            let error: String = ctx
                .eval(
                    r#"
                try { __openusage_ctx.host.claustrum.discoverAccounts(); 'unexpected success'; }
                catch (error) { String(error); }
            "#,
                )
                .unwrap();
            assert!(error.contains("sandbox denied path"), "{error}");
            assert!(!claustrum::token_path().unwrap().exists());
        });
    }
}
