use rquickjs::{Ctx, Function};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex},
};

#[derive(Clone, Default)]
pub struct SharedFixture {
    state: Arc<Mutex<Option<State>>>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Seed {
    files: Map<String, Value>,
    keychain: Map<String, Value>,
    env: Map<String, Value>,
    read_errors: Map<String, Value>,
    responses: HashMap<String, VecDeque<Value>>,
}

struct State {
    seed: Seed,
    events: Vec<Event>,
    subscriptions: Vec<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
enum EventKind {
    Request,
    Write,
    Log,
    Subscribe,
    ExternalFileWrite,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Event {
    instance_id: u64,
    kind: EventKind,
    value: Value,
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "camelCase")]
enum Command {
    FileExists { path: String },
    FileRead { path: String },
    FileSet { path: String, text: String },
    ExternalFileSet { path: String, text: String },
    EnvGet { name: String },
    KeychainGet { service: String },
    KeychainSet { service: String, text: String },
    KeychainDelete { service: String },
    ResponseShift { pool: String },
    Record { kind: EventKind, value: Value },
}

impl SharedFixture {
    pub fn is_initialized(&self) -> bool {
        self.state.lock().unwrap().is_some()
    }

    /// Seed external stores once; later context setup is not external configuration.
    pub fn initialize_from_setup(&self, ctx: &Ctx<'_>) -> Result<(), String> {
        let seed: String = ctx
            .eval(
                r#"
            JSON.stringify({
                files: __test_state.files || {},
                keychain: __test_state.keychain || {},
                env: __test_state.env || {},
                readErrors: __test_state.readErrors || {},
                responses: __test_state.responses || {}
            })
        "#,
            )
            .map_err(|error| format!("fixture configuration could not be read: {error}"))?;
        let mut state = self.state.lock().unwrap();
        if state.is_some() {
            return Err("fixture external stores are already initialized".into());
        }
        *state = Some(State {
            seed: serde_json::from_str(&seed)
                .map_err(|error| format!("invalid fixture configuration: {error}"))?,
            events: Vec::new(),
            subscriptions: Vec::new(),
        });
        Ok(())
    }

    /// Attach one context without reading or replacing any external store seed.
    pub fn attach(&self, ctx: &Ctx<'_>, instance_id: u64) -> Result<(), String> {
        if !self.is_initialized() {
            return Err("fixture external stores are not initialized".into());
        }
        let fixture = self.clone();
        let call = Function::new(ctx.clone(), move |text: String| -> String {
            let result = serde_json::from_str::<Command>(&text)
                .map_err(|error| format!("invalid fixture command: {error}"))
                .and_then(|command| fixture.execute(instance_id, command));
            match result {
                Ok(value) => json!({"ok":true,"value":value}).to_string(),
                Err(error) => json!({"ok":false,"error":error}).to_string(),
            }
        })
        .map_err(|error| format!("fixture callback could not be created: {error}"))?;
        ctx.globals()
            .set("__fixture_native_call", call)
            .map_err(|error| format!("fixture callback could not be installed: {error}"))
    }

    fn execute(&self, instance_id: u64, command: Command) -> Result<Value, String> {
        let mut guard = self.state.lock().unwrap();
        let state = guard.as_mut().ok_or("fixture storage is not initialized")?;
        match command {
            Command::FileExists { path } => Ok(json!(state.seed.files.contains_key(&path))),
            Command::FileRead { path } => {
                if state.seed.read_errors.get(&path).is_some_and(js_truthy) {
                    return Err(format!("read error: {path}"));
                }
                state
                    .seed
                    .files
                    .get(&path)
                    .cloned()
                    .ok_or_else(|| format!("file not found: {path}"))
            }
            Command::FileSet { path, text } => {
                state.seed.files.insert(path, json!(text));
                Ok(Value::Null)
            }
            Command::ExternalFileSet { path, text } => {
                state.events.push(Event {
                    instance_id,
                    kind: EventKind::ExternalFileWrite,
                    value: json!({"path":path,"text":text}),
                });
                state.seed.files.insert(path, json!(text));
                Ok(Value::Null)
            }
            Command::EnvGet { name } => {
                Ok(state.seed.env.get(&name).cloned().unwrap_or(Value::Null))
            }
            Command::KeychainGet { service } => Ok(state
                .seed
                .keychain
                .get(&service)
                .cloned()
                .unwrap_or(Value::Null)),
            Command::KeychainSet { service, text } => {
                state.seed.keychain.insert(service, json!(text));
                Ok(Value::Null)
            }
            Command::KeychainDelete { service } => {
                state.seed.keychain.remove(&service);
                Ok(Value::Null)
            }
            Command::ResponseShift { pool } => {
                let queue = state
                    .seed
                    .responses
                    .get_mut(&pool)
                    .ok_or_else(|| format!("fixture response pool does not exist: {pool}"))?;
                Ok(queue.pop_front().unwrap_or(Value::Null))
            }
            Command::Record { kind, value } => {
                match kind {
                    EventKind::Subscribe => {
                        let path = value
                            .as_str()
                            .filter(|path| !path.trim().is_empty())
                            .ok_or("subscription event requires a nonempty path")?;
                        if !state.subscriptions.iter().any(|existing| existing == path) {
                            state.subscriptions.push(path.into());
                        }
                    }
                    EventKind::Request if !value.is_object() => {
                        return Err("request event requires an object".into());
                    }
                    EventKind::Log if !value.is_string() => {
                        return Err("log event requires a string".into());
                    }
                    EventKind::ExternalFileWrite => {
                        return Err("external file writes require externalFileSet".into());
                    }
                    _ => {}
                }
                state.events.push(Event {
                    instance_id,
                    kind,
                    value,
                });
                Ok(Value::Null)
            }
        }
    }

    pub fn snapshot(&self) -> Result<Value, String> {
        let guard = self.state.lock().unwrap();
        let state = guard.as_ref().ok_or("fixture storage is not initialized")?;
        let values = |kind| {
            state
                .events
                .iter()
                .filter(|event| event.kind == kind)
                .map(|event| event.value.clone())
                .collect::<Vec<_>>()
        };
        Ok(json!({
            "files":state.seed.files,
            "keychain":state.seed.keychain,
            "responses":state.seed.responses,
            "requests":values(EventKind::Request),
            "writes":values(EventKind::Write),
            "logs":values(EventKind::Log),
            "subscriptions":state.subscriptions,
            "events":state.events,
        }))
    }

    /// Only external mock observations are refreshed; plugin globals remain isolated.
    pub fn prepare_assertion(&self, ctx: &Ctx<'_>) -> Result<(), String> {
        let snapshot = self.snapshot()?.to_string();
        ctx.globals()
            .set("__fixture_observation", snapshot)
            .map_err(|error| format!("fixture snapshot could not be installed: {error}"))?;
        ctx.eval::<(), _>(r#"
            (function () {
                var observation = JSON.parse(__fixture_observation);
                ["files", "keychain", "responses", "requests", "writes", "logs", "subscriptions"].forEach(function (key) {
                    __test_state[key] = observation[key];
                });
                delete globalThis.__fixture_observation;
            })();
        "#).map_err(|error| format!("fixture observation could not be prepared: {error}"))
    }
}

fn js_truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(value) => *value,
        Value::Number(value) => value.as_f64().is_some_and(|value| value != 0.0),
        Value::String(value) => !value.is_empty(),
        Value::Array(_) | Value::Object(_) => true,
    }
}

/// Shared fixture commands operate on mock external data, never on plugin state.
pub const BRIDGE: &str = r#"
    globalThis.__fixture_call = function (command) {
        var result = JSON.parse(__fixture_native_call(JSON.stringify(command)));
        if (!result.ok) throw new Error(result.error);
        return result.value;
    };
    globalThis.__fixture_external_write = function (path, text) {
        text = String(text);
        __test_state.files[path] = text;
        if (typeof __fixture_native_call === "function") {
            __fixture_call({op:"externalFileSet",path:path,text:text});
        }
    };
"#;
