#[cfg(unix)]
#[path = "support/claustrum_peer.rs"]
mod claustrum_peer;
#[path = "support/hermetic.rs"]
mod hermetic;

use hermetic::HermeticPaths;
use openusage_cli::{
    daemon::{CachedPluginSnapshot, DaemonState},
    plugin_engine::{
        executor::{PluginExecutor, PluginExecutorConfig, SandboxExecutorOptions},
        manifest,
        runtime::MetricLine,
    },
};
use rquickjs::Function;
use serde_json::json;
use std::{
    collections::{HashMap, VecDeque},
    fs,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicI64, AtomicUsize, Ordering},
        mpsc,
    },
    thread,
    time::Duration,
};

const START_MS: i64 = 1_893_456_000_000;
const OPENCODE: &str = "opencode-access";
const PI: &str = "pi-access";

#[derive(Clone, Debug)]
struct Response {
    status: u16,
    body: String,
    headers: Vec<(String, String)>,
    truncated: bool,
    advance_elapsed_ms: Option<(Arc<AtomicI64>, i64)>,
}

impl Response {
    fn usage(session: u32, weekly: u32) -> Self {
        Self {
            status: 200,
            body: json!({
                "five_hour": {"utilization": session, "resets_at": "2030-01-02T00:00:00Z"},
                "seven_day": {"utilization": weekly, "resets_at": "2030-01-08T00:00:00Z"}
            })
            .to_string(),
            headers: Vec::new(),
            truncated: false,
            advance_elapsed_ms: None,
        }
    }

    fn profile() -> Self {
        Self {
            status: 200,
            body: json!({"organization":{"organization_type":"claude_pro"}}).to_string(),
            headers: Vec::new(),
            truncated: false,
            advance_elapsed_ms: None,
        }
    }

    fn limited(retry_after: Option<u32>) -> Self {
        Self {
            status: 429,
            body: json!({"error":{"type":"rate_limit_error","message":"Fixture rate limit"}})
                .to_string(),
            headers: retry_after
                .map(|seconds| vec![("Retry-After".into(), seconds.to_string())])
                .unwrap_or_default(),
            truncated: false,
            advance_elapsed_ms: None,
        }
    }

    fn renewed(access: &str, refresh: &str) -> Self {
        Self {
            status: 200,
            body: json!({"access_token":access,"refresh_token":refresh,"expires_in":3600})
                .to_string(),
            headers: Vec::new(),
            truncated: false,
            advance_elapsed_ms: None,
        }
    }
}

#[derive(Default, Debug)]
struct Traffic {
    responses: HashMap<(String, String), VecDeque<Response>>,
    requests: Vec<(String, String)>,
    unexpected: Vec<(String, String)>,
    refreshes: Vec<serde_json::Value>,
}

struct Replay {
    base_url: String,
    traffic: Arc<Mutex<Traffic>>,
    stop: mpsc::Sender<()>,
    task: Option<thread::JoinHandle<()>>,
}

impl Replay {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let traffic = Arc::new(Mutex::new(Traffic::default()));
        let observed = traffic.clone();
        let (stop, stop_rx) = mpsc::channel();
        let task = thread::spawn(move || {
            while stop_rx.try_recv().is_err() {
                match listener.accept() {
                    Ok((stream, _)) => serve(stream, &observed),
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(1));
                    }
                    Err(error) => panic!("fixture accept failed: {error}"),
                }
            }
        });
        Self {
            base_url: format!("http://{address}"),
            traffic,
            stop,
            task: Some(task),
        }
    }

    fn queue(&self, token: &str, path: &str, response: Response) {
        self.traffic
            .lock()
            .unwrap()
            .responses
            .entry((token.into(), path.into()))
            .or_default()
            .push_back(response);
    }

    fn initial(&self, token: &str, session: u32, weekly: u32) {
        self.queue(token, "/api/oauth/usage", Response::usage(session, weekly));
        self.queue(
            token,
            "/api/oauth/usage?cedar_ember=1&skip_spend=1",
            Response::limited(None),
        );
        self.queue(token, "/api/oauth/profile", Response::profile());
    }

    fn counts(&self, token: &str) -> [usize; 3] {
        let traffic = self.traffic.lock().unwrap();
        [
            "/api/oauth/usage",
            "/api/oauth/usage?cedar_ember=1&skip_spend=1",
            "/api/oauth/profile",
        ]
        .map(|path| {
            traffic
                .requests
                .iter()
                .filter(|(seen_token, seen_path)| seen_token == token && seen_path == path)
                .count()
        })
    }

    fn assert_complete(&self) {
        let traffic = self.traffic.lock().unwrap();
        assert!(traffic.unexpected.is_empty(), "{traffic:?}");
        assert!(
            traffic.responses.values().all(VecDeque::is_empty),
            "unconsumed replay responses: {traffic:?}"
        );
    }
}

impl Drop for Replay {
    fn drop(&mut self) {
        let _ = self.stop.send(());
        self.task.take().unwrap().join().unwrap();
    }
}

fn serve(mut stream: TcpStream, traffic: &Arc<Mutex<Traffic>>) {
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut bytes = Vec::new();
    let mut buffer = [0u8; 2048];
    let header_end = loop {
        let size = stream.read(&mut buffer).unwrap();
        assert_ne!(size, 0, "request ended before headers");
        bytes.extend_from_slice(&buffer[..size]);
        if let Some(position) = bytes.windows(4).position(|part| part == b"\r\n\r\n") {
            break position + 4;
        }
        assert!(bytes.len() < 64 * 1024, "fixture headers too large");
    };
    let headers = String::from_utf8(bytes[..header_end].to_vec()).unwrap();
    let mut lines = headers.lines();
    let first = lines.next().unwrap();
    let mut words = first.split_whitespace();
    let method = words.next().unwrap();
    assert!(matches!(method, "GET" | "POST"));
    let path = words.next().unwrap().to_string();
    let headers: Vec<_> = lines.filter_map(|line| line.split_once(':')).collect();
    let content_length = headers
        .iter()
        .find_map(|(name, value)| {
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().unwrap())
        })
        .unwrap_or(0);
    while bytes.len() - header_end < content_length {
        let size = stream.read(&mut buffer).unwrap();
        assert_ne!(size, 0, "request body ended early");
        bytes.extend_from_slice(&buffer[..size]);
    }
    let refresh = (method == "POST").then(|| {
        assert_eq!(path, "/v1/oauth/token");
        serde_json::from_slice::<serde_json::Value>(&bytes[header_end..header_end + content_length])
            .unwrap()
    });
    let token = if let Some(refresh) = &refresh {
        refresh["refresh_token"]
            .as_str()
            .unwrap()
            .strip_suffix("-refresh")
            .unwrap()
            .to_string()
    } else {
        headers
            .iter()
            .find_map(|(name, value)| {
                name.eq_ignore_ascii_case("authorization")
                    .then(|| value.trim().strip_prefix("Bearer ").unwrap().to_string())
            })
            .expect("fixture request must authenticate")
    };
    let response = {
        let mut traffic = traffic.lock().unwrap();
        if let Some(refresh) = refresh {
            traffic.refreshes.push(refresh);
        }
        let key = (token, path);
        traffic.requests.push(key.clone());
        match traffic
            .responses
            .get_mut(&key)
            .and_then(VecDeque::pop_front)
        {
            Some(response) => response,
            None => {
                traffic.unexpected.push(key);
                Response {
                    status: 500,
                    body: "{}".into(),
                    headers: Vec::new(),
                    truncated: false,
                    advance_elapsed_ms: None,
                }
            }
        }
    };
    if let Some((clock, delta_ms)) = &response.advance_elapsed_ms {
        clock.fetch_add(*delta_ms, Ordering::SeqCst);
    }
    let mut head = format!(
        "HTTP/1.1 {} Fixture\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        response.status,
        response.body.len() + usize::from(response.truncated)
    );
    for (name, value) in response.headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).unwrap();
    stream.write_all(response.body.as_bytes()).unwrap();
}

struct Fixture {
    paths: HermeticPaths,
    daemon: Arc<DaemonState>,
    executor: PluginExecutor,
    clock: Arc<AtomicI64>,
    elapsed_clock: Arc<AtomicI64>,
    initializations: Arc<AtomicUsize>,
    runtime: tokio::runtime::Runtime,
}

impl Fixture {
    fn new(paths: HermeticPaths, replay: &Replay) -> Self {
        Self::with_sources(paths, replay, "default: [opencode, pi]")
    }

    fn with_sources(paths: HermeticPaths, replay: &Replay, sources: &str) -> Self {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let plugin = manifest::load_plugins_from_dir(&root.join("vendor/crossusage/plugins"))
            .into_iter()
            .find(|plugin| plugin.manifest.id == "claude")
            .unwrap();
        fs::copy(
            root.join("plugin-overrides/claude.js"),
            paths.overrides.join("claude.js"),
        )
        .unwrap();
        for (relative, token) in [
            (".local/share/opencode/auth.json", OPENCODE),
            (".pi/agent/auth.json", PI),
        ] {
            let path = paths.root.join(relative);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(
                path,
                json!({"anthropic":{
                    "type":"oauth","access":token,"refresh":format!("{token}-refresh"),
                    "expires":4_102_444_800_000_i64
                }})
                .to_string(),
            )
            .unwrap();
        }
        let clock = Arc::new(AtomicI64::new(START_MS));
        let elapsed_clock = Arc::new(AtomicI64::new(START_MS));
        let initializations = Arc::new(AtomicUsize::new(0));
        let setup = format!(
            r#";(function () {{
                const ctx = globalThis.__openusage_ctx;
                const originalEnv = ctx.host.env.get;
                ctx.host.env.get = function (key) {{
                    return key === "CLAUDE_CODE_CUSTOM_OAUTH_URL" ? {url} : originalEnv(key);
                }};
                Date.now = function () {{ return __fixture_now_ms(); }};
                ctx.host.time.monotonicMs = function () {{ return __fixture_elapsed_ms(); }};
            }})();"#,
            url = json!(replay.base_url),
        );
        let js_clock = Arc::clone(&clock);
        let js_elapsed_clock = Arc::clone(&elapsed_clock);
        let native_clock = Arc::clone(&clock);
        let initialization_count = Arc::clone(&initializations);
        let sandbox = SandboxExecutorOptions::new(&paths.root)
            .with_before_plugin(Arc::new(move |ctx| {
                initialization_count.fetch_add(1, Ordering::SeqCst);
                let clock = Arc::clone(&js_clock);
                let now = Function::new(ctx.clone(), move || clock.load(Ordering::SeqCst))
                    .map_err(|error| error.to_string())?;
                ctx.globals()
                    .set("__fixture_now_ms", now)
                    .map_err(|error| error.to_string())?;
                let clock = Arc::clone(&js_elapsed_clock);
                let elapsed = Function::new(ctx.clone(), move || clock.load(Ordering::SeqCst))
                    .map_err(|error| error.to_string())?;
                ctx.globals()
                    .set("__fixture_elapsed_ms", elapsed)
                    .map_err(|error| error.to_string())?;
                ctx.eval::<(), _>(setup.as_str())
                    .map_err(|error| error.to_string())
            }))
            .with_now_ms(Arc::new(move || native_clock.load(Ordering::SeqCst)));
        let executor = PluginExecutor::spawn(
            PluginExecutorConfig::new(&paths.app_data, "test")
                .with_plugin_overrides_dir(Some(paths.overrides.clone()))
                .with_sandbox(sandbox),
        )
        .expect("sandboxed persistent executor");
        let daemon = Arc::new(
            DaemonState::new(vec![plugin], executor.clone(), None)
                .with_enabled_auth_sources(serde_yaml::from_str(sources).unwrap()),
        );
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        Self {
            paths,
            daemon,
            executor,
            clock,
            elapsed_clock,
            initializations,
            runtime,
        }
    }

    fn refresh(&self, offset_ms: i64) -> Vec<CachedPluginSnapshot> {
        self.refresh_with_clocks(offset_ms, offset_ms)
    }

    fn set_clocks(&self, wall_offset_ms: i64, elapsed_offset_ms: i64) {
        self.clock
            .store(START_MS + wall_offset_ms, Ordering::SeqCst);
        self.elapsed_clock
            .store(START_MS + elapsed_offset_ms, Ordering::SeqCst);
    }

    fn refresh_with_clocks(
        &self,
        wall_offset_ms: i64,
        elapsed_offset_ms: i64,
    ) -> Vec<CachedPluginSnapshot> {
        self.set_clocks(wall_offset_ms, elapsed_offset_ms);
        self.runtime
            .block_on(self.daemon.refresh(None))
            .expect("daemon refresh")
    }
}

fn account<'a>(result: &'a [CachedPluginSnapshot], id: &str) -> &'a CachedPluginSnapshot {
    assert_eq!(result.len(), 2, "{result:?}");
    result
        .iter()
        .find(|output| output.account.id == id)
        .unwrap_or_else(|| panic!("missing {id}: {result:?}"))
}

fn assert_limits(output: &CachedPluginSnapshot, session: f64, weekly: f64) {
    for (label, expected) in [("Session", session), ("Weekly", weekly)] {
        assert!(
            output.lines.iter().any(|line| matches!(line,
                MetricLine::Progress {label: actual, used, limit, ..}
                    if actual == label && *used == expected && *limit == 100.0
            )),
            "missing {label}={expected}: lines={:?}, warning={:?}",
            output.lines,
            output.warning
        );
    }
}

fn assert_warning(output: &CachedPluginSnapshot, limited: bool) {
    assert_eq!(output.warning.is_some(), limited, "{output:?}");
    for label in ["Status", "Note"] {
        assert_eq!(
            output.lines.iter().any(|line| match line {
                MetricLine::Badge { label: actual, .. }
                | MetricLine::Text { label: actual, .. } => {
                    actual == label
                }
                _ => false,
            }),
            limited,
            "{output:?}"
        );
    }
}

#[test]
fn claude_replay_uses_real_http_bridge_and_hermetic_auth() {
    let Some(paths) = hermetic::enter("claude_replay_uses_real_http_bridge_and_hermetic_auth")
    else {
        return;
    };
    let replay = Replay::start();
    replay.initial(OPENCODE, 11, 22);
    replay.initial(PI, 33, 44);
    let fixture = Fixture::new(paths, &replay);
    let result = fixture.refresh(0);
    assert_limits(account(&result, "opencode-0"), 11.0, 22.0);
    assert_limits(account(&result, "pi-0"), 33.0, 44.0);
    assert_warning(account(&result, "opencode-0"), false);
    assert_warning(account(&result, "pi-0"), false);
    assert_eq!(replay.counts(OPENCODE), [1, 1, 1]);
    assert_eq!(replay.counts(PI), [1, 1, 1]);
    replay.assert_complete();
}

#[test]
fn claude_reuses_cached_limits_and_backoff_for_each_account() {
    let Some(paths) = hermetic::enter("claude_reuses_cached_limits_and_backoff_for_each_account")
    else {
        return;
    };
    let replay = Replay::start();
    replay.initial(OPENCODE, 11, 22);
    replay.initial(PI, 33, 44);
    replay.queue(OPENCODE, "/api/oauth/usage", Response::limited(Some(20)));
    replay.queue(OPENCODE, "/api/oauth/usage", Response::usage(77, 88));
    replay.queue(PI, "/api/oauth/usage", Response::usage(55, 66));
    let fixture = Fixture::new(paths, &replay);

    let initial = fixture.refresh(0);
    assert_limits(account(&initial, "opencode-0"), 11.0, 22.0);
    assert_limits(account(&initial, "pi-0"), 33.0, 44.0);
    assert_eq!(replay.counts(OPENCODE), [1, 1, 1]);
    assert_eq!(replay.counts(PI), [1, 1, 1]);

    let limited = fixture.refresh(300_000);
    assert_warning(account(&limited, "opencode-0"), true);
    assert_limits(account(&limited, "opencode-0"), 11.0, 22.0);
    assert_limits(account(&limited, "pi-0"), 55.0, 66.0);
    assert_warning(account(&limited, "pi-0"), false);
    assert_eq!(replay.counts(OPENCODE), [2, 1, 1]);
    assert_eq!(replay.counts(PI), [2, 1, 1]);

    let waiting = fixture.refresh(305_000);
    assert_limits(account(&waiting, "opencode-0"), 11.0, 22.0);
    assert_warning(account(&waiting, "opencode-0"), true);
    assert_limits(account(&waiting, "pi-0"), 55.0, 66.0);
    assert_eq!(replay.counts(OPENCODE), [2, 1, 1]);
    assert_eq!(replay.counts(PI), [2, 1, 1]);

    let recovered = fixture.refresh(321_000);
    assert_limits(account(&recovered, "opencode-0"), 77.0, 88.0);
    assert_warning(account(&recovered, "opencode-0"), false);
    assert_limits(account(&recovered, "pi-0"), 55.0, 66.0);
    assert_warning(account(&recovered, "pi-0"), false);
    assert_eq!(replay.counts(OPENCODE), [3, 1, 1]);
    assert_eq!(replay.counts(PI), [2, 1, 1]);
    assert_eq!(fixture.initializations.load(Ordering::SeqCst), 3);
    let stats = fixture.runtime.block_on(fixture.executor.stats()).unwrap();
    let provider = &stats.providers["claude"];
    assert_eq!(provider.coordinator.discovery_calls, 4);
    assert_eq!(provider.accounts.len(), 2);
    assert!(
        provider
            .accounts
            .values()
            .all(|account| account.discovery_calls == 0
                && account.preparation_calls == 4
                && account.probe_calls == 4)
    );
    replay.assert_complete();
}

#[test]
fn claude_first_429_has_warning_without_invented_metrics() {
    let Some(paths) = hermetic::enter("claude_first_429_has_warning_without_invented_metrics")
    else {
        return;
    };
    let replay = Replay::start();
    replay.queue(OPENCODE, "/api/oauth/usage", Response::limited(Some(20)));
    replay.initial(PI, 33, 44);
    replay.initial(OPENCODE, 11, 22);
    let fixture = Fixture::new(paths, &replay);

    let limited = fixture.refresh(0);
    let output = account(&limited, "opencode-0");
    assert_warning(output, true);
    assert!(
        !output
            .lines
            .iter()
            .any(|line| matches!(line, MetricLine::Progress { .. }))
    );
    assert_limits(account(&limited, "pi-0"), 33.0, 44.0);
    assert_eq!(replay.counts(OPENCODE), [1, 0, 0]);

    let waiting = fixture.refresh(10_000);
    assert_warning(account(&waiting, "opencode-0"), true);
    assert_eq!(replay.counts(OPENCODE), [1, 0, 0]);
    assert_eq!(replay.counts(PI), [1, 1, 1]);

    let recovered = fixture.refresh(21_000);
    assert_limits(account(&recovered, "opencode-0"), 11.0, 22.0);
    assert_warning(account(&recovered, "opencode-0"), false);
    assert_eq!(replay.counts(OPENCODE), [2, 1, 1]);
    assert_eq!(replay.counts(PI), [1, 1, 1]);
    replay.assert_complete();
}

#[test]
fn claude_throttles_usage_for_five_minutes_and_extra_lookup_for_one_hour() {
    let Some(paths) =
        hermetic::enter("claude_throttles_usage_for_five_minutes_and_extra_lookup_for_one_hour")
    else {
        return;
    };
    let replay = Replay::start();
    replay.initial(OPENCODE, 11, 22);
    replay.initial(PI, 33, 44);
    for _ in 0..12 {
        replay.queue(OPENCODE, "/api/oauth/usage", Response::usage(11, 22));
        replay.queue(PI, "/api/oauth/usage", Response::usage(33, 44));
    }
    for token in [OPENCODE, PI] {
        replay.queue(
            token,
            "/api/oauth/usage?cedar_ember=1&skip_spend=1",
            Response::limited(None),
        );
    }
    let fixture = Fixture::new(paths, &replay);
    fixture.refresh(0);
    for seconds in [1, 10, 180, 299] {
        let result = fixture.refresh(seconds * 1000);
        assert_limits(account(&result, "opencode-0"), 11.0, 22.0);
        assert_limits(account(&result, "pi-0"), 33.0, 44.0);
        assert_eq!(replay.counts(OPENCODE), [1, 1, 1]);
        assert_eq!(replay.counts(PI), [1, 1, 1]);
    }
    for interval in 1..=12 {
        let result = fixture.refresh(interval * 300_000);
        assert_warning(account(&result, "opencode-0"), false);
        assert_warning(account(&result, "pi-0"), false);
        let extra = if interval == 12 { 2 } else { 1 };
        assert_eq!(replay.counts(OPENCODE), [1 + interval as usize, extra, 1]);
        assert_eq!(replay.counts(PI), [1 + interval as usize, extra, 1]);
    }
    replay.assert_complete();
}

#[test]
fn claude_uncaught_http_failure_retires_only_the_failed_account() {
    let Some(paths) =
        hermetic::enter("claude_uncaught_http_failure_retires_only_the_failed_account")
    else {
        return;
    };
    let replay = Replay::start();
    replay.initial(OPENCODE, 11, 22);
    replay.initial(PI, 33, 44);
    replay.queue(
        OPENCODE,
        "/api/oauth/usage",
        Response {
            status: 500,
            body: "{}".into(),
            headers: Vec::new(),
            truncated: false,
            advance_elapsed_ms: None,
        },
    );
    replay.initial(OPENCODE, 77, 88);
    replay.queue(PI, "/api/oauth/usage", Response::usage(55, 66));
    let fixture = Fixture::new(paths, &replay);
    fixture.refresh(0);

    let failed = fixture.refresh(300_000);
    let output = account(&failed, "opencode-0");
    assert_eq!(output.lines.len(), 1);
    assert!(
        matches!(&output.lines[0], MetricLine::Badge { label, text, .. }
        if label == "Error" && text.contains("HTTP 500")),
        "{:?}",
        output.lines
    );
    assert_limits(account(&failed, "pi-0"), 55.0, 66.0);

    let retried = fixture.refresh(301_000);
    assert_limits(account(&retried, "opencode-0"), 77.0, 88.0);
    assert_warning(account(&retried, "opencode-0"), false);
    assert_limits(account(&retried, "pi-0"), 55.0, 66.0);
    assert_eq!(replay.counts(OPENCODE), [3, 2, 2]);
    assert_eq!(replay.counts(PI), [2, 1, 1]);
    replay.assert_complete();
}

#[test]
fn claude_credential_replacement_invalidates_its_retained_backoff_and_cache() {
    let Some(paths) =
        hermetic::enter("claude_credential_replacement_invalidates_its_retained_backoff_and_cache")
    else {
        return;
    };
    const REPLACEMENT: &str = "replacement-access";
    let replay = Replay::start();
    replay.initial(OPENCODE, 11, 22);
    replay.initial(PI, 33, 44);
    replay.queue(OPENCODE, "/api/oauth/usage", Response::limited(Some(600)));
    replay.queue(PI, "/api/oauth/usage", Response::usage(55, 66));
    replay.initial(REPLACEMENT, 77, 88);
    let fixture = Fixture::new(paths, &replay);
    fixture.refresh(0);
    let limited = fixture.refresh(300_000);
    assert_warning(account(&limited, "opencode-0"), true);
    assert_limits(account(&limited, "opencode-0"), 11.0, 22.0);

    fs::write(fixture.paths.root.join(".local/share/opencode/auth.json"), json!({
        "anthropic":{"type":"oauth","access":REPLACEMENT,"refresh":"replacement-refresh","expires":4_102_444_800_000_i64}
    }).to_string()).unwrap();
    let changed = fixture.refresh(301_000);
    assert_limits(account(&changed, "opencode-0"), 77.0, 88.0);
    assert_warning(account(&changed, "opencode-0"), false);
    assert_limits(account(&changed, "pi-0"), 55.0, 66.0);
    assert_eq!(replay.counts(OPENCODE), [2, 1, 1]);
    assert_eq!(replay.counts(REPLACEMENT), [1, 1, 1]);
    assert_eq!(replay.counts(PI), [2, 1, 1]);
    replay.assert_complete();
}

#[test]
fn claude_reset_items_reuse_cached_grants_and_follow_the_selected_credential() {
    let Some(paths) = hermetic::enter(
        "claude_reset_items_reuse_cached_grants_and_follow_the_selected_credential",
    ) else {
        return;
    };
    const REPLACEMENT: &str = "replacement-reset-access";
    let grant_response = |id: &str, expires_at: &str| Response {
        status: 200,
        body: json!({"cedar_ember":{"eligible":true,"grants":[
            {"id":id,"resets_left":1,"ends_at":expires_at,"type":"weekly",
             "clears":["seven_day"],"usable_now":true,"paused":false}
        ]}})
        .to_string(),
        headers: Vec::new(),
        truncated: false,
        advance_elapsed_ms: None,
    };
    let replay = Replay::start();
    replay.queue(OPENCODE, "/api/oauth/usage", Response::usage(11, 22));
    replay.queue(
        OPENCODE,
        "/api/oauth/usage?cedar_ember=1&skip_spend=1",
        grant_response("grant-opencode-old", "2099-01-01T00:00:00Z"),
    );
    replay.queue(OPENCODE, "/api/oauth/profile", Response::profile());
    replay.queue(PI, "/api/oauth/usage", Response::usage(33, 44));
    replay.queue(
        PI,
        "/api/oauth/usage?cedar_ember=1&skip_spend=1",
        grant_response("grant-pi", "2099-02-01T00:00:00Z"),
    );
    replay.queue(PI, "/api/oauth/profile", Response::profile());
    let fixture = Fixture::new(paths, &replay);
    let first = fixture.refresh(0);
    let reset_items = |snapshot: &CachedPluginSnapshot| {
        let value = serde_json::to_value(snapshot).unwrap();
        value["lines"]
            .as_array()
            .unwrap()
            .iter()
            .find(|line| line["label"] == "Rate Limit Resets")
            .unwrap()["resetCreditItems"]
            .clone()
    };
    let opencode_item = json!([{
        "expiresAt":"2099-01-01T00:00:00.000Z", "kind":"weekly",
        "claimId":"grant-opencode-old", "usable":true,
        "confirmDetail":"Refills your weekly limit now. This can't be undone."
    }]);
    let pi_item = json!([{
        "expiresAt":"2099-02-01T00:00:00.000Z", "kind":"weekly",
        "claimId":"grant-pi", "usable":true,
        "confirmDetail":"Refills your weekly limit now. This can't be undone."
    }]);
    assert_eq!(reset_items(account(&first, "opencode-0")), opencode_item);
    assert_eq!(reset_items(account(&first, "pi-0")), pi_item);
    assert_eq!(replay.counts(OPENCODE), [1, 1, 1]);
    assert_eq!(replay.counts(PI), [1, 1, 1]);

    let cached = fixture.refresh(10_000);
    assert_eq!(reset_items(account(&cached, "opencode-0")), opencode_item);
    assert_eq!(reset_items(account(&cached, "pi-0")), pi_item);
    assert_eq!(replay.counts(OPENCODE), [1, 1, 1]);
    assert_eq!(replay.counts(PI), [1, 1, 1]);

    fs::write(
        fixture.paths.root.join(".local/share/opencode/auth.json"),
        json!({"anthropic":{"type":"oauth","access":REPLACEMENT,
            "refresh":"replacement-refresh","expires":4_102_444_800_000_i64}})
        .to_string(),
    )
    .unwrap();
    replay.queue(REPLACEMENT, "/api/oauth/usage", Response::usage(55, 66));
    replay.queue(
        REPLACEMENT,
        "/api/oauth/usage?cedar_ember=1&skip_spend=1",
        grant_response("grant-opencode-new", "2099-03-01T00:00:00Z"),
    );
    replay.queue(REPLACEMENT, "/api/oauth/profile", Response::profile());

    let changed = fixture.refresh(11_000);
    let replacement_item = json!([{
        "expiresAt":"2099-03-01T00:00:00.000Z", "kind":"weekly",
        "claimId":"grant-opencode-new", "usable":true,
        "confirmDetail":"Refills your weekly limit now. This can't be undone."
    }]);
    assert_eq!(
        reset_items(account(&changed, "opencode-0")),
        replacement_item
    );
    assert_eq!(reset_items(account(&changed, "pi-0")), pi_item);
    assert_eq!(replay.counts(OPENCODE), [1, 1, 1]);
    assert_eq!(replay.counts(REPLACEMENT), [1, 1, 1]);
    assert_eq!(replay.counts(PI), [1, 1, 1]);
    replay.assert_complete();
}

#[test]
fn claude_refreshes_pi_credentials_before_the_cached_probe() {
    let Some(paths) = hermetic::enter("claude_refreshes_pi_credentials_before_the_cached_probe")
    else {
        return;
    };
    const RENEWED: &str = "pi-renewed";
    let replay = Replay::start();
    replay.initial(OPENCODE, 11, 22);
    replay.queue(
        PI,
        "/v1/oauth/token",
        Response::renewed(RENEWED, "pi-renewed-refresh"),
    );
    replay.initial(RENEWED, 33, 44);
    let fixture = Fixture::new(paths, &replay);
    let auth_path = fixture.paths.root.join(".pi/agent/auth.json");
    fs::write(&auth_path, json!({
        "anthropic":{"type":"oauth","access":PI,"refresh":"pi-access-refresh","expires":START_MS + 60_000},
        "fixture":{"preserved":true}
    }).to_string()).unwrap();

    let refreshed = fixture.refresh(0);
    assert_limits(account(&refreshed, "pi-0"), 33.0, 44.0);
    assert_limits(account(&refreshed, "opencode-0"), 11.0, 22.0);
    let saved: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(auth_path).unwrap()).unwrap();
    assert_eq!(saved["anthropic"]["access"], RENEWED);
    assert_eq!(saved["anthropic"]["refresh"], "pi-renewed-refresh");
    assert_eq!(
        saved["anthropic"]["expires"],
        START_MS + 3_600_000 - 300_000,
        "Pi stores the renewal threshold five minutes before token expiry"
    );
    assert_eq!(saved["fixture"]["preserved"], true);
    assert_eq!(replay.traffic.lock().unwrap().refreshes.len(), 1);
    assert_eq!(
        replay.traffic.lock().unwrap().refreshes[0]["grant_type"],
        "refresh_token"
    );
    assert_eq!(
        replay.traffic.lock().unwrap().refreshes[0]["refresh_token"],
        "pi-access-refresh"
    );

    let cached = fixture.refresh(1000);
    assert_limits(account(&cached, "pi-0"), 33.0, 44.0);
    assert_warning(account(&cached, "pi-0"), false);
    assert_eq!(replay.counts(RENEWED), [1, 1, 1]);
    assert_eq!(replay.counts(OPENCODE), [1, 1, 1]);
    assert_eq!(replay.traffic.lock().unwrap().refreshes.len(), 1);
    replay.assert_complete();
}

#[test]
fn claude_body_transport_failure_retires_only_the_failed_account() {
    let Some(paths) =
        hermetic::enter("claude_body_transport_failure_retires_only_the_failed_account")
    else {
        return;
    };
    let replay = Replay::start();
    replay.initial(OPENCODE, 11, 22);
    replay.initial(PI, 33, 44);
    let mut broken = Response::usage(77, 88);
    broken.truncated = true;
    replay.queue(OPENCODE, "/api/oauth/usage", broken);
    replay.initial(OPENCODE, 77, 88);
    replay.queue(PI, "/api/oauth/usage", Response::usage(55, 66));
    let fixture = Fixture::new(paths, &replay);
    fixture.refresh(0);

    let failed = fixture.refresh(300_000);
    let output = account(&failed, "opencode-0");
    assert_eq!(output.lines.len(), 1);
    assert!(
        matches!(&output.lines[0], MetricLine::Badge { label, .. } if label == "Error"),
        "{:?}",
        output.lines
    );
    assert_limits(account(&failed, "pi-0"), 55.0, 66.0);

    let retried = fixture.refresh(301_000);
    assert_limits(account(&retried, "opencode-0"), 77.0, 88.0);
    assert_warning(account(&retried, "opencode-0"), false);
    assert_limits(account(&retried, "pi-0"), 55.0, 66.0);
    assert_eq!(replay.counts(OPENCODE), [3, 2, 2]);
    assert_eq!(replay.counts(PI), [2, 1, 1]);
    replay.assert_complete();
}

#[test]
fn claude_past_reset_rounds_count_discovery_without_bypassing_backoff() {
    let Some(paths) =
        hermetic::enter("claude_past_reset_rounds_count_discovery_without_bypassing_backoff")
    else {
        return;
    };
    let past_usage = |session, weekly| {
        let mut response = Response::usage(session, weekly);
        let mut body: serde_json::Value = serde_json::from_str(&response.body).unwrap();
        for period in ["five_hour", "seven_day"] {
            body[period]["resets_at"] = json!("2000-01-01T00:00:00Z");
        }
        response.body = body.to_string();
        response
    };
    let replay = Replay::start();
    for (token, session, weekly) in [(OPENCODE, 11, 22), (PI, 33, 44)] {
        replay.queue(token, "/api/oauth/usage", past_usage(session, weekly));
        replay.queue(
            token,
            "/api/oauth/usage?cedar_ember=1&skip_spend=1",
            Response::limited(None),
        );
        replay.queue(token, "/api/oauth/profile", Response::profile());
    }
    replay.queue(OPENCODE, "/api/oauth/usage", Response::limited(Some(300)));
    replay.queue(PI, "/api/oauth/usage", past_usage(55, 66));
    replay.queue(OPENCODE, "/api/oauth/usage", past_usage(77, 88));
    replay.queue(PI, "/api/oauth/usage", past_usage(34, 45));
    let fixture = Fixture::new(paths, &replay);
    fixture.refresh(-300_000);
    let limited = fixture.refresh(0);
    assert_limits(account(&limited, "opencode-0"), 11.0, 22.0);
    assert_warning(account(&limited, "opencode-0"), true);
    assert_limits(account(&limited, "pi-0"), 55.0, 66.0);
    assert_eq!(replay.counts(OPENCODE), [2, 1, 1]);
    assert_eq!(replay.counts(PI), [2, 1, 1]);

    for retry in 1..=30 {
        let selected = fixture
            .runtime
            .block_on(fixture.daemon.provider_ids_with_past_resets(0));
        assert_eq!(
            selected,
            vec!["claude".to_string()],
            "cached output remains a past-reset candidate"
        );
        fixture.set_clocks(retry * 10_000, retry * 10_000);
        let result = fixture
            .runtime
            .block_on(fixture.daemon.refresh(Some(selected)))
            .unwrap();
        let recovered = retry == 30;
        let (session, weekly) = if recovered {
            (77.0, 88.0)
        } else {
            (11.0, 22.0)
        };
        assert_limits(account(&result, "opencode-0"), session, weekly);
        assert_warning(account(&result, "opencode-0"), !recovered);
        let (session, weekly) = if recovered {
            (34.0, 45.0)
        } else {
            (55.0, 66.0)
        };
        assert_limits(account(&result, "pi-0"), session, weekly);
        assert_warning(account(&result, "pi-0"), false);
        let usage = if recovered { 3 } else { 2 };
        assert_eq!(replay.counts(OPENCODE), [usage, 1, 1]);
        assert_eq!(replay.counts(PI), [usage, 1, 1]);
        assert_eq!(fixture.initializations.load(Ordering::SeqCst), 3);
    }
    let stats = fixture.runtime.block_on(fixture.executor.stats()).unwrap();
    let provider = &stats.providers["claude"];
    assert_eq!(provider.coordinator.discovery_calls, 32);
    assert_eq!(provider.accounts.len(), 2);
    for account in provider.accounts.values() {
        assert_eq!(account.discovery_calls, 0);
        assert_eq!(account.preparation_calls, 32);
        assert_eq!(account.probe_calls, 32);
        assert_eq!(account.runtime_creations, 1);
        assert_eq!(account.runtime_retirements, 0);
    }
    println!(
        "claude_past_reset_replay {}",
        json!({
            "retryRounds":30,"totalProviderRounds":32,
            "totalDiscoveries":provider.coordinator.discovery_calls + provider.accounts.values().map(|account| account.discovery_calls).sum::<u64>(),
            "totalPreparations":provider.accounts.values().map(|account| account.preparation_calls).sum::<u64>(),
            "opencodeRequests":replay.counts(OPENCODE),"piRequests":replay.counts(PI),
            "initializations":fixture.initializations.load(Ordering::SeqCst)
        })
    );
    replay.assert_complete();
    fixture.runtime.block_on(fixture.executor.close()).unwrap();
}

fn profile_failure_recovers_without_resetting_usage(case: &str, failure: Response) {
    let Some(paths) = hermetic::enter(case) else {
        return;
    };
    let replay = Replay::start();
    replay.queue(OPENCODE, "/api/oauth/usage", Response::usage(11, 22));
    replay.queue(
        OPENCODE,
        "/api/oauth/usage?cedar_ember=1&skip_spend=1",
        Response::limited(None),
    );
    replay.queue(OPENCODE, "/api/oauth/profile", failure);
    replay.queue(OPENCODE, "/api/oauth/profile", Response::profile());
    replay.initial(PI, 33, 44);
    replay.queue(OPENCODE, "/api/oauth/usage", Response::usage(55, 66));
    replay.queue(OPENCODE, "/api/oauth/usage", Response::usage(77, 88));
    replay.queue(PI, "/api/oauth/usage", Response::usage(44, 55));
    replay.queue(PI, "/api/oauth/usage", Response::usage(66, 77));
    let fixture = Fixture::new(paths, &replay);

    let initial = fixture.refresh(0);
    assert_limits(account(&initial, "opencode-0"), 11.0, 22.0);
    assert_eq!(account(&initial, "opencode-0").plan, None);
    assert_eq!(account(&initial, "pi-0").plan.as_deref(), Some("Pro"));
    assert_eq!(replay.counts(OPENCODE), [1, 1, 1]);
    assert_eq!(replay.counts(PI), [1, 1, 1]);

    let cached = fixture.refresh(299_999);
    assert_limits(account(&cached, "opencode-0"), 11.0, 22.0);
    assert_eq!(account(&cached, "opencode-0").plan, None);
    assert_eq!(replay.counts(OPENCODE), [1, 1, 1]);
    assert_eq!(replay.counts(PI), [1, 1, 1]);

    let recovered = fixture.refresh(300_000);
    assert_limits(account(&recovered, "opencode-0"), 55.0, 66.0);
    assert_eq!(replay.counts(OPENCODE), [2, 1, 2]);
    assert_eq!(replay.counts(PI), [2, 1, 1]);
    assert_eq!(
        account(&recovered, "opencode-0").plan.as_deref(),
        Some("Pro")
    );
    assert_warning(account(&recovered, "opencode-0"), false);

    let memoized = fixture.refresh(600_000);
    assert_limits(account(&memoized, "opencode-0"), 77.0, 88.0);
    assert_eq!(
        account(&memoized, "opencode-0").plan.as_deref(),
        Some("Pro")
    );
    assert_eq!(replay.counts(OPENCODE), [3, 1, 2]);
    assert_eq!(replay.counts(PI), [3, 1, 1]);
    assert_eq!(fixture.initializations.load(Ordering::SeqCst), 3);
    replay.assert_complete();
}

#[test]
fn claude_profile_retries_after_transient_http_failure() {
    profile_failure_recovers_without_resetting_usage(
        "claude_profile_retries_after_transient_http_failure",
        Response {
            status: 500,
            body: "Fixture profile failure".into(),
            ..Response::profile()
        },
    );
}

#[test]
fn claude_profile_retries_after_malformed_json() {
    profile_failure_recovers_without_resetting_usage(
        "claude_profile_retries_after_malformed_json",
        Response {
            body: "{".into(),
            ..Response::profile()
        },
    );
}

#[test]
fn claude_profile_retries_after_truncated_body() {
    profile_failure_recovers_without_resetting_usage(
        "claude_profile_retries_after_truncated_body",
        Response {
            truncated: true,
            ..Response::profile()
        },
    );
}

#[test]
fn claude_profile_memoizes_successful_absent_plan() {
    let Some(paths) = hermetic::enter("claude_profile_memoizes_successful_absent_plan") else {
        return;
    };
    let replay = Replay::start();
    replay.queue(OPENCODE, "/api/oauth/usage", Response::usage(11, 22));
    replay.queue(
        OPENCODE,
        "/api/oauth/usage?cedar_ember=1&skip_spend=1",
        Response::limited(None),
    );
    replay.queue(
        OPENCODE,
        "/api/oauth/profile",
        Response {
            body: json!({"organization": {}}).to_string(),
            ..Response::profile()
        },
    );
    replay.initial(PI, 33, 44);
    replay.queue(OPENCODE, "/api/oauth/usage", Response::usage(55, 66));
    replay.queue(PI, "/api/oauth/usage", Response::usage(77, 88));
    let fixture = Fixture::new(paths, &replay);
    let initial = fixture.refresh(0);
    assert_eq!(account(&initial, "opencode-0").plan, None);
    assert_eq!(replay.counts(OPENCODE), [1, 1, 1]);

    let later = fixture.refresh(300_000);
    assert_limits(account(&later, "opencode-0"), 55.0, 66.0);
    assert_eq!(account(&later, "opencode-0").plan, None);
    assert_eq!(replay.counts(OPENCODE), [2, 1, 1]);
    assert_eq!(replay.counts(PI), [2, 1, 1]);
    assert_eq!(fixture.initializations.load(Ordering::SeqCst), 3);
    replay.assert_complete();
}

#[test]
fn claude_profile_retries_429_without_retry_header() {
    profile_failure_recovers_without_resetting_usage(
        "claude_profile_retries_429_without_retry_header",
        Response::limited(None),
    );
}

#[test]
fn claude_profile_retries_429_with_zero_retry_after() {
    profile_failure_recovers_without_resetting_usage(
        "claude_profile_retries_429_with_zero_retry_after",
        Response::limited(Some(0)),
    );
}

#[test]
fn claude_profile_retries_429_with_malformed_retry_after() {
    profile_failure_recovers_without_resetting_usage(
        "claude_profile_retries_429_with_malformed_retry_after",
        Response {
            headers: vec![("Retry-After".into(), "not-a-delay".into())],
            ..Response::limited(None)
        },
    );
}

#[test]
fn claude_profile_retry_after_is_separate_from_usage_throttle() {
    let Some(paths) = hermetic::enter("claude_profile_retry_after_is_separate_from_usage_throttle")
    else {
        return;
    };
    let replay = Replay::start();
    replay.queue(OPENCODE, "/api/oauth/usage", Response::usage(11, 22));
    replay.queue(
        OPENCODE,
        "/api/oauth/usage?cedar_ember=1&skip_spend=1",
        Response::limited(None),
    );
    replay.queue(
        OPENCODE,
        "/api/oauth/profile",
        Response::limited(Some(3600)),
    );
    replay.queue(OPENCODE, "/api/oauth/profile", Response::profile());
    replay.initial(PI, 33, 44);
    for (session, weekly) in [(55, 66), (77, 88), (12, 34)] {
        replay.queue(
            OPENCODE,
            "/api/oauth/usage",
            Response::usage(session, weekly),
        );
        replay.queue(PI, "/api/oauth/usage", Response::usage(weekly, session));
    }
    for token in [OPENCODE, PI] {
        replay.queue(
            token,
            "/api/oauth/usage?cedar_ember=1&skip_spend=1",
            Response::limited(None),
        );
    }
    let fixture = Fixture::new(paths, &replay);
    let initial = fixture.refresh(0);
    assert_limits(account(&initial, "opencode-0"), 11.0, 22.0);
    assert_eq!(account(&initial, "opencode-0").plan, None);
    assert_eq!(account(&initial, "pi-0").plan.as_deref(), Some("Pro"));
    assert_eq!(replay.counts(OPENCODE), [1, 1, 1]);

    for (offset, expected_session, expected_weekly, usage_calls) in
        [(300_000, 55.0, 66.0, 2), (3_300_000, 77.0, 88.0, 3)]
    {
        let throttled_profile = fixture.refresh(offset);
        assert_limits(
            account(&throttled_profile, "opencode-0"),
            expected_session,
            expected_weekly,
        );
        assert_eq!(account(&throttled_profile, "opencode-0").plan, None);
        assert_warning(account(&throttled_profile, "opencode-0"), false);
        assert_eq!(replay.counts(OPENCODE), [usage_calls, 1, 1]);
        assert_eq!(replay.counts(PI), [usage_calls, 1, 1]);
    }

    let recovered = fixture.refresh(3_600_000);
    assert_limits(account(&recovered, "opencode-0"), 12.0, 34.0);
    assert_eq!(replay.counts(OPENCODE), [4, 2, 2]);
    assert_eq!(replay.counts(PI), [4, 2, 1]);
    assert_eq!(
        account(&recovered, "opencode-0").plan.as_deref(),
        Some("Pro")
    );
    assert_eq!(fixture.initializations.load(Ordering::SeqCst), 3);
    replay.assert_complete();
}

#[test]
fn claude_wall_rollback_does_not_extend_usage_throttle() {
    let Some(paths) = hermetic::enter("claude_wall_rollback_does_not_extend_usage_throttle") else {
        return;
    };
    let replay = Replay::start();
    replay.initial(OPENCODE, 11, 22);
    replay.initial(PI, 33, 44);
    replay.queue(OPENCODE, "/api/oauth/usage", Response::usage(55, 66));
    replay.queue(PI, "/api/oauth/usage", Response::usage(77, 88));
    let fixture = Fixture::new(paths, &replay);
    fixture.refresh(0);
    let later = fixture.refresh_with_clocks(-3_300_000, 300_000);
    assert_limits(account(&later, "opencode-0"), 55.0, 66.0);
    assert_limits(account(&later, "pi-0"), 77.0, 88.0);
    assert_eq!(replay.counts(OPENCODE), [2, 1, 1]);
    assert_eq!(replay.counts(PI), [2, 1, 1]);
    assert_eq!(fixture.initializations.load(Ordering::SeqCst), 3);
    replay.assert_complete();
}

#[test]
fn claude_wall_rollback_does_not_extend_retry_after_or_optional_ttl() {
    let Some(paths) =
        hermetic::enter("claude_wall_rollback_does_not_extend_retry_after_or_optional_ttl")
    else {
        return;
    };
    let replay = Replay::start();
    replay.initial(OPENCODE, 11, 22);
    replay.initial(PI, 33, 44);
    replay.queue(OPENCODE, "/api/oauth/usage", Response::limited(Some(3600)));
    replay.queue(OPENCODE, "/api/oauth/usage", Response::usage(55, 66));
    for token in [OPENCODE, PI] {
        replay.queue(
            token,
            "/api/oauth/usage?cedar_ember=1&skip_spend=1",
            Response::limited(None),
        );
    }
    replay.queue(PI, "/api/oauth/usage", Response::usage(77, 88));
    replay.queue(PI, "/api/oauth/usage", Response::usage(12, 34));
    replay.queue(PI, "/api/oauth/usage", Response::usage(56, 78));
    let fixture = Fixture::new(paths, &replay);
    fixture.refresh(0);
    assert_warning(account(&fixture.refresh(300_000), "opencode-0"), true);
    let held = fixture.refresh_with_clocks(-3_000_000, 600_000);
    assert_limits(account(&held, "opencode-0"), 11.0, 22.0);
    assert_warning(account(&held, "opencode-0"), true);
    assert_eq!(replay.counts(OPENCODE), [2, 1, 1]);
    let recovered = fixture.refresh_with_clocks(300_000, 3_900_000);
    assert_limits(account(&recovered, "opencode-0"), 55.0, 66.0);
    assert_warning(account(&recovered, "opencode-0"), false);
    assert_eq!(replay.counts(OPENCODE), [3, 2, 1]);
    assert_eq!(replay.counts(PI), [4, 2, 1]);
    assert_eq!(fixture.initializations.load(Ordering::SeqCst), 3);
    replay.assert_complete();
}

#[test]
fn claude_retry_after_starts_when_the_delayed_response_is_received() {
    let Some(paths) =
        hermetic::enter("claude_retry_after_starts_when_the_delayed_response_is_received")
    else {
        return;
    };
    let replay = Replay::start();
    replay.initial(OPENCODE, 11, 22);
    replay.initial(PI, 33, 44);
    let fixture = Fixture::new(paths, &replay);
    replay.queue(
        OPENCODE,
        "/api/oauth/usage",
        Response {
            advance_elapsed_ms: Some((Arc::clone(&fixture.elapsed_clock), 120_000)),
            ..Response::limited(Some(600))
        },
    );
    replay.queue(OPENCODE, "/api/oauth/usage", Response::usage(55, 66));
    replay.queue(PI, "/api/oauth/usage", Response::usage(77, 88));
    replay.queue(PI, "/api/oauth/usage", Response::usage(12, 34));
    fixture.refresh(0);
    assert_warning(account(&fixture.refresh(300_000), "opencode-0"), true);
    let held = fixture.refresh(1_000_000);
    assert_limits(account(&held, "opencode-0"), 11.0, 22.0);
    assert_warning(account(&held, "opencode-0"), true);
    assert_eq!(replay.counts(OPENCODE), [2, 1, 1]);
    let recovered = fixture.refresh(1_020_000);
    assert_limits(account(&recovered, "opencode-0"), 55.0, 66.0);
    assert_warning(account(&recovered, "opencode-0"), false);
    assert_eq!(replay.counts(OPENCODE), [3, 1, 1]);
    assert_eq!(replay.counts(PI), [3, 1, 1]);
    replay.assert_complete();
}

#[cfg(unix)]
#[test]
fn claude_native_vault_outage_preserves_retry_after_without_republishing_cached_metrics() {
    const CASE: &str =
        "claude_native_vault_outage_preserves_retry_after_without_republishing_cached_metrics";
    let Some(paths) = hermetic::enter(CASE) else {
        return;
    };
    const TOKEN: &str = "vault-access";
    const ID: &str = "oauth:anthropic:persistent";
    let lists = Arc::new(AtomicUsize::new(0));
    let reads = Arc::new(AtomicUsize::new(0));
    let offsets = [0, 300_000, 305_000, 310_000, 3_899_999, 3_900_000];
    let mut steps: Vec<claustrum_peer::PeerStep> = Vec::new();
    for round in 0..offsets.len() {
        let lists = Arc::clone(&lists);
        steps.push(("credential.list_scoped",Box::new(move |params| {
            assert_eq!(params,json!({"enrollment_token":"a".repeat(64)}));
            lists.fetch_add(1,Ordering::SeqCst);
            if round == 2 { return json!({"result":{"error":{"code":"vault_locked","class":"transient"}}}); }
            json!({"result":{
                "credentials":[{"id":ID,"type":"oauth","auth_method":"oauth","refresh_adapter":"anthropic",
                    "provider_ids":[],"operations":["read"],"categories":[],"serves":["anthropic"],
                    "state":"active","record_version":1,"email":"synthetic@example.test"}],
                "grants":1,"grant_tuples":[{"selector_kind":"category","selector":"llm-provider","operation":"read"}],"view":"enrolled"
            }})
        })));
        if round != 2 {
            let reads = Arc::clone(&reads);
            steps.push((
                "credential.get_scoped",
                Box::new(move |params| {
                    assert_eq!(
                        params,
                        json!({"credential_id":ID,"enrollment_token":"a".repeat(64)})
                    );
                    reads.fetch_add(1, Ordering::SeqCst);
                    json!({"result":{"credential_id":ID,"payload":TOKEN.as_bytes().to_vec(),
                    "record_version":7,"expires_at_ms":4_102_444_800_000_i64}})
                }),
            ));
        }
    }
    let peer = claustrum_peer::Peer::start(steps);
    let token_path = openusage_cli::claustrum::token_path().unwrap();
    use std::os::unix::fs::PermissionsExt;
    fs::create_dir_all(token_path.parent().unwrap()).unwrap();
    fs::set_permissions(
        token_path.parent().unwrap(),
        fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    fs::copy(peer.token(), token_path).unwrap();
    unsafe {
        std::env::set_var("SUBC_CONNECTION_FILE", &peer.connection);
    }
    let replay = Replay::start();
    replay.initial(TOKEN, 11, 22);
    replay.queue(TOKEN, "/api/oauth/usage", Response::limited(Some(3600)));
    replay.queue(TOKEN, "/api/oauth/usage", Response::usage(33, 44));
    replay.queue(
        TOKEN,
        "/api/oauth/usage?cedar_ember=1&skip_spend=1",
        Response::limited(None),
    );
    let fixture = Fixture::with_sources(paths, &replay, "default: [claustrum]");
    for (round, offset) in offsets.into_iter().enumerate() {
        let snapshots = fixture.refresh(offset);
        assert_eq!(snapshots.len(), 1);
        let snapshot = &snapshots[0];
        if round == 2 {
            assert_eq!(snapshot.account.id, "claustrum-error");
            assert!(snapshot.plan.is_none());
            assert!(
                !snapshot
                    .lines
                    .iter()
                    .any(|line| matches!(line, MetricLine::Progress { .. })),
                "source failure must not expose the old account's usage metrics"
            );
            assert_eq!(
                serde_json::to_value(snapshot).unwrap()["lines"][0]["label"],
                "Error"
            );
        } else {
            assert_eq!(snapshot.account.origin, "claustrum");
            assert_limits(
                snapshot,
                if round == 5 { 33.0 } else { 11.0 },
                if round == 5 { 44.0 } else { 22.0 },
            );
            assert_warning(snapshot, round != 0 && round != 5);
        }
        assert_eq!(
            replay.counts(TOKEN),
            if round == 0 {
                [1, 1, 1]
            } else if round == 5 {
                [3, 2, 1]
            } else {
                [2, 1, 1]
            }
        );
        assert_eq!(lists.load(Ordering::SeqCst), round + 1);
        assert_eq!(reads.load(Ordering::SeqCst), [1, 2, 2, 3, 4, 5][round]);
        let stats = fixture.runtime.block_on(fixture.executor.stats()).unwrap();
        let stats = &stats.providers["claude"];
        assert_eq!(stats.accounts.len(), 1);
        let account = stats.accounts.values().next().unwrap();
        assert_eq!(
            (
                account.runtime_creations,
                account.runtime_retirements,
                account.discovery_calls
            ),
            (1, 0, 0)
        );
        assert_eq!(account.preparation_calls, [1, 2, 2, 3, 4, 5][round] as u64);
    }
    fixture.runtime.block_on(fixture.executor.close()).unwrap();
    peer.task.join().unwrap();
    replay.assert_complete();
}
