use notify::event::{ModifyKind, RenameMode};
use notify::{Event, EventKind, RecursiveMode, Watcher};
use openusage_cli::config::{DAEMON_ENDPOINT_FILE_NAME, RUNTIME_DIR_NAME};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
#[path = "daemon_discovery/helper_shutdown.rs"]
mod helper_shutdown;
#[cfg(target_os = "linux")]
#[path = "support/hermetic.rs"]
mod hermetic;

const STARTUP_TIMEOUT: Duration = Duration::from_secs(20);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10);

struct DaemonProcess {
    child: Child,
    terminated: bool,
}

impl DaemonProcess {
    fn spawn(workspace_root: &Path, home_dir: &Path, app_data_dir: &Path) -> Self {
        Self::spawn_with_options(
            workspace_root,
            home_dir,
            app_data_dir,
            "error",
            "standalone",
        )
    }

    fn spawn_with_existing_policy(
        workspace_root: &Path,
        home_dir: &Path,
        app_data_dir: &Path,
        existing_policy: &str,
    ) -> Self {
        Self::spawn_with_options(
            workspace_root,
            home_dir,
            app_data_dir,
            existing_policy,
            "standalone",
        )
    }

    fn spawn_with_options(
        workspace_root: &Path,
        home_dir: &Path,
        app_data_dir: &Path,
        existing_policy: &str,
        service_mode: &str,
    ) -> Self {
        let daemon_bin = PathBuf::from(env!("CARGO_BIN_EXE_openusage-cli"));
        let plugins_dir = workspace_root.join("vendor/crossusage/plugins");

        let child = Command::new(daemon_bin)
            .arg("run-daemon")
            .arg("--daemon-child")
            .arg("--host")
            .arg("127.0.0.1")
            .arg("--port")
            .arg("0")
            .arg("--refresh-interval-secs")
            .arg("0")
            .arg("--test-mode")
            .arg("--plugins-dir")
            .arg(plugins_dir)
            .arg("--enabled-plugins")
            .arg("mock")
            .arg("--existing-instance")
            .arg(existing_policy)
            .arg("--service-mode")
            .arg(service_mode)
            .arg("--app-data-dir")
            .arg(app_data_dir)
            .env("HOME", home_dir)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn openusage-cli daemon");

        Self {
            child,
            terminated: false,
        }
    }

    fn child_mut(&mut self) -> &mut Child {
        &mut self.child
    }

    fn terminate_gracefully(&mut self) {
        #[cfg(unix)]
        {
            let status = Command::new("kill")
                .arg("-TERM")
                .arg(self.child.id().to_string())
                .status()
                .expect("send SIGTERM to daemon process");
            assert!(status.success(), "kill -TERM must succeed");
        }

        #[cfg(not(unix))]
        {
            self.child.kill().expect("terminate daemon process");
        }

        let deadline = Instant::now() + SHUTDOWN_TIMEOUT;
        while Instant::now() < deadline {
            if let Some(status) = self.child.try_wait().expect("poll daemon process exit") {
                assert!(
                    status.success(),
                    "daemon process exited with non-zero status"
                );
                self.terminated = true;
                return;
            }
            thread::sleep(Duration::from_millis(50));
        }

        self.child.kill().expect("force kill daemon process");
        let status = self
            .child
            .wait()
            .expect("wait for force-killed daemon process");
        panic!("daemon did not stop after graceful shutdown request, final status: {status}");
    }
}

impl Drop for DaemonProcess {
    fn drop(&mut self) {
        if self.terminated {
            return;
        }
        if let Ok(None) = self.child.try_wait() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

#[test]
fn daemon_writes_single_endpoint_file_and_serves_health_without_user_config() {
    let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let temp = tempfile::tempdir().expect("temp dir");
    let home_dir = temp.path().join("home");
    let app_data_dir = temp.path().join("app-data");

    fs::create_dir_all(&home_dir).expect("create HOME dir");
    fs::create_dir_all(&app_data_dir).expect("create app data dir");

    let fake_user_config = home_dir
        .join(".config/openusage/openusage-cli")
        .join("config.yaml");
    fs::create_dir_all(
        fake_user_config
            .parent()
            .expect("fake user config parent dir"),
    )
    .expect("create fake user config parent dir");
    fs::write(&fake_user_config, "not-valid: [yaml\n")
        .expect("write intentionally invalid fake user config");

    let mut daemon = DaemonProcess::spawn(&workspace_root, &home_dir, &app_data_dir);

    let endpoint_path = app_data_dir
        .join(RUNTIME_DIR_NAME)
        .join(DAEMON_ENDPOINT_FILE_NAME);
    wait_for_endpoint_file(&endpoint_path, daemon.child_mut());
    let endpoint_url = read_endpoint_url(&endpoint_path);
    assert!(
        endpoint_url.starts_with("http://"),
        "daemon endpoint must include scheme"
    );

    wait_for_health_ok(&endpoint_url, daemon.child_mut());

    daemon.terminate_gracefully();
    assert!(
        !endpoint_path.exists(),
        "daemon endpoint file must be removed on graceful shutdown"
    );
}

fn wait_for_endpoint_file(endpoint_path: &Path, child: &mut Child) {
    let deadline = Instant::now() + STARTUP_TIMEOUT;
    while Instant::now() < deadline {
        assert_process_still_running(child);
        if endpoint_path.exists() {
            return;
        }
        thread::sleep(Duration::from_millis(50));
    }
    panic!(
        "timed out waiting for daemon-endpoint at {}",
        endpoint_path.display()
    );
}

fn wait_for_health_ok(endpoint_url: &str, child: &mut Child) {
    let deadline = Instant::now() + STARTUP_TIMEOUT;
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_millis(800))
        .build()
        .expect("build HTTP client");

    while Instant::now() < deadline {
        assert_process_still_running(child);
        let health_url = format!("{endpoint_url}/health");
        if let Ok(response) = client.get(&health_url).send()
            && response.status().is_success()
        {
            let body: Value = response.json().expect("parse health response JSON");
            assert_eq!(body["status"], Value::String("ok".to_string()));
            return;
        }
        thread::sleep(Duration::from_millis(50));
    }

    panic!("timed out waiting for healthy daemon at {endpoint_url}");
}

fn read_endpoint_url(path: &Path) -> String {
    let raw = fs::read_to_string(path).expect("read daemon endpoint file");
    raw.trim().to_string()
}

fn assert_process_still_running(child: &mut Child) {
    if let Some(status) = child.try_wait().expect("poll daemon process status") {
        panic!("daemon process exited unexpectedly: {status}");
    }
}

fn wait_for_process_exit_success(child: &mut Child) {
    let deadline = Instant::now() + SHUTDOWN_TIMEOUT;
    while Instant::now() < deadline {
        if let Some(status) = child.try_wait().expect("poll daemon process exit") {
            assert!(
                status.success(),
                "daemon process exited with status {status}"
            );
            return;
        }
        thread::sleep(Duration::from_millis(50));
    }

    panic!("timed out waiting for daemon process to exit");
}

fn wait_for_endpoint_file_without_process_check(endpoint_path: &Path) {
    let deadline = Instant::now() + STARTUP_TIMEOUT;
    while Instant::now() < deadline {
        if endpoint_path.exists() {
            return;
        }
        thread::sleep(Duration::from_millis(50));
    }
    panic!(
        "timed out waiting for daemon-endpoint at {}",
        endpoint_path.display()
    );
}

fn wait_for_endpoint_publication(
    endpoint_path: &Path,
    events: &std::sync::mpsc::Receiver<notify::Result<Event>>,
) {
    let deadline = Instant::now() + STARTUP_TIMEOUT;
    loop {
        let event = events
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .unwrap_or_else(|err| {
                panic!(
                    "waiting for new endpoint publication at {}: {err}",
                    endpoint_path.display()
                )
            })
            .expect("watch endpoint publication");
        // Paired rename events list the destination last.
        if event.paths.last().is_some_and(|path| path == endpoint_path)
            && matches!(
                event.kind,
                EventKind::Create(_)
                    | EventKind::Modify(ModifyKind::Name(
                        RenameMode::Any | RenameMode::To | RenameMode::Both
                    ))
            )
        {
            return;
        }
    }
}

#[test]
fn endpoint_publication_wait_ignores_stale_events_and_accepts_same_url_republication() {
    use notify::event::{AccessKind, CreateKind, RemoveKind};
    use std::sync::mpsc::{self, TryRecvError};

    let temp = tempfile::tempdir().expect("publication fixture");
    let endpoint = temp.path().join(DAEMON_ENDPOINT_FILE_NAME);
    let pending = temp.path().join("pending-endpoint");
    let url = "http://127.0.0.1:12345\n";
    fs::write(&endpoint, url).expect("write original endpoint");
    fs::write(&pending, url).expect("write replacement with the same URL");
    fs::rename(&pending, &endpoint).expect("publish replacement endpoint");

    let (tx, rx) = mpsc::channel();
    for event in [
        Event::new(EventKind::Create(CreateKind::File)).add_path(pending.clone()),
        Event::new(EventKind::Access(AccessKind::Read)).add_path(endpoint.clone()),
        Event::new(EventKind::Remove(RemoveKind::File)).add_path(endpoint.clone()),
        Event::new(EventKind::Modify(ModifyKind::Name(RenameMode::From)))
            .add_path(endpoint.clone()),
        Event::new(EventKind::Modify(ModifyKind::Name(RenameMode::Both)))
            .add_path(endpoint.clone())
            .add_path(pending.clone()),
        Event::new(EventKind::Modify(ModifyKind::Name(RenameMode::Both)))
            .add_path(pending)
            .add_path(endpoint.clone()),
    ] {
        tx.send(Ok(event)).expect("queue publication event");
    }
    drop(tx);

    wait_for_endpoint_publication(&endpoint, &rx);
    assert!(
        matches!(rx.try_recv(), Err(TryRecvError::Disconnected)),
        "must consume the destination publication, not return for an existing file or stale event"
    );
    assert_eq!(read_endpoint_url(&endpoint), url.trim());
}

fn wait_for_health_ok_without_process_check(endpoint_url: &str) {
    let deadline = Instant::now() + STARTUP_TIMEOUT;
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_millis(800))
        .build()
        .expect("build HTTP client");

    while Instant::now() < deadline {
        let health_url = format!("{endpoint_url}/health");
        if let Ok(response) = client.get(&health_url).send()
            && response.status().is_success()
        {
            return;
        }
        thread::sleep(Duration::from_millis(50));
    }

    panic!("timed out waiting for healthy daemon at {endpoint_url}");
}

fn shutdown_daemon_via_http(endpoint_url: &str) {
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(2))
        .build()
        .expect("build HTTP client");
    let response = client
        .post(format!("{endpoint_url}/v1/shutdown"))
        .send()
        .expect("send shutdown request");
    assert!(
        response.status().is_success(),
        "shutdown request must succeed"
    );
}

fn wait_for_endpoint_file_removal(endpoint_path: &Path) {
    let deadline = Instant::now() + SHUTDOWN_TIMEOUT;
    while Instant::now() < deadline {
        if !endpoint_path.exists() {
            return;
        }
        thread::sleep(Duration::from_millis(50));
    }

    panic!(
        "timed out waiting for daemon-endpoint removal at {}",
        endpoint_path.display()
    );
}

#[test]
fn query_mode_connects_to_running_daemon() {
    let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let temp = tempfile::tempdir().expect("temp dir");
    let home_dir = temp.path().join("home");
    let app_data_dir = temp.path().join("app-data");

    fs::create_dir_all(&home_dir).expect("create HOME dir");
    fs::create_dir_all(&app_data_dir).expect("create app data dir");

    // Start daemon
    let mut daemon = DaemonProcess::spawn(&workspace_root, &home_dir, &app_data_dir);

    let endpoint_path = app_data_dir
        .join(RUNTIME_DIR_NAME)
        .join(DAEMON_ENDPOINT_FILE_NAME);
    wait_for_endpoint_file(&endpoint_path, daemon.child_mut());
    let endpoint_url = read_endpoint_url(&endpoint_path);

    wait_for_health_ok(&endpoint_url, daemon.child_mut());

    // Now run query mode - it should connect to the daemon and return data
    let daemon_bin = PathBuf::from(env!("CARGO_BIN_EXE_openusage-cli"));
    let query_output = Command::new(daemon_bin)
        .arg("query")
        .arg("--test-mode")
        .arg("--app-data-dir")
        .arg(&app_data_dir)
        .env("HOME", &home_dir)
        .output()
        .expect("run query mode");

    let stdout = String::from_utf8_lossy(&query_output.stdout);
    let stderr = String::from_utf8_lossy(&query_output.stderr);

    assert!(
        query_output.status.success(),
        "query mode should succeed. stdout: {}, stderr: {}",
        stdout,
        stderr
    );

    // Verify the output is valid JSON with expected structure
    let json: Value = serde_json::from_str(&stdout).expect("query output should be valid JSON");
    assert!(
        json.is_array(),
        "query output should be a JSON array of snapshots"
    );

    // Should have at least one snapshot (mock plugin)
    let snapshots = json.as_array().expect("snapshots array");
    assert!(!snapshots.is_empty(), "should have at least one snapshot");

    // Verify the mock plugin is present
    let has_mock = snapshots.iter().any(|s| {
        s.get("providerId")
            .map(|p| p.as_str() == Some("mock"))
            .unwrap_or(false)
    });
    assert!(has_mock, "query result should include mock plugin data");

    // Verify the default account is present on every snapshot
    assert!(
        snapshots.iter().all(|s| s.get("account")
            == Some(&serde_json::json!({"id": "default", "origin": "native", "isActive": true}))),
        "every query output snapshot must carry the default account"
    );

    // Verify daemon is still running after query
    assert_process_still_running(daemon.child_mut());

    daemon.terminate_gracefully();
}

#[test]
fn query_mode_plugins_connects_to_running_daemon() {
    let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let temp = tempfile::tempdir().expect("temp dir");
    let home_dir = temp.path().join("home");
    let app_data_dir = temp.path().join("app-data");

    fs::create_dir_all(&home_dir).expect("create HOME dir");
    fs::create_dir_all(&app_data_dir).expect("create app data dir");

    let mut daemon = DaemonProcess::spawn(&workspace_root, &home_dir, &app_data_dir);

    let endpoint_path = app_data_dir
        .join(RUNTIME_DIR_NAME)
        .join(DAEMON_ENDPOINT_FILE_NAME);
    wait_for_endpoint_file(&endpoint_path, daemon.child_mut());
    let endpoint_url = read_endpoint_url(&endpoint_path);
    wait_for_health_ok(&endpoint_url, daemon.child_mut());

    let daemon_bin = PathBuf::from(env!("CARGO_BIN_EXE_openusage-cli"));
    let query_output = Command::new(daemon_bin)
        .arg("query")
        .arg("--type")
        .arg("plugins")
        .arg("--test-mode")
        .arg("--app-data-dir")
        .arg(&app_data_dir)
        .env("HOME", &home_dir)
        .output()
        .expect("run query mode");

    let stdout = String::from_utf8_lossy(&query_output.stdout);
    let stderr = String::from_utf8_lossy(&query_output.stderr);

    assert!(
        query_output.status.success(),
        "query mode plugins should succeed. stdout: {}, stderr: {}",
        stdout,
        stderr
    );

    let json: Value = serde_json::from_str(&stdout).expect("query output should be valid JSON");
    let plugins = json
        .as_array()
        .expect("query output should be a JSON array");
    assert!(!plugins.is_empty(), "should return plugins metadata");
    assert!(
        plugins
            .iter()
            .any(|item| item.get("id").and_then(|id| id.as_str()) == Some("mock")),
        "query --type plugins should include mock plugin metadata"
    );

    daemon.terminate_gracefully();
}

#[test]
fn query_mode_config_connects_to_running_daemon() {
    let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let temp = tempfile::tempdir().expect("temp dir");
    let home_dir = temp.path().join("home");
    let app_data_dir = temp.path().join("app-data");

    fs::create_dir_all(&home_dir).expect("create HOME dir");
    fs::create_dir_all(&app_data_dir).expect("create app data dir");

    let mut daemon = DaemonProcess::spawn(&workspace_root, &home_dir, &app_data_dir);

    let endpoint_path = app_data_dir
        .join(RUNTIME_DIR_NAME)
        .join(DAEMON_ENDPOINT_FILE_NAME);
    wait_for_endpoint_file(&endpoint_path, daemon.child_mut());
    let endpoint_url = read_endpoint_url(&endpoint_path);
    wait_for_health_ok(&endpoint_url, daemon.child_mut());

    let daemon_bin = PathBuf::from(env!("CARGO_BIN_EXE_openusage-cli"));
    let query_output = Command::new(daemon_bin)
        .arg("query")
        .arg("--type")
        .arg("config")
        .arg("--test-mode")
        .arg("--app-data-dir")
        .arg(&app_data_dir)
        .env("HOME", &home_dir)
        .output()
        .expect("run query mode");

    let stdout = String::from_utf8_lossy(&query_output.stdout);
    let stderr = String::from_utf8_lossy(&query_output.stderr);

    assert!(
        query_output.status.success(),
        "query mode config should succeed. stdout: {}, stderr: {}",
        stdout,
        stderr
    );

    let query_json: Value =
        serde_json::from_str(&stdout).expect("query output should be valid JSON");

    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(2))
        .build()
        .expect("build HTTP client");
    let config_response = client
        .get(format!("{endpoint_url}/v1/config"))
        .send()
        .expect("send config request");
    assert_eq!(config_response.status(), reqwest::StatusCode::OK);
    let api_config_json: Value = config_response.json().expect("config response json");

    assert_eq!(query_json, api_config_json);

    daemon.terminate_gracefully();
}

#[test]
fn query_mode_with_state_reports_cache_when_daemon_response_is_used() {
    let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let temp = tempfile::tempdir().expect("temp dir");
    let home_dir = temp.path().join("home");
    let app_data_dir = temp.path().join("app-data");

    fs::create_dir_all(&home_dir).expect("create HOME dir");
    fs::create_dir_all(&app_data_dir).expect("create app data dir");

    let mut daemon = DaemonProcess::spawn(&workspace_root, &home_dir, &app_data_dir);

    let endpoint_path = app_data_dir
        .join(RUNTIME_DIR_NAME)
        .join(DAEMON_ENDPOINT_FILE_NAME);
    wait_for_endpoint_file(&endpoint_path, daemon.child_mut());
    let endpoint_url = read_endpoint_url(&endpoint_path);
    wait_for_health_ok(&endpoint_url, daemon.child_mut());

    let daemon_bin = PathBuf::from(env!("CARGO_BIN_EXE_openusage-cli"));
    let query_output = Command::new(daemon_bin)
        .arg("query")
        .arg("--with-state=true")
        .arg("--test-mode")
        .arg("--app-data-dir")
        .arg(&app_data_dir)
        .env("HOME", &home_dir)
        .output()
        .expect("run query mode");

    let stdout = String::from_utf8_lossy(&query_output.stdout);
    let stderr = String::from_utf8_lossy(&query_output.stderr);

    assert!(
        query_output.status.success(),
        "query mode with state should succeed. stdout: {}, stderr: {}",
        stdout,
        stderr
    );

    let json: Value = serde_json::from_str(&stdout).expect("query output should be valid JSON");
    assert_eq!(
        json["state"]["queryMode"],
        Value::String("cache".to_string())
    );

    let snapshots = json["data"].as_array().expect("data should be an array");
    assert!(!snapshots.is_empty(), "should have at least one snapshot");
    assert!(
        snapshots
            .iter()
            .any(|s| s.get("providerId").and_then(|id| id.as_str()) == Some("mock")),
        "query --with-state should include mock provider snapshot"
    );

    // Verify the default account on every wrapped data item
    assert!(
        snapshots.iter().all(|s| s.get("account")
            == Some(&serde_json::json!({"id": "default", "origin": "native", "isActive": true}))),
        "every daemon-backed --with-state snapshot must carry the default account"
    );

    daemon.terminate_gracefully();
}

#[test]
fn query_mode_use_daemon_false_skips_daemon_and_reports_direct_with_state() {
    let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let temp = tempfile::tempdir().expect("temp dir");
    let home_dir = temp.path().join("home");
    let app_data_dir = temp.path().join("app-data");

    fs::create_dir_all(&home_dir).expect("create HOME dir");
    fs::create_dir_all(&app_data_dir).expect("create app data dir");

    let mut daemon = DaemonProcess::spawn(&workspace_root, &home_dir, &app_data_dir);

    let endpoint_path = app_data_dir
        .join(RUNTIME_DIR_NAME)
        .join(DAEMON_ENDPOINT_FILE_NAME);
    wait_for_endpoint_file(&endpoint_path, daemon.child_mut());
    let endpoint_url = read_endpoint_url(&endpoint_path);
    wait_for_health_ok(&endpoint_url, daemon.child_mut());

    let daemon_bin = PathBuf::from(env!("CARGO_BIN_EXE_openusage-cli"));
    let plugins_dir = workspace_root.join("vendor/crossusage/plugins");
    let query_output = Command::new(daemon_bin)
        .arg("query")
        .arg("--use-daemon=false")
        .arg("--with-state")
        .arg("--test-mode")
        .arg("--plugins-dir")
        .arg(&plugins_dir)
        .arg("--enabled-plugins")
        .arg("mock")
        .arg("--app-data-dir")
        .arg(&app_data_dir)
        .arg("--log-level=info")
        .env("HOME", &home_dir)
        .output()
        .expect("run query mode");

    let stdout = String::from_utf8_lossy(&query_output.stdout);
    let stderr = String::from_utf8_lossy(&query_output.stderr);

    assert!(
        query_output.status.success(),
        "query mode with --use-daemon=false should succeed. stdout: {}, stderr: {}",
        stdout,
        stderr
    );

    let json: Value = serde_json::from_str(&stdout).expect("query output should be valid JSON");
    assert_eq!(
        json["state"]["queryMode"],
        Value::String("direct".to_string())
    );

    // Verify the default account on every direct-execution wrapped data item
    if let Some(data) = json["data"].as_array()
        && !data.is_empty()
    {
        assert!(
            data.iter().all(|s| s.get("account")
                == Some(
                    &serde_json::json!({"id": "default", "origin": "native", "isActive": true})
                )),
            "every forced-direct --with-state snapshot must carry the default account"
        );
    }

    assert!(
        stderr.contains("query daemon discovery disabled (--use-daemon=false)"),
        "expected explicit skip-daemon log message. stderr: {}",
        stderr
    );

    daemon.terminate_gracefully();
}

#[test]
fn query_mode_falls_back_to_local_execution_when_no_daemon() {
    let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let temp = tempfile::tempdir().expect("temp dir");
    let home_dir = temp.path().join("home");
    let app_data_dir = temp.path().join("app-data");

    fs::create_dir_all(&home_dir).expect("create HOME dir");
    fs::create_dir_all(&app_data_dir).expect("create app data dir");

    // No daemon running - query should fall back to local plugin execution
    let daemon_bin = PathBuf::from(env!("CARGO_BIN_EXE_openusage-cli"));
    let plugins_dir = workspace_root.join("vendor/crossusage/plugins");

    let query_output = Command::new(daemon_bin)
        .arg("query")
        .arg("--test-mode")
        .arg("--plugins-dir")
        .arg(&plugins_dir)
        .arg("--enabled-plugins")
        .arg("mock")
        .arg("--app-data-dir")
        .arg(&app_data_dir)
        .env("HOME", &home_dir)
        .output()
        .expect("run query mode");

    let stdout = String::from_utf8_lossy(&query_output.stdout);
    let stderr = String::from_utf8_lossy(&query_output.stderr);

    assert!(
        query_output.status.success(),
        "query mode should succeed even without daemon. stdout: {}, stderr: {}",
        stdout,
        stderr
    );

    // Verify the output is valid JSON with expected structure
    let json: Value = serde_json::from_str(&stdout).expect("query output should be valid JSON");
    assert!(
        json.is_array(),
        "query output should be a JSON array of snapshots"
    );

    // Verify we got plugin data from local execution
    let snapshots = json.as_array().expect("snapshots array");
    assert!(
        !snapshots.is_empty(),
        "should have at least one snapshot from local execution"
    );

    // Verify the default account on every local fallback snapshot
    assert!(
        snapshots.iter().all(|s| s.get("account")
            == Some(&serde_json::json!({"id": "default", "origin": "native", "isActive": true}))),
        "every local fallback snapshot must carry the default account"
    );
}

#[test]
fn query_mode_plugins_falls_back_to_local_generation_when_no_daemon() {
    let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let temp = tempfile::tempdir().expect("temp dir");
    let home_dir = temp.path().join("home");
    let app_data_dir = temp.path().join("app-data");

    fs::create_dir_all(&home_dir).expect("create HOME dir");
    fs::create_dir_all(&app_data_dir).expect("create app data dir");

    let daemon_bin = PathBuf::from(env!("CARGO_BIN_EXE_openusage-cli"));
    let plugins_dir = workspace_root.join("vendor/crossusage/plugins");

    let query_output = Command::new(daemon_bin)
        .arg("query")
        .arg("--type")
        .arg("plugins")
        .arg("--test-mode")
        .arg("--plugins-dir")
        .arg(&plugins_dir)
        .arg("--enabled-plugins")
        .arg("mock")
        .arg("--app-data-dir")
        .arg(&app_data_dir)
        .env("HOME", &home_dir)
        .output()
        .expect("run query mode");

    let stdout = String::from_utf8_lossy(&query_output.stdout);
    let stderr = String::from_utf8_lossy(&query_output.stderr);

    assert!(
        query_output.status.success(),
        "query mode plugins should succeed without daemon. stdout: {}, stderr: {}",
        stdout,
        stderr
    );

    let json: Value = serde_json::from_str(&stdout).expect("query output should be valid JSON");
    let plugins = json
        .as_array()
        .expect("query output should be a JSON array");
    assert!(
        plugins
            .iter()
            .any(|item| item.get("id").and_then(|id| id.as_str()) == Some("mock")),
        "query --type plugins local fallback should include mock plugin metadata"
    );
}

#[test]
fn query_mode_config_falls_back_to_local_generation_when_no_daemon() {
    let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let temp = tempfile::tempdir().expect("temp dir");
    let home_dir = temp.path().join("home");
    let app_data_dir = temp.path().join("app-data");

    fs::create_dir_all(&home_dir).expect("create HOME dir");
    fs::create_dir_all(&app_data_dir).expect("create app data dir");

    let daemon_bin = PathBuf::from(env!("CARGO_BIN_EXE_openusage-cli"));
    let plugins_dir = workspace_root.join("vendor/crossusage/plugins");

    let query_output = Command::new(daemon_bin)
        .arg("query")
        .arg("--type")
        .arg("config")
        .arg("--test-mode")
        .arg("--plugins-dir")
        .arg(&plugins_dir)
        .arg("--enabled-plugins")
        .arg("mock")
        .arg("--app-data-dir")
        .arg(&app_data_dir)
        .env("HOME", &home_dir)
        .output()
        .expect("run query mode");

    let stdout = String::from_utf8_lossy(&query_output.stdout);
    let stderr = String::from_utf8_lossy(&query_output.stderr);

    assert!(
        query_output.status.success(),
        "query mode config should succeed without daemon. stdout: {}, stderr: {}",
        stdout,
        stderr
    );

    let config_json: Value =
        serde_json::from_str(&stdout).expect("query output should be valid JSON object");
    let plugins_dir_string = plugins_dir
        .to_str()
        .expect("plugins dir should be valid UTF-8")
        .to_string();
    let app_data_dir_string = app_data_dir
        .to_str()
        .expect("app data dir should be valid UTF-8")
        .to_string();

    assert_eq!(config_json["host"], "127.0.0.1");
    assert_eq!(config_json["port"], 0);
    assert_eq!(config_json["serviceMode"], "standalone");
    assert_eq!(config_json["existingInstancePolicy"], "error");
    assert_eq!(config_json["enabledPlugins"], serde_json::json!(["mock"]));
    assert_eq!(
        config_json["availablePlugins"]["active"],
        serde_json::json!(["mock"])
    );
    let inactive = config_json["availablePlugins"]["inactive"]
        .as_array()
        .expect("availablePlugins.inactive should be an array");
    let inactive_ids: Vec<&str> = inactive.iter().filter_map(Value::as_str).collect();
    assert!(inactive_ids.contains(&"claude"));
    assert!(inactive_ids.contains(&"codex"));
    assert!(inactive_ids.contains(&"cursor"));
    assert!(!inactive_ids.contains(&"mock"));
    assert_eq!(config_json["pluginsDir"], plugins_dir_string);
    assert_eq!(config_json["appDataDir"], app_data_dir_string);
    assert_eq!(config_json["refreshIntervalSecs"], 180);
    assert_eq!(config_json["aggressiveRefreshIntervalSecs"], 10);
}

#[test]
fn query_mode_plugins_with_state_reports_direct_when_local_fallback_is_used() {
    let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let temp = tempfile::tempdir().expect("temp dir");
    let home_dir = temp.path().join("home");
    let app_data_dir = temp.path().join("app-data");

    fs::create_dir_all(&home_dir).expect("create HOME dir");
    fs::create_dir_all(&app_data_dir).expect("create app data dir");

    let daemon_bin = PathBuf::from(env!("CARGO_BIN_EXE_openusage-cli"));
    let plugins_dir = workspace_root.join("vendor/crossusage/plugins");

    let query_output = Command::new(daemon_bin)
        .arg("query")
        .arg("--type")
        .arg("plugins")
        .arg("--with-state")
        .arg("--test-mode")
        .arg("--plugins-dir")
        .arg(&plugins_dir)
        .arg("--enabled-plugins")
        .arg("mock")
        .arg("--app-data-dir")
        .arg(&app_data_dir)
        .env("HOME", &home_dir)
        .output()
        .expect("run query mode");

    let stdout = String::from_utf8_lossy(&query_output.stdout);
    let stderr = String::from_utf8_lossy(&query_output.stderr);

    assert!(
        query_output.status.success(),
        "query mode plugins with state should succeed without daemon. stdout: {}, stderr: {}",
        stdout,
        stderr
    );

    let json: Value = serde_json::from_str(&stdout).expect("query output should be valid JSON");
    assert_eq!(
        json["state"]["queryMode"],
        Value::String("direct".to_string())
    );

    let plugins = json["data"].as_array().expect("data should be an array");
    assert!(
        plugins
            .iter()
            .any(|item| item.get("id").and_then(|id| id.as_str()) == Some("mock")),
        "query --type plugins --with-state local fallback should include mock plugin metadata"
    );
}

#[test]
fn query_mode_falls_back_when_daemon_endpoint_file_exists_but_daemon_dead() {
    let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let temp = tempfile::tempdir().expect("temp dir");
    let home_dir = temp.path().join("home");
    let app_data_dir = temp.path().join("app-data");

    fs::create_dir_all(&home_dir).expect("create HOME dir");
    fs::create_dir_all(&app_data_dir).expect("create app data dir");

    // Create a stale endpoint file pointing to a non-existent daemon
    let runtime_dir = app_data_dir.join(RUNTIME_DIR_NAME);
    fs::create_dir_all(&runtime_dir).expect("create runtime dir");
    let endpoint_path = runtime_dir.join(DAEMON_ENDPOINT_FILE_NAME);
    fs::write(&endpoint_path, "http://127.0.0.1:1\n").expect("write stale endpoint file");

    // Query should fail to connect, then fall back to local execution
    let daemon_bin = PathBuf::from(env!("CARGO_BIN_EXE_openusage-cli"));
    let plugins_dir = workspace_root.join("vendor/crossusage/plugins");

    let query_output = Command::new(daemon_bin)
        .arg("query")
        .arg("--test-mode")
        .arg("--plugins-dir")
        .arg(&plugins_dir)
        .arg("--enabled-plugins")
        .arg("mock")
        .arg("--app-data-dir")
        .arg(&app_data_dir)
        .arg("--log-level=info")
        .env("HOME", &home_dir)
        .output()
        .expect("run query mode");

    let stdout = String::from_utf8_lossy(&query_output.stdout);
    let stderr = String::from_utf8_lossy(&query_output.stderr);

    assert!(
        query_output.status.success(),
        "query mode should succeed with fallback. stdout: {}, stderr: {}",
        stdout,
        stderr
    );

    // Verify the output is valid JSON with expected structure
    let json: Value = serde_json::from_str(&stdout).expect("query output should be valid JSON");
    assert!(
        json.is_array(),
        "query output should be a JSON array of snapshots"
    );

    // Should have gotten data from local execution
    let snapshots = json.as_array().expect("snapshots array");
    assert!(
        !snapshots.is_empty(),
        "should have at least one snapshot from local execution"
    );

    // Verify the default account on every local fallback snapshot
    assert!(
        snapshots.iter().all(|s| s.get("account")
            == Some(&serde_json::json!({"id": "default", "origin": "native", "isActive": true}))),
        "every stale-daemon fallback snapshot must carry the default account"
    );

    // Verify fallback message is in logs
    assert!(
        stderr.contains("falling back to local plugin execution"),
        "should log fallback message. stderr: {}",
        stderr
    );
}

#[test]
fn daemon_ignore_policy_does_not_publish_discovery_endpoint_file() {
    let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let temp = tempfile::tempdir().expect("temp dir");
    let home_dir = temp.path().join("home");
    let app_data_dir = temp.path().join("app-data");

    fs::create_dir_all(&home_dir).expect("create HOME dir");
    fs::create_dir_all(&app_data_dir).expect("create app data dir");

    let mut daemon = DaemonProcess::spawn_with_existing_policy(
        &workspace_root,
        &home_dir,
        &app_data_dir,
        "ignore",
    );

    thread::sleep(Duration::from_millis(500));
    assert_process_still_running(daemon.child_mut());

    let endpoint_path = app_data_dir
        .join(RUNTIME_DIR_NAME)
        .join(DAEMON_ENDPOINT_FILE_NAME);
    assert!(
        !endpoint_path.exists(),
        "ignore policy must not publish daemon endpoint file"
    );

    daemon.terminate_gracefully();
}

#[test]
fn daemon_mode_errors_when_existing_instance_is_already_running_by_default() {
    let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let temp = tempfile::tempdir().expect("temp dir");
    let home_dir = temp.path().join("home");
    let app_data_dir = temp.path().join("app-data");

    fs::create_dir_all(&home_dir).expect("create HOME dir");
    fs::create_dir_all(&app_data_dir).expect("create app data dir");

    let mut daemon = DaemonProcess::spawn(&workspace_root, &home_dir, &app_data_dir);
    let endpoint_path = app_data_dir
        .join(RUNTIME_DIR_NAME)
        .join(DAEMON_ENDPOINT_FILE_NAME);
    wait_for_endpoint_file(&endpoint_path, daemon.child_mut());
    let endpoint_url = read_endpoint_url(&endpoint_path);
    wait_for_health_ok(&endpoint_url, daemon.child_mut());

    let daemon_bin = PathBuf::from(env!("CARGO_BIN_EXE_openusage-cli"));
    let plugins_dir = workspace_root.join("vendor/crossusage/plugins");
    let output = Command::new(daemon_bin)
        .arg("run-daemon")
        .arg("--test-mode")
        .arg("--plugins-dir")
        .arg(&plugins_dir)
        .arg("--enabled-plugins")
        .arg("mock")
        .arg("--app-data-dir")
        .arg(&app_data_dir)
        .env("HOME", &home_dir)
        .output()
        .expect("run daemon mode with existing instance");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success(),
        "daemon mode should fail when instance already exists. stderr: {}",
        stderr
    );
    assert!(
        stderr.contains("--existing-instance=replace"),
        "stderr must suggest replace policy. stderr: {}",
        stderr
    );
    assert!(
        stderr.contains("--existing-instance=ignore"),
        "stderr must suggest ignore policy. stderr: {}",
        stderr
    );

    assert_process_still_running(daemon.child_mut());
    daemon.terminate_gracefully();
}

#[test]
fn daemon_replace_policy_replaces_running_standalone_instance() {
    let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let temp = tempfile::tempdir().expect("temp dir");
    let home_dir = temp.path().join("home");
    let app_data_dir = temp.path().join("app-data");

    fs::create_dir_all(&home_dir).expect("create HOME dir");
    fs::create_dir_all(&app_data_dir).expect("create app data dir");

    let mut old_daemon = DaemonProcess::spawn(&workspace_root, &home_dir, &app_data_dir);
    let endpoint_path = app_data_dir
        .join(RUNTIME_DIR_NAME)
        .join(DAEMON_ENDPOINT_FILE_NAME);
    wait_for_endpoint_file(&endpoint_path, old_daemon.child_mut());
    let old_endpoint_url = read_endpoint_url(&endpoint_path);
    wait_for_health_ok(&old_endpoint_url, old_daemon.child_mut());

    let daemon_bin = PathBuf::from(env!("CARGO_BIN_EXE_openusage-cli"));
    let plugins_dir = workspace_root.join("vendor/crossusage/plugins");
    let output = Command::new(daemon_bin)
        .arg("run-daemon")
        .arg("--existing-instance")
        .arg("replace")
        .arg("--test-mode")
        .arg("--plugins-dir")
        .arg(&plugins_dir)
        .arg("--enabled-plugins")
        .arg("mock")
        .arg("--app-data-dir")
        .arg(&app_data_dir)
        .env("HOME", &home_dir)
        .output()
        .expect("run daemon replacement mode");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "daemon replace mode should succeed. stderr: {}",
        stderr
    );

    wait_for_process_exit_success(old_daemon.child_mut());

    wait_for_endpoint_file_without_process_check(&endpoint_path);
    let new_endpoint_url = read_endpoint_url(&endpoint_path);
    wait_for_health_ok_without_process_check(&new_endpoint_url);

    shutdown_daemon_via_http(&new_endpoint_url);
    wait_for_endpoint_file_removal(&endpoint_path);
}

#[test]
fn daemon_replace_policy_requests_restart_for_systemd_managed_instance() {
    let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let temp = tempfile::tempdir().expect("temp dir");
    let home_dir = temp.path().join("home");
    let app_data_dir = temp.path().join("app-data");

    fs::create_dir_all(&home_dir).expect("create HOME dir");
    fs::create_dir_all(&app_data_dir).expect("create app data dir");

    let mut old_daemon = DaemonProcess::spawn_with_options(
        &workspace_root,
        &home_dir,
        &app_data_dir,
        "error",
        "systemd",
    );
    let endpoint_path = app_data_dir
        .join(RUNTIME_DIR_NAME)
        .join(DAEMON_ENDPOINT_FILE_NAME);
    wait_for_endpoint_file(&endpoint_path, old_daemon.child_mut());
    let endpoint_url = read_endpoint_url(&endpoint_path);
    wait_for_health_ok(&endpoint_url, old_daemon.child_mut());

    // Subscribe after initial publication, before the restart can replace this file.
    let (publication_tx, publication_rx) = std::sync::mpsc::channel();
    let mut publication_watcher = notify::recommended_watcher(move |event| {
        let _ = publication_tx.send(event);
    })
    .expect("create endpoint publication watcher");
    publication_watcher
        .watch(
            endpoint_path.parent().expect("endpoint directory"),
            RecursiveMode::NonRecursive,
        )
        .expect("watch endpoint directory");

    let daemon_bin = PathBuf::from(env!("CARGO_BIN_EXE_openusage-cli"));
    let plugins_dir = workspace_root.join("vendor/crossusage/plugins");
    let output = Command::new(daemon_bin)
        .arg("run-daemon")
        .arg("--existing-instance")
        .arg("replace")
        .arg("--test-mode")
        .arg("--plugins-dir")
        .arg(&plugins_dir)
        .arg("--enabled-plugins")
        .arg("mock")
        .arg("--app-data-dir")
        .arg(&app_data_dir)
        .env("HOME", &home_dir)
        .output()
        .expect("run daemon replacement mode for systemd instance");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "daemon replace mode should succeed for systemd instance. stderr: {}",
        stderr
    );
    assert!(
        stdout.contains("will self-restart"),
        "stdout must mention self-restart hint. stdout: {}",
        stdout
    );

    wait_for_endpoint_publication(&endpoint_path, &publication_rx);
    let restarted_endpoint_url = read_endpoint_url(&endpoint_path);
    wait_for_health_ok(&restarted_endpoint_url, old_daemon.child_mut());
    shutdown_daemon_via_http(&restarted_endpoint_url);
    wait_for_endpoint_file_removal(&endpoint_path);
}

fn spawn_probe_free_lifecycle_daemon(
    home: &Path,
    app_data: &Path,
    service_mode: &str,
    notify_socket: Option<&Path>,
) -> DaemonProcess {
    let workspace = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    fs::create_dir_all(home).expect("create lifecycle HOME");
    fs::create_dir_all(app_data).expect("create lifecycle app data");
    let mut command = Command::new(env!("CARGO_BIN_EXE_openusage-cli"));
    command
        .args([
            "run-daemon",
            "--daemon-child",
            "--host",
            "127.0.0.1",
            "--port",
            "0",
            "--refresh-interval-secs",
            "0",
            "--test-mode",
            "--enabled-plugins",
            "mock",
            "--enabled-auth-sources",
            "{default: []}",
            "--log-level",
            "debug",
            "--service-mode",
            service_mode,
        ])
        .arg("--plugins-dir")
        .arg(workspace.join("vendor/crossusage/plugins"))
        .arg("--plugin-overrides-dir")
        .arg(workspace.join("plugin-overrides"))
        .arg("--app-data-dir")
        .arg(app_data)
        .env("HOME", home)
        .env("CODEX_HOME", home.join(".codex"))
        .env_remove("NOTIFY_SOCKET")
        .env_remove("WATCHDOG_USEC")
        .env_remove("WATCHDOG_PID")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(fs::File::create(home.join("daemon.log")).expect("create lifecycle log"));
    for (name, relative) in [
        ("XDG_CONFIG_HOME", ".config"),
        ("XDG_DATA_HOME", ".local/share"),
        ("XDG_CACHE_HOME", ".cache"),
        ("XDG_STATE_HOME", ".local/state"),
        ("XDG_RUNTIME_DIR", ".run"),
        ("TMPDIR", "tmp"),
        ("TEMPDIR", "tmp"),
    ] {
        let path = home.join(relative);
        fs::create_dir_all(&path).expect("create lifecycle environment directory");
        command.env(name, path);
    }
    if let Some(socket) = notify_socket {
        command
            .env("NOTIFY_SOCKET", socket)
            .env("WATCHDOG_USEC", "1000000");
    }
    DaemonProcess {
        child: command.spawn().expect("spawn probe-free lifecycle daemon"),
        terminated: false,
    }
}

#[test]
fn daemon_probe_free_external_health_then_signal_or_http_stop_cleans_discovery() {
    for signal in [true, false] {
        let temp = tempfile::tempdir().expect("lifecycle fixture");
        let home = temp.path().join("home");
        let app_data = temp.path().join("app-data");
        let mut daemon = spawn_probe_free_lifecycle_daemon(&home, &app_data, "standalone", None);
        let endpoint_path = app_data
            .join(RUNTIME_DIR_NAME)
            .join(DAEMON_ENDPOINT_FILE_NAME);
        wait_for_endpoint_file(&endpoint_path, daemon.child_mut());
        let endpoint = read_endpoint_url(&endpoint_path);
        wait_for_health_ok(&endpoint, daemon.child_mut());
        if signal {
            daemon.terminate_gracefully();
        } else {
            shutdown_daemon_via_http(&endpoint);
            wait_for_process_exit_success(daemon.child_mut());
            daemon.terminated = true;
        }
        assert!(!endpoint_path.exists(), "stop must remove owned discovery");
        eprintln!(
            "probe-free lifecycle signal={signal}:\n{}",
            fs::read_to_string(home.join("daemon.log")).expect("read lifecycle log")
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn daemon_probe_free_systemd_restart_keeps_reloading_ready_watchdog_and_stopping() {
    use std::os::unix::net::UnixDatagram;
    let temp = tempfile::tempdir().expect("systemd lifecycle fixture");
    // Keep the Unix socket basename short enough for sockaddr_un.
    let socket_path = temp.path().join("notify");
    let socket = UnixDatagram::bind(&socket_path).expect("bind synthetic systemd socket");
    socket
        .set_read_timeout(Some(STARTUP_TIMEOUT))
        .expect("notification timeout");
    let home = temp.path().join("home");
    let app_data = temp.path().join("app-data");
    let mut daemon =
        spawn_probe_free_lifecycle_daemon(&home, &app_data, "systemd", Some(&socket_path));
    let endpoint_path = app_data
        .join(RUNTIME_DIR_NAME)
        .join(DAEMON_ENDPOINT_FILE_NAME);
    wait_for_endpoint_file(&endpoint_path, daemon.child_mut());
    let endpoint = read_endpoint_url(&endpoint_path);
    wait_for_health_ok(&endpoint, daemon.child_mut());
    let response = reqwest::blocking::Client::new()
        .post(format!("{endpoint}/v1/restart"))
        .send()
        .expect("request restart after external health");
    assert!(response.status().is_success());
    drop(response);

    let mut notifications = Vec::new();
    let mut receive_until = |expected: &str, forbidden: &[&str]| {
        let deadline = Instant::now() + STARTUP_TIMEOUT;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            assert!(
                !remaining.is_zero(),
                "timed out waiting for {expected}: {notifications:?}"
            );
            socket
                .set_read_timeout(Some(remaining))
                .expect("notification deadline");
            let mut buf = [0; 4096];
            let count = socket
                .recv(&mut buf)
                .expect("receive lifecycle notification");
            let message = String::from_utf8(buf[..count].to_vec()).expect("notification UTF-8");
            for forbidden in forbidden {
                assert!(
                    !message.lines().any(|line| line == *forbidden),
                    "unexpected {forbidden} while waiting for {expected}: {message}"
                );
            }
            let found = message.lines().any(|line| line == expected);
            notifications.push(message);
            if found {
                break;
            }
        }
    };
    receive_until("RELOADING=1", &["STOPPING=1"]);
    receive_until("READY=1", &["STOPPING=1", "WATCHDOG=1"]);
    receive_until("WATCHDOG=1", &["STOPPING=1", "RELOADING=1"]);
    let restarted_endpoint = read_endpoint_url(&endpoint_path);
    wait_for_health_ok(&restarted_endpoint, daemon.child_mut());
    shutdown_daemon_via_http(&restarted_endpoint);
    receive_until("STOPPING=1", &["RELOADING=1"]);
    wait_for_process_exit_success(daemon.child_mut());
    daemon.terminated = true;
    assert!(
        !endpoint_path.exists(),
        "systemd stop must remove discovery"
    );
    eprintln!(
        "systemd datagrams: {notifications:?}\n{}",
        fs::read_to_string(home.join("daemon.log")).expect("read lifecycle log")
    );
}

fn hold_incomplete_probe_body(endpoint: &str) -> std::net::TcpStream {
    use std::io::{Read, Write};
    let authority = endpoint
        .strip_prefix("http://")
        .expect("local HTTP endpoint");
    let mut stream = std::net::TcpStream::connect(authority).expect("open incomplete probe");
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    write!(stream,"POST /v1/probe HTTP/1.1\r\nHost: {authority}\r\nContent-Type: application/json\r\nContent-Length: 1000\r\nExpect: 100-continue\r\n\r\n").unwrap();
    stream.flush().unwrap();
    let mut response = Vec::new();
    while !response.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        stream
            .read_exact(&mut byte)
            .expect("server must start reading the body");
        response.push(byte[0]);
        assert!(response.len() < 4096, "unexpected interim response");
    }
    assert!(
        response.starts_with(b"HTTP/1.1 100 Continue"),
        "{}",
        String::from_utf8_lossy(&response)
    );
    stream.write_all(b"{\"pluginIds\":").unwrap();
    stream.flush().unwrap();
    stream
}

fn incomplete_http_body_lifecycle_case(restart: bool) {
    let temp = tempfile::tempdir().expect("bounded HTTP drain fixture");
    let home = temp.path().join("home");
    let app_data = temp.path().join("app-data");
    let mut daemon = spawn_probe_free_lifecycle_daemon(&home, &app_data, "standalone", None);
    let endpoint_path = app_data
        .join(RUNTIME_DIR_NAME)
        .join(DAEMON_ENDPOINT_FILE_NAME);
    wait_for_endpoint_file(&endpoint_path, daemon.child_mut());
    let endpoint = read_endpoint_url(&endpoint_path);
    wait_for_health_ok(&endpoint, daemon.child_mut());
    let held_body = hold_incomplete_probe_body(&endpoint);
    let (events_tx, events_rx) = std::sync::mpsc::channel();
    let mut watcher = notify::recommended_watcher(move |event| {
        let _ = events_tx.send(event);
    })
    .unwrap();
    watcher
        .watch(endpoint_path.parent().unwrap(), RecursiveMode::NonRecursive)
        .unwrap();
    let started = Instant::now();
    let response = reqwest::blocking::Client::new()
        .post(format!(
            "{endpoint}/v1/{}",
            if restart { "restart" } else { "shutdown" }
        ))
        .send()
        .expect("request lifecycle change with an incomplete body still held");
    assert!(response.status().is_success());
    drop(response);
    if restart {
        wait_for_endpoint_publication(&endpoint_path, &events_rx);
        assert!(
            started.elapsed() < Duration::from_secs(8),
            "restart exceeded its five-second drain plus startup margin"
        );
        let endpoint = read_endpoint_url(&endpoint_path);
        wait_for_health_ok(&endpoint, daemon.child_mut());
        shutdown_daemon_via_http(&endpoint);
    }
    wait_for_process_exit_success(daemon.child_mut());
    if !restart {
        assert!(
            started.elapsed() < Duration::from_secs(8),
            "stop exceeded its five-second drain plus scheduling margin"
        );
    }
    daemon.terminated = true;
    assert!(!endpoint_path.exists());
    let log = fs::read_to_string(home.join("daemon.log")).unwrap();
    assert!(
        log.contains("five seconds"),
        "the held body must exercise the actual drain deadline: {log}"
    );
    drop(held_body);
}

#[test]
fn daemon_stop_bounds_incomplete_http_body_drain() {
    incomplete_http_body_lifecycle_case(false);
}

#[test]
fn daemon_restart_reexecutes_while_incomplete_http_body_is_held() {
    incomplete_http_body_lifecycle_case(true);
}

fn spawn_synthetic_lifecycle_daemon(
    home: &Path,
    app_data: &Path,
    id: &str,
    script: &str,
    override_source: &str,
) -> DaemonProcess {
    let plugins = home.join("plugins");
    let plugin = plugins.join(id);
    let overrides = home.join("overrides");
    fs::create_dir_all(&plugin).unwrap();
    fs::create_dir_all(&overrides).unwrap();
    fs::create_dir_all(app_data).unwrap();
    fs::write(
        plugin.join("plugin.json"),
        serde_json::json!({
            "schemaVersion":1,"id":id,"name":"Synthetic lifecycle fixture","version":"1",
            "entry":"plugin.js","icon":"icon.svg","lines":[]
        })
        .to_string(),
    )
    .unwrap();
    fs::write(plugin.join("plugin.js"), script).unwrap();
    fs::write(
        plugin.join("icon.svg"),
        "<svg xmlns=\"http://www.w3.org/2000/svg\"/>",
    )
    .unwrap();
    fs::write(overrides.join(format!("{id}.js")), override_source).unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_openusage-cli"));
    command
        .args([
            "run-daemon",
            "--daemon-child",
            "--host",
            "127.0.0.1",
            "--port",
            "0",
            "--refresh-interval-secs",
            "0",
            "--enabled-plugins",
            id,
            "--enabled-auth-sources",
            "{default: [native]}",
            "--log-level",
            "debug",
            "--service-mode",
            "standalone",
        ])
        .arg("--plugins-dir")
        .arg(plugins)
        .arg("--plugin-overrides-dir")
        .arg(overrides)
        .arg("--app-data-dir")
        .arg(app_data)
        .env_clear()
        .env("HOME", home)
        .env("PATH", home.join("bin"))
        .env("CODEX_HOME", home.join(".codex"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(fs::File::create(home.join("daemon.log")).unwrap());
    for (name, relative) in [
        ("XDG_CONFIG_HOME", ".config"),
        ("XDG_DATA_HOME", ".local/share"),
        ("XDG_CACHE_HOME", ".cache"),
        ("XDG_STATE_HOME", ".local/state"),
        ("XDG_RUNTIME_DIR", ".run"),
        ("TMPDIR", "tmp"),
        ("TEMPDIR", "tmp"),
    ] {
        let path = home.join(relative);
        fs::create_dir_all(&path).unwrap();
        command.env(name, path);
    }
    fs::create_dir_all(home.join(".codex")).unwrap();
    DaemonProcess {
        child: command.spawn().expect("start synthetic lifecycle daemon"),
        terminated: false,
    }
}

fn blocked_native_probe_lifecycle_case(restart: bool) {
    use std::io::Read;
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().join("home");
    let app_data = temp.path().join("app-data");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let script = format!(
        r#"
        var probes = 0;
        globalThis.__openusage_plugin = {{ probe(ctx) {{
            if (++probes === 2) ctx.host.http.request({{method:'GET',url:{url},timeoutMs:60000}});
            return {{lines:[{{type:'text',label:'Probe',value:String(probes)}}]}};
        }} }};
    "#,
        url = serde_json::json!(format!("http://{}/held", listener.local_addr().unwrap()))
    );
    let mut daemon =
        spawn_synthetic_lifecycle_daemon(&home, &app_data, "drain-fixture", &script, "");
    let endpoint_path = home
        .join(".run")
        .join("openusage-cli")
        .join(RUNTIME_DIR_NAME)
        .join(DAEMON_ENDPOINT_FILE_NAME);
    let startup = Instant::now() + STARTUP_TIMEOUT;
    while !endpoint_path.exists() {
        assert_process_still_running(daemon.child_mut());
        assert!(
            Instant::now() < startup,
            "synthetic daemon startup stalled: {}",
            fs::read_to_string(home.join("daemon.log")).unwrap()
        );
        thread::sleep(Duration::from_millis(20));
    }
    let endpoint = read_endpoint_url(&endpoint_path);
    wait_for_health_ok(&endpoint, daemon.child_mut());
    let request_url = format!("{endpoint}/v1/usage?refresh=true");
    let caller = thread::spawn(move || {
        reqwest::blocking::Client::builder()
            .timeout(STARTUP_TIMEOUT)
            .build()
            .unwrap()
            .get(request_url)
            .send()
    });
    let deadline = Instant::now() + STARTUP_TIMEOUT;
    let mut held = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(
                    Instant::now() < deadline,
                    "owner never entered the synthetic HTTP operation"
                );
                thread::sleep(Duration::from_millis(5));
            }
            Err(error) => panic!("synthetic accept failed: {error}"),
        }
    };
    held.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let mut request = Vec::new();
    while !request.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        held.read_exact(&mut byte).unwrap();
        request.push(byte[0]);
    }
    assert!(request.starts_with(b"GET /held HTTP/1.1"));
    let (events_tx, events_rx) = std::sync::mpsc::channel();
    let mut watcher = notify::recommended_watcher(move |event| {
        let _ = events_tx.send(event);
    })
    .unwrap();
    watcher
        .watch(endpoint_path.parent().unwrap(), RecursiveMode::NonRecursive)
        .unwrap();
    let started = Instant::now();
    let response = reqwest::blocking::Client::new()
        .post(format!(
            "{endpoint}/v1/{}",
            if restart { "restart" } else { "shutdown" }
        ))
        .send()
        .unwrap();
    assert!(response.status().is_success());
    drop(response);
    if restart {
        wait_for_endpoint_publication(&endpoint_path, &events_rx);
        assert!(started.elapsed() < Duration::from_secs(8));
        let endpoint = read_endpoint_url(&endpoint_path);
        wait_for_health_ok(&endpoint, daemon.child_mut());
        shutdown_daemon_via_http(&endpoint);
    }
    wait_for_process_exit_success(daemon.child_mut());
    if !restart {
        assert!(started.elapsed() < Duration::from_secs(8));
    }
    daemon.terminated = true;
    let response = caller
        .join()
        .unwrap()
        .expect("the refresh waiter should be released before owner interruption");
    assert_eq!(
        response.status(),
        reqwest::StatusCode::INTERNAL_SERVER_ERROR
    );
    drop(response);
    let mut byte = [0];
    match held.read(&mut byte) {
        Ok(0) => {}
        Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {}
        result => panic!(
            "process completion must interrupt the held native socket without a server response: {result:?}"
        ),
    }
    assert!(
        fs::read_to_string(home.join("daemon.log"))
            .unwrap()
            .contains("five seconds")
    );
}

#[test]
fn daemon_stop_interrupts_unfinished_native_probe_after_the_drain_deadline() {
    blocked_native_probe_lifecycle_case(false);
}

#[test]
fn daemon_restart_reexecutes_with_unfinished_native_probe() {
    blocked_native_probe_lifecycle_case(true);
}

#[test]
fn daemon_owner_panic_exits_unsuccessfully_with_a_visible_error() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().join("home");
    let app_data = temp.path().join("app-data");
    let mut daemon = spawn_synthetic_lifecycle_daemon(
        &home,
        &app_data,
        "drain-fixture",
        "globalThis.__openusage_plugin = {probe(){return {lines:[]};}};",
        "globalThis.__openusage_function_overrides = {functions:new Array(2147483648)};",
    );
    let deadline = Instant::now() + SHUTDOWN_TIMEOUT;
    let status = loop {
        if let Some(status) = daemon.child_mut().try_wait().unwrap() {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "the fatal owner failure did not terminate the actual executable"
        );
        thread::sleep(Duration::from_millis(20));
    };
    daemon.terminated = true;
    assert!(
        !status.success(),
        "owner panic must not be reported as normal completion"
    );
    let log = fs::read_to_string(home.join("daemon.log")).unwrap();
    assert!(
        log.contains("plugin executor") && log.contains("WorkerPanicked"),
        "missing visible fatal executor error: {log}"
    );
}
