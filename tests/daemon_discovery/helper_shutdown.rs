use super::*;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;

// Keep a stable reference to each fixture process, including during failure cleanup.
struct FixtureProcess(OwnedFd);

impl FixtureProcess {
    fn pin(pid: i32, group: i32) -> Self {
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) } as i32;
        assert!(fd >= 0, "pidfd_open: {}", std::io::Error::last_os_error());
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        assert_eq!(unsafe { libc::getpgid(pid) }, group);
        Self(fd)
    }

    fn signal(&self, signal: i32) -> std::io::Result<()> {
        let result = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                self.0.as_raw_fd(),
                signal,
                std::ptr::null::<libc::siginfo_t>(),
                0,
            )
        };
        if result == -1 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    fn exited(&self, timeout_ms: i32) -> bool {
        let mut poll = libc::pollfd {
            fd: self.0.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let result = unsafe { libc::poll(&mut poll, 1, timeout_ms) };
        assert!(
            result >= 0,
            "pidfd poll: {}",
            std::io::Error::last_os_error()
        );
        poll.revents & libc::POLLIN != 0
    }
}

impl Drop for FixtureProcess {
    fn drop(&mut self) {
        let _ = self.signal(libc::SIGKILL);
    }
}

#[test]
fn shutdown_stops_agy_group_after_drain() {
    check(
        "helper_shutdown::shutdown_stops_agy_group_after_drain",
        false,
    );
}

#[test]
fn restart_stops_firectl_group_and_removes_its_private_workspace() {
    check(
        "helper_shutdown::restart_stops_firectl_group_and_removes_its_private_workspace",
        true,
    );
}

fn check(case: &str, restart: bool) {
    let Some(paths) = hermetic::enter(case) else {
        return;
    };
    let home = &paths.root;
    let (id, executable, call) = if restart {
        (
            "fireworks-ai",
            "firectl",
            "ctx.host.fireworks.exportBillingMetrics({apiKey:'synthetic-key',accountId:'fixture',startTime:'2026-11-01',endTime:'2026-11-30'})",
        )
    } else {
        ("antigravity", "agy", "ctx.host.agy.usage()")
    };
    let runner = home.join("bin").join(executable);
    fs::create_dir_all(runner.parent().unwrap()).unwrap();
    fs::write(
        &runner,
        r#"#!/bin/sh
case "$1 $2" in
  '--version '|'--help ') exit 0 ;;
  'usage --json') ;;
  # No pipe event will wake the polling worker when this group dies.
  'billing export-metrics') exec >/dev/null 2>&1 ;;
  *) exit 1 ;;
esac
/bin/sleep 60 &
printf '%s %s\n%s\n' "$$" "$!" "$HOME" > "$0.starting"
/bin/mv "$0.starting" "$0.ready"
wait
"#,
    )
    .unwrap();
    fs::set_permissions(&runner, fs::Permissions::from_mode(0o700)).unwrap();
    let script = format!(
        r#"
        let probes = 0;
        globalThis.__openusage_plugin = {{ probe(ctx) {{
            if (++probes === 2) {call};
            return {{lines:[]}};
        }} }};
    "#
    );
    let mut daemon = spawn_synthetic_lifecycle_daemon(home, &paths.app_data, id, &script, "");
    let endpoint = home
        .join(".run/openusage-cli")
        .join(RUNTIME_DIR_NAME)
        .join(DAEMON_ENDPOINT_FILE_NAME);
    wait_for_endpoint_file(&endpoint, daemon.child_mut());
    let base = read_endpoint_url(&endpoint);
    wait_for_health_ok(&base, daemon.child_mut());
    let request = format!("{base}/v1/usage?refresh=true");
    let caller = thread::spawn(move || {
        reqwest::blocking::Client::builder()
            .timeout(STARTUP_TIMEOUT)
            .build()
            .unwrap()
            .get(request)
            .send()
            .unwrap()
            .status()
    });
    let ready = runner.with_extension("ready");
    wait_for_endpoint_file(&ready, daemon.child_mut());
    let record = fs::read_to_string(ready).unwrap();
    let (pids, workspace) = record.trim_end().split_once('\n').unwrap();
    let (leader, descendant) = pids.split_once(' ').unwrap();
    let leader = leader.parse().unwrap();
    let group = [
        FixtureProcess::pin(leader, leader),
        FixtureProcess::pin(descendant.parse().unwrap(), leader),
    ];
    assert!(group.iter().all(|child| !child.exited(0)));
    let workspace = Path::new(workspace);
    if restart {
        assert_eq!(workspace.parent().unwrap(), home.join("tmp"));
        assert!(
            fs::read_to_string(workspace.join(".fireworks/auth.ini"))
                .unwrap()
                .contains("synthetic-key")
        );
    }
    let (tx, rx) = std::sync::mpsc::channel();
    let mut watcher = notify::recommended_watcher(move |event| {
        let _ = tx.send(event);
    })
    .unwrap();
    watcher
        .watch(endpoint.parent().unwrap(), RecursiveMode::NonRecursive)
        .unwrap();
    let action = if restart { "restart" } else { "shutdown" };
    let started = Instant::now();
    let response = reqwest::blocking::Client::new()
        .post(format!("{base}/v1/{action}"))
        .send()
        .unwrap();
    assert!(response.status().is_success());
    assert_eq!(
        caller.join().unwrap(),
        reqwest::StatusCode::INTERNAL_SERVER_ERROR
    );
    if restart {
        wait_for_endpoint_publication(&endpoint, &rx);
    } else {
        wait_for_process_exit_success(daemon.child_mut());
        daemon.terminated = true;
    }
    // Waiting for the helper's own 15-second timeout is not terminal cleanup.
    assert!(started.elapsed() < Duration::from_secs(8), "slow {action}");
    assert!(
        fs::read_to_string(home.join("daemon.log"))
            .unwrap()
            .contains("five seconds")
    );
    assert_eq!(
        group.each_ref().map(|p| p.exited(1000)),
        [true, true],
        "{executable} leader and descendant after {action}"
    );
    if restart {
        // A zombie leader still accepts signal zero until its parent waits.
        assert_eq!(
            group[0]
                .signal(0)
                .expect_err("the new daemon inherited a zombie helper")
                .raw_os_error(),
            Some(libc::ESRCH)
        );
        assert!(
            !workspace.exists(),
            "the old daemon left its private export directory"
        );
        let updated = read_endpoint_url(&endpoint);
        wait_for_health_ok(&updated, daemon.child_mut());
        shutdown_daemon_via_http(&updated);
        wait_for_process_exit_success(daemon.child_mut());
        daemon.terminated = true;
    }
}
