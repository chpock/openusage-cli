use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

// All native calls on one executor run synchronously on its dedicated OS thread.
// The daemon gets a handle at startup, not via the busy worker's request queue.
thread_local! {
    static JOBS: HelperJobs = HelperJobs::default();
}

#[derive(Clone, Default)]
pub(super) struct HelperJobs(Arc<Mutex<JobState>>);

#[derive(Default)]
struct JobState {
    closed: bool,
    #[cfg(target_os = "linux")]
    child: Option<std::process::Child>,
    workspace: Option<tempfile::TempDir>,
}

impl JobState {
    fn remove_workspace(&mut self) -> io::Result<()> {
        if let Some(dir) = self.workspace.take() {
            dir.close()?;
        }
        Ok(())
    }
}

impl HelperJobs {
    pub(super) fn current() -> Self {
        JOBS.with(Clone::clone)
    }

    fn lock(&self) -> MutexGuard<'_, JobState> {
        self.0.lock().unwrap_or_else(|err| err.into_inner())
    }

    fn open(&self) -> io::Result<MutexGuard<'_, JobState>> {
        let jobs = self.lock();
        if jobs.closed {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "plugin helper execution has stopped",
            ));
        }
        Ok(jobs)
    }

    pub(super) fn terminate(&self) {
        let mut jobs = self.lock();
        jobs.closed = true;
        #[cfg(target_os = "linux")]
        if let Some(child) = jobs.child.as_mut() {
            if let Err(error) = linux::kill_group(child) {
                log::error!("failed to terminate plugin helper group: {error}");
            }
            if let Err(error) = jobs.reap_before_exit() {
                log::error!("failed to reap plugin helper: {error}");
            }
        }
        if let Err(error) = jobs.remove_workspace() {
            log::error!("failed to remove private plugin helper workspace: {error}");
        }
    }
}

/// The export directory must remain registered between helper invocations, too.
pub(super) struct Workspace {
    jobs: HelperJobs,
    path: PathBuf,
}

impl Workspace {
    pub(super) fn create(builder: &tempfile::Builder<'_, '_>, root: &Path) -> io::Result<Self> {
        let jobs = HelperJobs::current();
        let path = {
            let mut state = jobs.open()?;
            let dir = builder.tempdir_in(root)?;
            let path = dir.path().to_owned();
            state.workspace = Some(dir);
            path
        };
        Ok(Self { jobs, path })
    }

    pub(super) fn path(&self) -> &Path {
        &self.path
    }

    // Serialize private file creation with terminal removal, never with helper I/O.
    pub(super) fn prepare(&self, write: impl FnOnce(&Path) -> io::Result<()>) -> io::Result<()> {
        let _guard = self.jobs.open()?;
        write(&self.path)
    }

    pub(super) fn close(self) -> io::Result<()> {
        self.jobs.lock().remove_workspace()
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = self.jobs.lock().remove_workspace();
    }
}

/// Runs a finite helper job, including its inherited pipes, under one deadline.
/// Background work in the helper's process group is killed even after success.
#[cfg(target_os = "linux")]
pub(super) fn run_command(
    command: &mut Command,
    input: Option<&[u8]>,
    timeout: Duration,
) -> io::Result<Output> {
    linux::run_command(command, input, timeout, usize::MAX)
}

#[cfg(target_os = "linux")]
pub(super) fn run_command_with_limit(
    command: &mut Command,
    input: Option<&[u8]>,
    timeout: Duration,
    max_output_bytes: usize,
) -> io::Result<Output> {
    linux::run_command(command, input, timeout, max_output_bytes)
}

#[cfg(not(target_os = "linux"))]
pub(super) fn run_command(
    _command: &mut Command,
    _input: Option<&[u8]>,
    _timeout: Duration,
) -> io::Result<Output> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "deadline-bound helper execution requires Linux",
    ))
}

#[cfg(not(target_os = "linux"))]
pub(super) fn run_command_with_limit(
    _command: &mut Command,
    _input: Option<&[u8]>,
    _timeout: Duration,
    _max_output_bytes: usize,
) -> io::Result<Output> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "deadline-bound helper execution requires Linux",
    ))
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::io::{Read, Write};
    use std::os::fd::AsRawFd;
    use std::os::unix::process::CommandExt;
    use std::process::{Child, ExitStatus, Stdio};
    use std::time::Instant;

    fn require_waitable_child() -> io::Result<()> {
        // The runner is the only waiter and the CLI never changes SIGCHLD while it runs.
        // With automatic reaping the PGID could be reused even before the first wait.
        let mut action = unsafe { std::mem::zeroed::<libc::sigaction>() };
        if unsafe { libc::sigaction(libc::SIGCHLD, std::ptr::null(), &mut action) } == -1 {
            return Err(io::Error::last_os_error());
        }
        if action.sa_sigaction == libc::SIG_IGN || action.sa_flags & libc::SA_NOCLDWAIT != 0 {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "SIGCHLD is configured to discard child exit status",
            ));
        }
        Ok(())
    }

    pub(super) fn kill_group(child: &mut Child) -> io::Result<()> {
        // Only an unreaped leader reserves its PGID. Signal and reap under the same lock.
        if unsafe { libc::kill(-(child.id() as i32), libc::SIGKILL) } != 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ESRCH) {
                let _ = child.kill();
                return Err(error);
            }
        }
        Ok(())
    }

    impl JobState {
        fn wait_error(&mut self, error: io::Error) -> io::Error {
            if error.raw_os_error() == Some(libc::ECHILD) {
                // Neither Drop nor terminal cleanup may signal a lost child or its group.
                self.child = None;
                return io::Error::other(format!("lost plugin helper exit status: {error}"));
            }
            error
        }

        fn try_reap(&mut self) -> io::Result<Option<ExitStatus>> {
            let status = self
                .child
                .as_mut()
                .expect("registered helper")
                .try_wait()
                .map_err(|error| self.wait_error(error))?;
            if status.is_some() {
                self.child = None;
            }
            Ok(status)
        }

        // exec replaces the worker too. Collect the status here, even if the
        // worker is still polling pipes or had just signalled the group itself.
        pub(super) fn reap_before_exit(&mut self) -> io::Result<()> {
            let deadline = Instant::now() + Duration::from_millis(250);
            while self.try_reap()?.is_none() {
                if Instant::now() >= deadline {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "helper still pending after SIGKILL",
                    ));
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            Ok(())
        }
    }

    struct OwnedChild {
        jobs: HelperJobs,
        reaped: bool,
    }

    impl OwnedChild {
        fn cleanup(&mut self) -> io::Result<ExitStatus> {
            let mut state = self.jobs.open()?;
            let child = state
                .child
                .as_mut()
                .ok_or_else(|| io::Error::from_raw_os_error(libc::ECHILD))?;
            let group_result = kill_group(child);
            loop {
                if let Some(status) = state.try_reap()? {
                    self.reaped = true;
                    return group_result.map(|_| status);
                }
                // Keep the child registered and allow teardown to take over the wait.
                drop(state);
                std::thread::sleep(Duration::from_millis(1));
                state = self.jobs.open()?;
            }
        }
    }

    impl Drop for OwnedChild {
        fn drop(&mut self) {
            if !self.reaped {
                let _ = self.cleanup();
            }
        }
    }

    fn nonblocking(pipe: &impl AsRawFd) -> io::Result<()> {
        let fd = pipe.as_raw_fd();
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags == -1 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } == -1
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn read_once(
        pipe: &mut impl Read,
        bytes: &mut Vec<u8>,
        remaining_bytes: usize,
    ) -> io::Result<bool> {
        let mut buffer = [0; 16384];
        match pipe.read(&mut buffer) {
            Ok(0) => Ok(true),
            Ok(count) => {
                if count > remaining_bytes {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "helper output exceeded byte limit",
                    ));
                }
                bytes.extend_from_slice(&buffer[..count]);
                Ok(false)
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                Ok(false)
            }
            Err(error) => Err(error),
        }
    }

    fn exited(state: &mut JobState) -> io::Result<bool> {
        let child = state.child.as_ref().expect("registered helper");
        let mut info = unsafe { std::mem::zeroed::<libc::siginfo_t>() };
        let result = unsafe {
            libc::waitid(
                libc::P_PID,
                child.id(),
                &mut info,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        };
        if result == -1 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                return Ok(false);
            }
            return Err(state.wait_error(error));
        }
        Ok(unsafe { info.si_pid() } != 0)
    }

    pub(super) fn run_command(
        command: &mut Command,
        input: Option<&[u8]>,
        timeout: Duration,
        max_output_bytes: usize,
    ) -> io::Result<Output> {
        let start = Instant::now();
        command
            .process_group(0)
            .stdin(if input.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let jobs = HelperJobs::current();
        let (mut stdin, mut stdout, mut stderr) = {
            let mut state = jobs.open()?;
            require_waitable_child().inspect_err(|error| {
                // Availability checks otherwise reduce every failure to a missing executable.
                static REPORT: std::sync::Once = std::sync::Once::new();
                REPORT.call_once(|| log::error!("cannot start plugin helpers: {error}"));
            })?;
            let mut child = command.spawn()?;
            let pipes = (child.stdin.take(), child.stdout.take(), child.stderr.take());
            state.child = Some(child);
            pipes
        };
        let mut owned = OwnedChild {
            jobs,
            reaped: false,
        };
        let jobs = &owned.jobs;
        let result = (move || {
            if let Some(pipe) = &stdin {
                nonblocking(pipe)?;
            }
            nonblocking(stdout.as_ref().expect("piped stdout"))?;
            nonblocking(stderr.as_ref().expect("piped stderr"))?;
            let mut remaining_input = input.unwrap_or_default();
            let mut out = Vec::new();
            let mut err = Vec::new();
            loop {
                if start.elapsed() >= timeout {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "helper execution timed out",
                    ));
                }
                // Each stream gets one bounded operation so busy pipes cannot starve the deadline.
                if remaining_input.is_empty() {
                    stdin.take();
                }
                if let Some(pipe) = &mut stdin {
                    match pipe.write(&remaining_input[..remaining_input.len().min(16384)]) {
                        Ok(0) => {
                            return Err(io::Error::new(
                                io::ErrorKind::WriteZero,
                                "helper stdin write returned zero",
                            ));
                        }
                        Ok(count) => remaining_input = &remaining_input[count..],
                        Err(error)
                            if matches!(
                                error.kind(),
                                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                            ) => {}
                        Err(error) => return Err(error),
                    }
                    if remaining_input.is_empty() {
                        stdin.take();
                    }
                }
                let stdout_eof = if let Some(pipe) = stdout.as_mut() {
                    let remaining_bytes =
                        max_output_bytes.saturating_sub(out.len().saturating_add(err.len()));
                    read_once(pipe, &mut out, remaining_bytes)?
                } else {
                    false
                };
                if stdout_eof {
                    stdout.take();
                }
                let stderr_eof = if let Some(pipe) = stderr.as_mut() {
                    let remaining_bytes =
                        max_output_bytes.saturating_sub(out.len().saturating_add(err.len()));
                    read_once(pipe, &mut err, remaining_bytes)?
                } else {
                    false
                };
                if stderr_eof {
                    stderr.take();
                }
                {
                    let mut state = jobs.open()?;
                    if stdin.is_none()
                        && stdout.is_none()
                        && stderr.is_none()
                        && exited(&mut state)?
                    {
                        return Ok((out, err));
                    }
                }
                let mut polls = Vec::with_capacity(3);
                if let Some(pipe) = &stdin {
                    polls.push(libc::pollfd {
                        fd: pipe.as_raw_fd(),
                        events: libc::POLLOUT,
                        revents: 0,
                    });
                }
                if let Some(pipe) = &stdout {
                    polls.push(libc::pollfd {
                        fd: pipe.as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    });
                }
                if let Some(pipe) = &stderr {
                    polls.push(libc::pollfd {
                        fd: pipe.as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    });
                }
                let remaining = timeout.saturating_sub(start.elapsed());
                let milliseconds = remaining.as_millis().min(10) as i32;
                let ready = unsafe {
                    libc::poll(
                        polls.as_mut_ptr(),
                        polls.len() as libc::nfds_t,
                        milliseconds,
                    )
                };
                if ready == -1 {
                    let error = io::Error::last_os_error();
                    if error.kind() != io::ErrorKind::Interrupted {
                        return Err(error);
                    }
                }
            }
        })();
        // Pipe handles have been dropped before cleanup; no readers or writers outlive this call.
        let cleanup = owned.cleanup();
        match (result, cleanup) {
            (Ok((stdout, stderr)), Ok(status)) => Ok(Output {
                status,
                stdout,
                stderr,
            }),
            (Err(error), Ok(_)) => Err(error),
            (Ok(_), Err(error)) => Err(error),
            (Err(error), Err(cleanup)) => Err(io::Error::new(
                cleanup.kind(),
                format!("helper cleanup failed: {cleanup}; execution failed: {error}"),
            )),
        }
    }

    #[test]
    fn lost_exit_status_disarms_both_worker_and_terminal_cleanup() {
        for collecting in [false, true] {
            let jobs = HelperJobs::default();
            let mut state = jobs.open().unwrap();
            let child = Command::new("/bin/true").env_clear().spawn().unwrap();
            let pid = child.id() as i32;
            state.child = Some(child);
            // Consume the status independently, without updating Rust's Child handle.
            assert_eq!(unsafe { libc::waitpid(pid, std::ptr::null_mut(), 0) }, pid);
            if collecting {
                state.try_reap().unwrap_err();
            } else {
                exited(&mut state).unwrap_err();
            }
            assert!(state.child.is_none(), "released PID is still registered");
            drop(state);
            let mut owner = OwnedChild {
                jobs: jobs.clone(),
                reaped: false,
            };
            assert!(owner.cleanup().is_err());
            drop(owner);
            jobs.terminate();
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::fs;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::path::Path;
    use std::time::Instant;

    fn shell(root: &Path, script: &str) -> Command {
        let mut command = Command::new("/bin/sh");
        command
            .args(["-c", script])
            .current_dir(root)
            .env_clear()
            .env("HOME", root);
        command
    }

    #[test]
    fn run_command_preserves_large_binary_streams_and_nonzero_status() {
        let root = tempfile::tempdir().unwrap();
        let bytes: Vec<u8> = (0..512 * 1024).map(|i| (i % 256) as u8).collect();
        fs::write(root.path().join("stderr"), &bytes).unwrap();
        let output = run_command(
            &mut shell(root.path(), "/bin/cat stderr >&2; /bin/cat; exit 23"),
            Some(&bytes),
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(output.status.code(), Some(23));
        assert_eq!(output.stdout, bytes);
        assert_eq!(output.stderr, bytes);
    }

    #[test]
    fn run_command_closes_absent_stdin_and_preserves_success() {
        let root = tempfile::tempdir().unwrap();
        let output = run_command(
            &mut shell(root.path(), "/bin/cat; printf done"),
            None,
            Duration::from_secs(5),
        )
        .unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout, b"done");
        assert!(output.stderr.is_empty());
    }

    #[test]
    fn terminal_cleanup_between_commands_is_local_and_prevents_fallback() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        let path = std::thread::scope(|scope| {
            let (ready, workspace) = std::sync::mpsc::sync_channel(0);
            let (release, resume) = std::sync::mpsc::sync_channel(0);
            scope.spawn(move || {
                let dir = Workspace::create(&tempfile::Builder::new(), root).unwrap();
                let command =
                    |script| run_command(&mut shell(root, script), None, Duration::from_secs(2));
                assert!(command("printf ready > first").unwrap().status.success());
                ready
                    .send((HelperJobs::current(), dir.path().to_owned()))
                    .unwrap();
                resume.recv().unwrap();
                let error = dir
                    .prepare(|path| fs::write(path.join("auth"), "fixture"))
                    .unwrap_err();
                assert_eq!(error.kind(), io::ErrorKind::Interrupted);
                let error = command("printf late > fallback").unwrap_err();
                assert_eq!(error.kind(), io::ErrorKind::Interrupted);
                assert!(Workspace::create(&tempfile::Builder::new(), root).is_err());
                dir.close().unwrap();
            });
            let (jobs, path) = workspace.recv().unwrap();
            assert!(root.join("first").is_file());
            assert!(path.is_dir());
            jobs.terminate();
            assert!(!path.exists());
            // A different owner may reuse the pathname before the worker unwinds.
            fs::create_dir(&path).unwrap();
            release.send(()).unwrap();
            jobs.terminate();
            let result = run_command(&mut shell(root, "printf ok"), None, Duration::from_secs(2));
            assert_eq!(result.unwrap().stdout, b"ok");
            path
        });
        assert!(
            path.read_dir().unwrap().next().is_none(),
            "late credential write"
        );
        assert!(!root.join("fallback").exists());
    }

    #[test]
    fn run_command_reports_spawn_failure() {
        let root = tempfile::tempdir().unwrap();
        let error = run_command(
            &mut Command::new(root.path().join("absent")),
            None,
            Duration::from_secs(1),
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
    }

    // A pidfd pins the fixture identity, so panic cleanup never signals a recycled PID.
    struct Descendant {
        pid: i32,
        fd: OwnedFd,
    }

    impl Descendant {
        fn open(root: &Path) -> Self {
            let record = fs::read_to_string(root.join("descendant")).unwrap();
            let mut fields = record.split_whitespace();
            let pid: i32 = fields.next().unwrap().parse().unwrap();
            let start = fields.next().unwrap();
            let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) } as i32;
            assert!(fd >= 0, "fixture pidfd: {}", io::Error::last_os_error());
            let owned = unsafe { OwnedFd::from_raw_fd(fd) };
            let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
            let descendant = Self { pid, fd: owned };
            assert_eq!(
                stat.rsplit_once(") ")
                    .unwrap()
                    .1
                    .split_whitespace()
                    .nth(19)
                    .unwrap(),
                start
            );
            fs::write(root.join("observed"), "").unwrap();
            descendant
        }

        fn assert_exited(&self) {
            let mut poll = libc::pollfd {
                fd: self.fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let ready = unsafe { libc::poll(&mut poll, 1, 1000) };
            assert_eq!(
                ready, 1,
                "owned descendant {} survived helper return",
                self.pid
            );
            assert_ne!(poll.revents & libc::POLLIN, 0);
        }
    }

    impl Drop for Descendant {
        fn drop(&mut self) {
            unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    self.fd.as_raw_fd(),
                    libc::SIGKILL,
                    std::ptr::null::<libc::siginfo_t>(),
                    0,
                );
            }
        }
    }

    fn fixture(root: &Path, mode: &str) -> Command {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "plugin_engine::process_io::tests::process_fixture",
                "--nocapture",
            ])
            .env_clear()
            .env("HOME", root)
            .env("PROCESS_IO_FIXTURE", mode)
            .current_dir(root);
        command
    }

    #[test]
    fn automatic_reaping_blocks_helper_launch_without_changing_sigchld() {
        // Signal dispositions are process-wide. Only change them in a dedicated fixture.
        let root = tempfile::tempdir().unwrap();
        let result = fixture(root.path(), "automatic-reaping").output().unwrap();
        assert!(result.status.success(), "{result:?}");
        assert_eq!(fs::read(root.path().join("launched")).unwrap(), b"normal");
    }

    fn check_automatic_reaping() {
        let root = Path::new(".");
        for (handler, flags) in [(libc::SIG_IGN, 0), (libc::SIG_DFL, libc::SA_NOCLDWAIT)] {
            let mut action = unsafe { std::mem::zeroed::<libc::sigaction>() };
            action.sa_sigaction = handler;
            action.sa_flags = flags;
            let mut previous = unsafe { std::mem::zeroed::<libc::sigaction>() };
            assert_eq!(
                unsafe { libc::sigaction(libc::SIGCHLD, &action, &mut previous) },
                0
            );
            let result = run_command(
                &mut shell(root, "printf unexpected >> launched"),
                None,
                Duration::from_secs(2),
            );
            assert_eq!(
                unsafe { libc::sigaction(libc::SIGCHLD, &previous, &mut action) },
                0
            );
            assert_eq!(action.sa_sigaction, handler);
            assert_eq!(action.sa_flags & libc::SA_NOCLDWAIT, flags);
            assert!(!root.join("launched").exists(), "helper ran: {result:?}");
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::Unsupported);
        }
        let mut normal = shell(root, "printf normal >> launched");
        assert!(
            run_command(&mut normal, None, Duration::from_secs(2))
                .unwrap()
                .status
                .success()
        );
    }

    #[test]
    // Deliberately orphaned to test group cleanup; the observing test owns a pidfd kill guard.
    #[allow(clippy::zombie_processes)]
    fn process_fixture() {
        let Ok(mode) = std::env::var("PROCESS_IO_FIXTURE") else {
            return;
        };
        if mode == "automatic-reaping" {
            return check_automatic_reaping();
        }
        let mut sleep = Command::new("/bin/sleep");
        sleep.arg("10").stdin(std::process::Stdio::null());
        if matches!(mode.as_str(), "close-pipes" | "wait-without-pipes") {
            sleep
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null());
        }
        let child = sleep.spawn().unwrap();
        let pid = child.id();
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
        let start = stat
            .rsplit_once(") ")
            .unwrap()
            .1
            .split_whitespace()
            .nth(19)
            .unwrap();
        fs::write("descendant", format!("{pid} {start}")).unwrap();
        fs::write(
            "group",
            format!(
                "{} {} {}",
                std::process::id(),
                unsafe { libc::getpgrp() },
                unsafe { libc::getpgid(pid as i32) }
            ),
        )
        .unwrap();
        while !Path::new("observed").exists() {
            std::thread::sleep(Duration::from_millis(1));
        }
        match mode.as_str() {
            "exit-with-pipe" => std::process::exit(0),
            "close-pipes" => {
                unsafe {
                    libc::close(1);
                    libc::close(2);
                }
                std::process::exit(0);
            }
            "wait-without-pipes" => {
                unsafe {
                    libc::close(1);
                    libc::close(2);
                }
                std::thread::sleep(Duration::from_secs(10));
            }
            "unread-input" => std::thread::sleep(Duration::from_secs(10)),
            "output" => {
                use std::io::Write;
                let mut stdout = io::stdout().lock();
                loop {
                    if stdout.write_all(&[b'x'; 16384]).is_err() {
                        break;
                    }
                }
            }
            "broken-input" => {
                unsafe {
                    libc::close(0);
                }
                std::thread::sleep(Duration::from_secs(10));
            }
            _ => panic!("unknown fixture mode"),
        }
    }

    fn observe(root: &Path) -> std::thread::JoinHandle<Descendant> {
        let root = root.to_owned();
        std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(5);
            while !root.join("group").exists() {
                assert!(
                    Instant::now() < deadline,
                    "fixture did not publish process identities"
                );
                std::thread::sleep(Duration::from_millis(1));
            }
            Descendant::open(&root)
        })
    }

    struct UnrelatedChild(std::process::Child);

    impl Drop for UnrelatedChild {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn timeout_fixture(mode: &str, input: Option<&[u8]>) {
        let root = tempfile::tempdir().unwrap();
        let mut unrelated = UnrelatedChild(
            Command::new("/bin/sleep")
                .arg("10")
                .current_dir(root.path())
                .env_clear()
                .env("HOME", root.path())
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap(),
        );
        let observer = observe(root.path());
        let start = Instant::now();
        let result = run_command(
            &mut fixture(root.path(), mode),
            input,
            Duration::from_millis(400),
        );
        let descendant = observer.join().unwrap();
        descendant.assert_exited();
        assert!(
            unrelated.0.try_wait().unwrap().is_none(),
            "unrelated owned control process was killed"
        );
        let group = fs::read_to_string(root.path().join("group")).unwrap();
        let ids: Vec<i32> = group
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect();
        assert_eq!(ids[0], ids[1]);
        assert_eq!(ids[1], ids[2]);
        assert_ne!(ids[1], unsafe { libc::getpgrp() });
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert!(start.elapsed() < Duration::from_secs(3));
    }

    #[test]
    fn run_command_deadline_includes_child_wait_after_pipe_eof() {
        timeout_fixture("wait-without-pipes", None);
    }

    #[test]
    fn run_command_deadline_includes_descendant_pipe_eof() {
        timeout_fixture("exit-with-pipe", None);
    }

    #[test]
    fn run_command_deadline_includes_unread_large_stdin() {
        timeout_fixture("unread-input", Some(&vec![b's'; 2 * 1024 * 1024]));
    }

    #[test]
    fn run_command_deadline_is_not_starved_by_sustained_output() {
        timeout_fixture("output", None);
    }

    #[test]
    fn run_command_success_cleans_background_descendants() {
        let root = tempfile::tempdir().unwrap();
        let observer = observe(root.path());
        let result = run_command(
            &mut fixture(root.path(), "close-pipes"),
            None,
            Duration::from_secs(5),
        );
        let descendant = observer.join().unwrap();
        descendant.assert_exited();
        assert!(result.unwrap().status.success());
    }

    #[test]
    fn run_command_io_failure_cleans_owned_group() {
        let root = tempfile::tempdir().unwrap();
        let observer = observe(root.path());
        let result = run_command(
            &mut fixture(root.path(), "broken-input"),
            Some(&vec![0; 2 * 1024 * 1024]),
            Duration::from_secs(5),
        );
        let descendant = observer.join().unwrap();
        descendant.assert_exited();
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
    }

    #[test]
    fn run_command_output_limit_cleans_owned_group() {
        let root = tempfile::tempdir().unwrap();
        let observer = observe(root.path());
        let result = run_command_with_limit(
            &mut fixture(root.path(), "output"),
            None,
            Duration::from_secs(5),
            1024,
        );
        let descendant = observer.join().unwrap();
        descendant.assert_exited();
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
    }
}
