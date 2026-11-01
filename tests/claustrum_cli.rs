#[path = "support/claustrum_operator.rs"]
mod claustrum_operator;
#[allow(dead_code)]
#[path = "support/claustrum_peer.rs"]
mod claustrum_peer;
#[path = "support/hermetic.rs"]
mod hermetic;

use std::{fs, process::Command};

#[test]
fn claustrum_enrollment_help_is_explicit_and_does_not_initialize_runtime() {
    let Some(_paths) =
        hermetic::enter("claustrum_enrollment_help_is_explicit_and_does_not_initialize_runtime")
    else {
        return;
    };
    let config = openusage_cli::config::config_path().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_openusage-cli"))
        .args(["claustrum-enroll", "--help"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("claustrum-enroll"));
    assert!(String::from_utf8_lossy(&output.stdout).contains("llm-provider"));
    assert!(!config.exists());
    assert!(!openusage_cli::claustrum::token_path().unwrap().exists());
}

#[test]
fn claustrum_enrollment_does_not_load_config_or_initialize_plugins() {
    let Some(_paths) =
        hermetic::enter("claustrum_enrollment_does_not_load_config_or_initialize_plugins")
    else {
        return;
    };
    let config = openusage_cli::config::config_path().unwrap();
    fs::create_dir_all(config.parent().unwrap()).unwrap();
    fs::write(&config, "invalid: [").unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_openusage-cli"))
        .arg("claustrum-enroll")
        .output()
        .unwrap();
    assert!(
        !output.status.success(),
        "no CortexKit connection exists in the isolated home"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains("unknown command"), "{stderr}");
    assert!(!stderr.contains("failed to parse YAML"), "{stderr}");
    assert!(!stderr.contains("no plugins"), "{stderr}");
    assert_eq!(fs::read_to_string(config).unwrap(), "invalid: [");
}

#[test]
fn claustrum_enrollment_works_with_a_normal_existing_config_directory() {
    let Some(paths) =
        hermetic::enter("claustrum_enrollment_works_with_a_normal_existing_config_directory")
    else {
        return;
    };
    use std::os::unix::fs::PermissionsExt;
    let config = openusage_cli::config::config_path().unwrap();
    let directory = config.parent().unwrap();
    fs::create_dir_all(directory).unwrap();
    fs::set_permissions(directory, fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(&config, "host: 127.0.0.1\n").unwrap();
    let peer = approved_peer();
    let operator = claustrum_operator::Operator::install(&paths.root);
    let token_path = openusage_cli::claustrum::token_path().unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_openusage-cli"));
    command
        .arg("claustrum-enroll")
        .env("SUBC_CONNECTION_FILE", &peer.connection);
    operator.configure(&mut command, &token_path);
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    peer.task.join().unwrap();
    let token_path = openusage_cli::claustrum::token_path().unwrap();
    let token: serde_json::Value = serde_json::from_slice(&fs::read(&token_path).unwrap()).unwrap();
    assert_eq!(token["token"], "b".repeat(64));
    assert_eq!(token["token_generation"], 1);
    assert_eq!(
        fs::metadata(&token_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(directory).unwrap().permissions().mode() & 0o777,
        0o755
    );
    assert_eq!(fs::read_to_string(config).unwrap(), "host: 127.0.0.1\n");
    assert!(!String::from_utf8_lossy(&output.stdout).contains(&"b".repeat(64)));
    assert_eq!(
        fs::read_to_string(operator.arguments).unwrap(),
        grant_arguments()
    );
    assert!(!String::from_utf8_lossy(&output.stdout).contains("sensitive-operator-output"));
    assert!(!String::from_utf8_lossy(&output.stderr).contains("sensitive-operator-output"));
}

fn grant_arguments() -> &'static str {
    "auth\ngrant\n--principal\nenrolled:openusage-cli\n--selector-kind\ncategory\n--selector\nllm-provider\n--operation\nread\n"
}

fn existing_enrollment() -> std::path::PathBuf {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    let token = openusage_cli::claustrum::token_path().unwrap();
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(token.parent().unwrap())
        .unwrap();
    fs::write(
        &token,
        serde_json::to_vec(&serde_json::json!({"token":"a".repeat(64),"token_generation":2}))
            .unwrap(),
    )
    .unwrap();
    fs::set_permissions(&token, fs::Permissions::from_mode(0o600)).unwrap();
    token
}

#[test]
fn existing_enrollment_reconciles_grants_without_connection_or_reapproval() {
    let Some(paths) =
        hermetic::enter("existing_enrollment_reconciles_grants_without_connection_or_reapproval")
    else {
        return;
    };
    let token = existing_enrollment();
    let before = fs::read(&token).unwrap();
    let operator = claustrum_operator::Operator::install(&paths.root);
    for _ in 0..2 {
        let mut command = Command::new(env!("CARGO_BIN_EXE_openusage-cli"));
        command
            .arg("claustrum-enroll")
            .env("SUBC_CONNECTION_FILE", paths.root.join("no-connection"));
        operator.configure(&mut command, &token);
        let output = command.output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!String::from_utf8_lossy(&output.stdout).contains("sensitive-operator-output"));
        assert_eq!(fs::read(&token).unwrap(), before);
    }
    assert_eq!(
        fs::read_to_string(operator.arguments).unwrap(),
        grant_arguments().repeat(2)
    );
    assert!(!token.with_extension("pending.json").exists());
    assert!(!openusage_cli::config::config_path().unwrap().exists());
}

#[test]
fn failed_grant_preserves_enrollment_and_can_be_retried_without_approval() {
    let Some(paths) =
        hermetic::enter("failed_grant_preserves_enrollment_and_can_be_retried_without_approval")
    else {
        return;
    };
    let token = existing_enrollment();
    let before = fs::read(&token).unwrap();
    let operator = claustrum_operator::Operator::install(&paths.root);
    let mut command = Command::new(env!("CARGO_BIN_EXE_openusage-cli"));
    command
        .arg("claustrum-enroll")
        .env("OPENUSAGE_TEST_CK_EXIT", "17");
    operator.configure(&mut command, &token);
    let output = command.output().unwrap();
    assert!(!output.status.success());
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(error.contains("grant"), "{error}");
    assert!(error.contains("claustrum-enroll"), "{error}");
    assert!(!error.contains("sensitive-operator-output"), "{error}");
    assert_eq!(fs::read(&token).unwrap(), before);
    command.env("OPENUSAGE_TEST_CK_EXIT", "0");
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(fs::read(&token).unwrap(), before);
    assert_eq!(
        fs::read_to_string(operator.arguments).unwrap(),
        grant_arguments().repeat(2)
    );
}

#[test]
fn unavailable_operator_is_an_explicit_setup_error_not_success() {
    let Some(paths) =
        hermetic::enter("unavailable_operator_is_an_explicit_setup_error_not_success")
    else {
        return;
    };
    let token = existing_enrollment();
    let before = fs::read(&token).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_openusage-cli"))
        .arg("claustrum-enroll")
        .env("PATH", paths.root.join("no-programs"))
        .output()
        .unwrap();
    assert!(!output.status.success());
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(error.contains("ck"), "{error}");
    assert!(error.contains("claustrum-enroll"), "{error}");
    assert_eq!(fs::read(&token).unwrap(), before);
}

fn approved_peer() -> claustrum_peer::Peer {
    use serde_json::json;
    claustrum_peer::Peer::start(vec![
        (
            "auth.enroll_propose",
            Box::new(|params| {
                assert_eq!(params["proposed_name"], "openusage-cli");
                assert_eq!(params["request_secret_hash"].as_str().unwrap().len(), 64);
                json!({"result":{"request_id":"c".repeat(64)}})
            }),
        ),
        (
            "auth.enroll_poll",
            Box::new(|params| {
                assert_eq!(params["request_id"], "c".repeat(64));
                assert_eq!(params["request_secret"].as_str().unwrap().len(), 64);
                json!({"result":{"status":"approved","name":"openusage-cli","token":"b".repeat(64),"token_generation":1}})
            }),
        ),
    ])
}

#[test]
fn newly_issued_enrollment_survives_a_failed_grant_and_finishes_on_retry() {
    let Some(paths) =
        hermetic::enter("newly_issued_enrollment_survives_a_failed_grant_and_finishes_on_retry")
    else {
        return;
    };
    let token = openusage_cli::claustrum::token_path().unwrap();
    let operator = claustrum_operator::Operator::install(&paths.root);
    let peer = approved_peer();
    let mut command = Command::new(env!("CARGO_BIN_EXE_openusage-cli"));
    command
        .arg("claustrum-enroll")
        .env("SUBC_CONNECTION_FILE", &peer.connection)
        .env("OPENUSAGE_TEST_CK_EXIT", "17");
    operator.configure(&mut command, &token);
    let output = command.output().unwrap();
    peer.task.join().unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("grant"));
    let before = fs::read(&token).unwrap();
    let saved: serde_json::Value = serde_json::from_slice(&before).unwrap();
    assert_eq!(saved["token"], "b".repeat(64));
    assert!(!token.with_extension("pending.json").exists());
    command
        .env("SUBC_CONNECTION_FILE", paths.root.join("no-connection"))
        .env("OPENUSAGE_TEST_CK_EXIT", "0");
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(fs::read(&token).unwrap(), before);
    assert_eq!(
        fs::read_to_string(operator.arguments).unwrap(),
        grant_arguments().repeat(2)
    );
}

#[test]
fn stalled_operator_is_terminated_and_reaped_without_losing_enrollment() {
    let Some(paths) =
        hermetic::enter("stalled_operator_is_terminated_and_reaped_without_losing_enrollment")
    else {
        return;
    };
    let token = existing_enrollment();
    let before = fs::read(&token).unwrap();
    let operator = claustrum_operator::Operator::install(&paths.root);
    let pid_file = paths.root.join("operator-pid");
    fs::write(
        &operator.binary,
        format!(
            "#!/bin/sh\nprintf '%s' \"$$\" > '{}'\nexec /bin/sleep 600\n",
            pid_file.display()
        ),
    )
    .unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_openusage-cli"));
    command.arg("claustrum-enroll");
    operator.configure(&mut command, &token);
    let output = command.output().unwrap();
    assert!(!output.status.success());
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(error.contains("timed out"), "{error}");
    assert!(error.contains("claustrum-enroll"), "{error}");
    let pid: i32 = fs::read_to_string(pid_file).unwrap().parse().unwrap();
    assert_eq!(
        unsafe { libc::kill(pid, 0) },
        -1,
        "operator process must not survive the deadline"
    );
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::ESRCH)
    );
    assert_eq!(fs::read(token).unwrap(), before);
}
