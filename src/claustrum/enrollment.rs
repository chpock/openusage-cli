use super::{
    CONSUMER_NAME as NAME, EnrollmentToken, Error, LLM_CATEGORY, Result, lower_hex_32, parse_token,
    private_files, wire,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    io::Write,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

const POLL_WINDOW: Duration = Duration::from_secs(120);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pending {
    request_secret: String,
    request_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum Poll {
    Pending,
    Denied,
    Approved {
        name: String,
        token: String,
        token_generation: u64,
    },
}

pub(super) fn pending_path(token: &Path) -> PathBuf {
    token.with_extension("pending.json")
}

pub fn enroll() -> anyhow::Result<()> {
    let path = super::token_path()?;
    enroll_at(
        &path,
        &super::connection_candidates()?,
        Path::new("ck"),
        POLL_WINDOW,
        &mut std::io::stdout().lock(),
    )
}

fn print(output: &mut impl Write, message: &str) -> Result<()> {
    writeln!(output, "{message}")
        .and_then(|()| output.flush())
        .map_err(|_| Error::Local("cannot print Claustrum enrollment instructions"))
}

fn save_pending(path: &Path, pending: &Pending, replace: bool) -> Result<()> {
    let mut bytes = serde_json::to_vec(pending).map_err(|_| Error::Protocol)?;
    bytes.push(b'\n');
    private_files::write(path, &bytes, replace)
}

fn pending(path: &Path) -> Result<Pending> {
    if let Some(bytes) = private_files::read(path)? {
        let pending: Pending = serde_json::from_slice(&bytes)
            .map_err(|_| Error::Local("invalid Claustrum pending enrollment file"))?;
        if !lower_hex_32(&pending.request_secret)
            || pending
                .request_id
                .as_ref()
                .is_some_and(|id| !lower_hex_32(id))
        {
            return Err(Error::Local("invalid Claustrum pending enrollment file"));
        }
        return Ok(pending);
    }
    let mut bytes = [0_u8; 32];
    getrandom::fill(&mut bytes)
        .map_err(|_| Error::Local("cannot generate Claustrum enrollment request secret"))?;
    let pending = Pending {
        request_secret: hex(&bytes),
        request_id: None,
    };
    save_pending(path, &pending, false)?;
    Ok(pending)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn secret_hash(secret: &str) -> String {
    // Upstream hashes the 32 decoded bytes, not the 64-byte hex text.
    let bytes: Vec<u8> = (0..64)
        .step_by(2)
        .map(|i| u8::from_str_radix(&secret[i..i + 2], 16).expect("validated enrollment secret"))
        .collect();
    hex(&Sha256::digest(bytes))
}

fn call(
    paths: &[PathBuf],
    method: &str,
    params: serde_json::Value,
) -> anyhow::Result<serde_json::Value> {
    wire::run(async {
        wire::Client::connect(paths)
            .await?
            .call(method, params)
            .await
    })
}

pub(super) fn enroll_at(
    token_path: &Path,
    connections: &[PathBuf],
    ck: &Path,
    window: Duration,
    output: &mut impl Write,
) -> anyhow::Result<()> {
    if let Some(bytes) = private_files::read(token_path)? {
        parse_token(&bytes)?;
        print(
            output,
            "Claustrum enrollment already exists; leaving it unchanged.",
        )?;
        return grant_permissions(ck, output);
    }
    let pending_path = pending_path(token_path);
    let mut pending = pending(&pending_path)?;
    if pending.request_id.is_none() {
        let result = call(
            connections,
            "auth.enroll_propose",
            json!({"proposed_name":NAME,"request_secret_hash":secret_hash(&pending.request_secret)}),
        )?;
        let id = result
            .get("request_id")
            .and_then(serde_json::Value::as_str)
            .filter(|id| lower_hex_32(id))
            .ok_or(Error::Protocol)?;
        pending.request_id = Some(id.to_owned());
        save_pending(&pending_path, &pending, true)?;
    }
    let request_id = pending.request_id.as_deref().expect("saved request id");
    print(
        output,
        &format!(
            "Approve this request explicitly in Claustrum:\n  ck auth enroll list\n  ck auth enroll approve --request-id {request_id} --name {NAME}\nAfter approval, this command will grant read access to the entire '{LLM_CATEGORY}' category, including future members. This does not add support for other providers or Copilot."
        ),
    )?;
    let start = Instant::now();
    loop {
        let result = match call(
            connections,
            "auth.enroll_poll",
            json!({"request_id":request_id,"request_secret":pending.request_secret}),
        ) {
            Ok(value) => value,
            Err(error) => {
                if matches!(
                    error.downcast_ref::<Error>(),
                    Some(Error::Refused {
                        code: "already_consumed" | "superseded" | "not_found",
                        ..
                    })
                ) {
                    print(
                        output,
                        "Enrollment cannot resume. Pending state was retained. Inspect `ck auth enroll list`. If the enrollment was approved but its token was lost, the operator must use `ck auth enroll reissue --name openusage-cli` and securely provision token/token_generation JSON (0600 in an owner-only directory). Reissue stdout is a raw token, NOT the supported JSON file; generation is reported separately. No automatic reissue or replacement is performed.",
                    )?;
                }
                return Err(error);
            }
        };
        match serde_json::from_value(result).map_err(|_| Error::Protocol)? {
            Poll::Pending => {
                if start.elapsed() >= window {
                    return Err(Error::Local(
                        "Claustrum approval is still pending; rerun claustrum-enroll to resume",
                    )
                    .into());
                }
                std::thread::sleep(
                    Duration::from_secs(2).min(window.saturating_sub(start.elapsed())),
                );
            }
            Poll::Denied => {
                return Err(Error::Local(
                    "Claustrum enrollment was denied; pending state retained for operator review",
                )
                .into());
            }
            Poll::Approved {
                name,
                token,
                token_generation,
            } => {
                if name != NAME {
                    return Err(Error::Local(
                        "Claustrum approved a different consumer name; pending state retained",
                    )
                    .into());
                }
                let enrollment = EnrollmentToken {
                    token,
                    token_generation,
                };
                let mut bytes = serde_json::to_vec(&enrollment).map_err(|_| Error::Protocol)?;
                parse_token(&bytes)?;
                bytes.push(b'\n');
                private_files::write(token_path, &bytes, false)?;
                std::fs::remove_file(&pending_path).map_err(|_| {
                    Error::Local("enrollment saved but pending file cleanup failed")
                })?;
                print(output, "Claustrum enrollment saved privately.")?;
                return grant_permissions(ck, output);
            }
        }
    }
}

fn grant_permissions(ck: &Path, output: &mut impl Write) -> anyhow::Result<()> {
    print(
        output,
        &format!(
            "Granting read access to all current and future credentials in category '{LLM_CATEGORY}'."
        ),
    )?;
    wire::run(grant_at(ck))?;
    print(output, "Claustrum category read access is configured.")?;
    Ok(())
}

async fn grant_at(ck: &Path) -> Result<()> {
    use std::process::Stdio;
    let mut child = tokio::process::Command::new(ck)
        .args(["auth", "grant", "--principal", &format!("enrolled:{NAME}"), "--selector-kind", "category", "--selector", LLM_CATEGORY, "--operation", "read"])
        .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null())
        .kill_on_drop(true).spawn().map_err(|_| Error::Local(
            "Cannot start ck auth grant; enrollment is preserved. Ensure ck is available and rerun openusage-cli claustrum-enroll."
        ))?;
    match tokio::time::timeout(Duration::from_secs(5), child.wait()).await {
        Ok(Ok(status)) if status.success() => Ok(()),
        Err(_) => {
            child.kill().await.map_err(|_| Error::Local(
                "ck auth grant timed out and could not be stopped; enrollment is preserved. Check the operator process before rerunning openusage-cli claustrum-enroll."
            ))?;
            Err(Error::Local(
                "ck auth grant timed out; enrollment is preserved. Rerun openusage-cli claustrum-enroll after checking operator access.",
            ))
        }
        _ => Err(Error::Local(
            "ck auth grant failed; enrollment is preserved. Check operator access and rerun openusage-cli claustrum-enroll.",
        )),
    }
}
