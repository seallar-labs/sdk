//! Local bridge to the enrolled Go PQ mTLS helper. Each invocation is a single
//! request to the fixed sandbox host. No redirect, fallback or automatic replay.
use crate::{Error, files};
use base64::{Engine, engine::general_purpose::STANDARD};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
use serde_json::{Value, json};
use std::io::{ErrorKind, Read, Write};
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const BODY_LIMIT: usize = 192 * 1024;
const REPLY_LIMIT: usize = BODY_LIMIT / 3 * 4 + 400 * 1024;
const DEADLINE: Duration = Duration::from_secs(15);

pub(crate) struct Transport {
    helper: PathBuf,
    enrollment: PathBuf,
    server_pin: String,
    client_pin: String,
}

pub(crate) enum Body<'a> {
    Get,
    Form(&'a str),
    Json(Value),
}

impl Transport {
    pub(crate) fn open(root: &Path, bin: &Path) -> Result<Self, Error> {
        let helper = bin.join("pq-transport");
        let enrollment = root.join("pq");
        files::directory(bin, false)?;
        files::executable(&helper)?;
        files::directory(&enrollment, true)?;
        let server_pin = files::line(&root.join("server.sha256"), 66, false)?;
        let client_pin = files::line(&root.join("client.sha256"), 66, false)?;
        let valid = |s: &str| {
            s.len() == 64
                && s.bytes().any(|b| b != b'0')
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        };
        if !valid(&server_pin) || !valid(&client_pin) || server_pin == client_pin {
            return Err(Error::InvalidEnrollment);
        }
        Ok(Self {
            helper,
            enrollment,
            server_pin,
            client_pin,
        })
    }

    pub(crate) fn request(&self, path: &str, auth: &str, body: Body<'_>) -> Result<Value, Error> {
        let mut headers = json!({
            "Authorization": auth,
            "Accept": "application/json, application/problem+json",
            "X-Seallar-Environment": "sandbox",
        });
        let (method, bytes) = match body {
            Body::Get => ("GET", Vec::new()),
            Body::Form(s) => {
                headers["Content-Type"] = "application/x-www-form-urlencoded".into();
                ("POST", s.as_bytes().to_owned())
            }
            Body::Json(value) => {
                headers["Content-Type"] = "application/json".into();
                ("POST", value.to_string().into_bytes())
            }
        };
        if bytes.len() > 640 * 1024 {
            return Err(Error::InvalidIntent);
        }
        let input = json!({
            "method": method, "path": path, "headers": headers, "body": STANDARD.encode(bytes)
        })
        .to_string();
        if input.len() > 1024 * 1024 {
            return Err(Error::InvalidIntent);
        }
        let mut cmd = Command::new(&self.helper);
        cmd.arg(&self.enrollment)
            .arg(&self.server_pin)
            .arg(&self.client_pin);
        let output = exchange(&mut cmd, input.as_bytes(), DEADLINE)?;
        decode(&output, path == "/v1/signing-requests")
    }
}

fn header<'a>(headers: &'a Value, name: &str) -> Option<&'a str> {
    let mut matching = headers
        .as_object()?
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case(name));
    let [v] = matching.next()?.1.as_array()?.as_slice() else {
        return None;
    };
    if matching.next().is_some() {
        return None;
    }
    v.as_str()
}

fn decode(output: &[u8], submit: bool) -> Result<Value, Error> {
    let wire = crate::json::object(output)?;
    let status = wire["status"].as_u64().ok_or(Error::InvalidResponse)?;
    let headers = &wire["headers"];
    if !matches!(status, 200..=299 | 400..=599)
        || wire["tls"]
            != json!({
                "version": "TLS 1.3", "curve": "X25519MLKEM768", "alpn": "http/1.1",
                "server_key": "ML-DSA-65", "client_key": "ML-DSA-65", "verified_name": "api.seallar.com"
            })
        || !headers.as_object().is_some_and(|h| {
            h.values().all(|vs| {
                vs.as_array()
                    .is_some_and(|list| list.iter().all(Value::is_string))
            })
        })
        || header(headers, "X-Seallar-Environment") != Some("sandbox")
    {
        return Err(Error::InvalidResponse);
    }

    let encoded = wire["body"].as_str().ok_or(Error::InvalidResponse)?;
    if encoded.len() > BODY_LIMIT / 3 * 4 {
        return Err(Error::InvalidResponse);
    }
    let bytes = STANDARD
        .decode(encoded)
        .map_err(|_| Error::InvalidResponse)?;
    let doc = crate::json::object(&bytes);
    if status >= 400 {
        if submit
            && doc.is_ok_and(|p| {
                ["code", "error"].iter().any(|&k| {
                    matches!(
                        p[k].as_str(),
                        Some("execution_unknown" | "operation_or_nonce_conflict")
                    )
                })
            })
        {
            return Err(Error::Uncertain);
        }
        return Err(Error::Http(status as u16));
    }
    if !(status == 200 || (submit && status == 202))
        || !header(headers, "Content-Type").is_some_and(|s| {
            s.split(';')
                .next()
                .unwrap_or_default()
                .trim()
                .eq_ignore_ascii_case("application/json")
        })
    {
        return Err(Error::InvalidResponse);
    }
    doc
}

fn exchange(cmd: &mut Command, input: &[u8], timeout: Duration) -> Result<Vec<u8>, Error> {
    let deadline = Instant::now() + timeout;
    let mut child = cmd
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| Error::Transport)?;
    let result = transfer(&mut child, input, deadline);
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

fn nonblocking(fd: &impl AsFd) -> Result<(), Error> {
    let flags = fcntl_getfl(fd).map_err(|_| Error::Transport)?;
    fcntl_setfl(fd, flags | OFlags::NONBLOCK).map_err(|_| Error::Transport)
}

fn ready(fd: &impl AsFd, flags: PollFlags, deadline: Instant) -> Result<(), Error> {
    let left = deadline
        .checked_duration_since(Instant::now())
        .ok_or(Error::Transport)?;
    let timeout = Timespec::try_from(left).map_err(|_| Error::Transport)?;
    if poll(&mut [PollFd::new(fd, flags)], Some(&timeout)).map_err(|_| Error::Transport)? == 0 {
        return Err(Error::Transport);
    }
    Ok(())
}

// The helper consumes one request through EOF before emitting the response.
// Bound both pipe directions and the final process exit by a single deadline.
fn transfer(child: &mut Child, mut input: &[u8], deadline: Instant) -> Result<Vec<u8>, Error> {
    let mut tx = child.stdin.take().ok_or(Error::Transport)?;
    nonblocking(&tx)?;
    while !input.is_empty() {
        ready(&tx, PollFlags::OUT, deadline)?;
        match tx.write(input) {
            Ok(0) => return Err(Error::Transport),
            Ok(n) => input = &input[n..],
            Err(e) if e.kind() == ErrorKind::WouldBlock => continue,
            Err(_) => return Err(Error::Transport),
        }
    }
    drop(tx);
    let mut rx = child.stdout.take().ok_or(Error::Transport)?;
    nonblocking(&rx)?;
    let mut output = Vec::new();
    let mut chunk = [0; 8192];
    loop {
        ready(&rx, PollFlags::IN, deadline)?;
        match rx.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) if output.len() + n <= REPLY_LIMIT => output.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == ErrorKind::WouldBlock => continue,
            _ => return Err(Error::Transport),
        }
    }
    while Instant::now() < deadline {
        if let Some(status) = child.try_wait().map_err(|_| Error::Transport)? {
            return if status.success() {
                Ok(output)
            } else {
                Err(Error::Transport)
            };
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    Err(Error::Transport)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_pipes_and_exit() {
        let limit = Duration::from_millis(100);
        for input in [&[][..], &[0; 1024 * 1024][..]] {
            assert!(exchange(Command::new("/bin/sleep").arg("5"), input, limit).is_err());
        }
        assert!(
            exchange(
                Command::new("/bin/sh").args(["-c", "exec 1>&-; exec /bin/sleep 5"]),
                b"",
                limit
            )
            .is_err()
        );
        assert!(exchange(Command::new("/bin/cat").arg("/dev/zero"), b"", DEADLINE).is_err());
    }

    #[test]
    fn response_requires_exact_tls_evidence_and_single_sandbox_echo() {
        let valid = json!({
            "status": 200, "body": "e30=",
            "headers": {"Content-Type":["application/json;charset=utf-8"],"x-seallar-environment":["sandbox"]},
            "tls": {"version":"TLS 1.3","curve":"X25519MLKEM768","alpn":"http/1.1",
                "server_key":"ML-DSA-65","client_key":"ML-DSA-65","verified_name":"api.seallar.com"}
        });
        let parse = |wire: &Value| decode(wire.to_string().as_bytes(), false);
        assert!(parse(&valid).is_ok());
        for k in valid["tls"].as_object().unwrap().keys() {
            let mut wire = valid.clone();
            wire["tls"][k] = "unexpected".into();
            assert!(parse(&wire).is_err());
        }
        let mut wire = valid.clone();
        wire["headers"]["X-Seallar-Environment"] = json!(["sandbox"]);
        assert!(parse(&wire).is_err());
        let mut wire = valid;
        wire["status"] = 302.into();
        assert!(parse(&wire).is_err());
    }
}
