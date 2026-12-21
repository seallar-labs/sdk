//! Enrolled sandbox client for an externally approved ERC-20 withdrawal.
//! Keep SBX private and durable. After a submission attempt, reconcile the same
//! request ID and original transaction with [SandboxClient::status].
#![forbid(unsafe_code)]

mod files;
mod json;
mod transport;
mod verify;

use base64::{Engine, engine::general_purpose::STANDARD};
use k256::{ecdsa::VerifyingKey, pkcs8::DecodePublicKey};
use serde_json::{Value, json};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use transport::{Body, Transport};

const APPROVAL_LIMIT: usize = 540_000;
const PROTOCOL: &str = "seallar-sandbox/application-approval/v1";

/// Errors intentionally omit credentials, requests, helper output and server messages.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("Check input files, permissions and the durable sandbox directory.")]
    Files,
    #[error("Check sandbox enrollment and the pinned signing key.")]
    InvalidEnrollment,
    #[error("Invalid request ID, key ID or unsigned transaction.")]
    InvalidIntent,
    #[error("Invalid or expired approval.")]
    InvalidApproval,
    #[error("Receipt verification failed. Reconcile the original request ID using status.")]
    InvalidReceipt,
    #[error("Response validation failed. Use status for an attempted submission.")]
    InvalidResponse,
    #[error("PQ mTLS exchange failed.")]
    Transport,
    #[error("Sandbox returned HTTP {0}. Use status for an attempted submission.")]
    Http(u16),
    #[error("Submission already attempted. Use status with the original request ID.")]
    AlreadySubmitted,
    #[error("Submission outcome is uncertain. Use status with the original request ID.")]
    Uncertain,
    #[error("The outcome is unresolved. Retry only status with the original request ID.")]
    Unresolved,
}

/// The exact original transaction and identifiers. Retain all three for reconciliation.
pub struct WithdrawalIntent {
    request_id: String,
    key_id: String,
    original: String,
}

impl WithdrawalIntent {
    pub fn new(request_id: &str, key_id: &str, original_base64: &str) -> Result<Self, Error> {
        if !valid_id(request_id) || !valid_id(key_id) {
            return Err(Error::InvalidIntent);
        }
        verify::validate_original(original_base64)?;
        Ok(Self {
            request_id: request_id.to_owned(),
            key_id: key_id.to_owned(),
            original: original_base64.to_owned(),
        })
    }

    /// Load one Base64 line from a regular file.
    pub fn from_file(
        request_id: &str,
        key_id: &str,
        path: impl AsRef<Path>,
    ) -> Result<Self, Error> {
        Self::new(
            request_id,
            key_id,
            &files::line(path.as_ref(), 16384, false)?,
        )
    }
}

#[derive(Debug)]
pub struct KeyDescriptor {
    pub key_id: String,
    pub public_key_der: String,
    pub signature_format: String,
    pub max_intent_bytes: usize,
}

#[derive(Debug)]
pub struct ApprovalChallenge {
    pub protocol: &'static str,
    pub expires_at: u64,
    pub digest_b64: String,
}

/// Only Completed carries a verified transaction hash.
#[derive(Debug)]
pub enum SigningResult {
    Completed { transaction_hash: String },
    Reserved,
    Submitted,
    Unknown,
    Failed,
}

fn valid_id(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn unexpired(value: &Value) -> bool {
    value.as_u64().is_some_and(|expiry| {
        expiry <= i64::MAX as u64
            && SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .is_ok_and(|now| now.as_secs() < expiry)
    })
}

fn approval(text: &str) -> Result<Value, Error> {
    if text.len() > APPROVAL_LIMIT {
        return Err(Error::InvalidApproval);
    }
    let proof = json::object(text.as_bytes()).map_err(|_| Error::InvalidApproval)?;
    let signatures = proof["signatures"]
        .as_array()
        .ok_or(Error::InvalidApproval)?;
    if proof.as_object().is_none_or(|obj| obj.len() != 2)
        || !unexpired(&proof["expires_at"])
        || !(1..=8).contains(&signatures.len())
    {
        return Err(Error::InvalidApproval);
    }
    let mut seen = HashSet::new();
    for item in signatures {
        let id = item["approver_id"].as_str().ok_or(Error::InvalidApproval)?;
        let sig = item["signature"].as_str().ok_or(Error::InvalidApproval)?;
        if item.as_object().is_none_or(|obj| obj.len() != 2)
            || !valid_id(id)
            || !seen.insert(id)
            || !(4..=66476).contains(&sig.len())
            || STANDARD.decode(sig).is_err()
        {
            return Err(Error::InvalidApproval);
        }
    }
    Ok(proof)
}

struct Token {
    bearer: String,
    expires: Instant,
}

impl Token {
    fn parse(doc: &Value, signing: bool, started: Instant) -> Result<Self, Error> {
        let token = doc["access_token"].as_str().ok_or(Error::InvalidResponse)?;
        let lifetime = doc["expires_in"].as_u64().ok_or(Error::InvalidResponse)?;
        let scope = doc["scope"].as_str();
        let granted = if signing {
            matches!(scope, Some("read sign" | "sign read"))
        } else {
            scope == Some("read")
        };
        if doc["token_type"] != "Bearer"
            || !(1..=16384).contains(&token.len())
            || !token.bytes().all(|b| b.is_ascii_graphic())
            || !(1..=300).contains(&lifetime)
            || !granted
        {
            return Err(Error::InvalidResponse);
        }
        Ok(Self {
            bearer: format!("Bearer {token}"),
            expires: started + Duration::from_secs(lifetime),
        })
    }

    fn auth(&self) -> Result<&str, Error> {
        if Instant::now() >= self.expires {
            return Err(Error::InvalidResponse);
        }
        Ok(&self.bearer)
    }
}

/// A single enrolled sandbox profile. Uses the locally built pq-transport helper.
pub struct SandboxClient {
    root: PathBuf,
    transport: Transport,
    basic: String,
    pin: String,
}

impl SandboxClient {
    /// The same owner-private SBX directory and submission journal as the JVM pilot.
    pub fn open(root: impl AsRef<Path>) -> Result<Self, Error> {
        Self::open_with_bin(&root, root.as_ref().join("bin"))
    }

    /// Separate trusted helper binaries from credentials on a noexec filesystem.
    pub fn open_with_bin(root: impl AsRef<Path>, bin: impl AsRef<Path>) -> Result<Self, Error> {
        let root = root.as_ref();
        let bin = bin.as_ref();
        if !root.is_absolute() || !bin.is_absolute() {
            return Err(Error::Files);
        }
        files::directory(root, true)?;
        let root = root.canonicalize().map_err(|_| Error::Files)?;
        let transport = Transport::open(&root, bin)?;
        let id = files::line(&root.join("client-id.txt"), 130, false)?;
        let secret = files::line(&root.join("secret.txt"), 122, true)?;
        let basic = STANDARD.encode(format!("{id}:{secret}"));
        let pin = files::line(&root.join("public-key.base64"), 514, false)?;
        let der = STANDARD
            .decode(&pin)
            .map_err(|_| Error::InvalidEnrollment)?;
        if !valid_id(&id) || basic.len() > 160 || VerifyingKey::from_public_key_der(&der).is_err() {
            return Err(Error::InvalidEnrollment);
        }
        Ok(Self {
            root,
            transport,
            basic: format!("Basic {basic}"),
            pin,
        })
    }

    fn token(&self, signing: bool) -> Result<Token, Error> {
        let form = if signing {
            "grant_type=client_credentials&scope=read+sign"
        } else {
            "grant_type=client_credentials&scope=read"
        };
        let started = Instant::now();
        let doc = self
            .transport
            .request("/oauth/token", &self.basic, Body::Form(form))?;
        Token::parse(&doc, signing, started)
    }

    /// Read-only lookup. Rejects a key or approval policy that differs from enrollment.
    pub fn read_key(&self, key_id: &str) -> Result<KeyDescriptor, Error> {
        if !valid_id(key_id) {
            return Err(Error::InvalidIntent);
        }
        self.key(&self.token(false)?, key_id)
    }

    fn key(&self, token: &Token, key_id: &str) -> Result<KeyDescriptor, Error> {
        let path = format!("/v1/signing-keys/{key_id}");
        let response = self.transport.request(&path, token.auth()?, Body::Get)?;
        let data = &response["data"];
        let format = data["signature_format"]
            .as_str()
            .ok_or(Error::InvalidResponse)?;
        let max = data["max_intent_bytes"]
            .as_u64()
            .ok_or(Error::InvalidResponse)?;
        if data["key_id"] != key_id
            || data["public_key_der"] != self.pin
            || data["algorithm"] != "NONE_WITH_ECDSA"
            || data["approval_required"] != true
            || !matches!(format, "RAW" | "DER")
            || !(1..=8192).contains(&max)
        {
            return Err(Error::InvalidEnrollment);
        }
        Ok(KeyDescriptor {
            key_id: key_id.to_owned(),
            public_key_der: self.pin.clone(),
            signature_format: format.to_owned(),
            max_intent_bytes: max as usize,
        })
    }

    fn signing_token(&self, intent: &WithdrawalIntent) -> Result<Token, Error> {
        let token = self.token(true)?;
        let key = self.key(&token, &intent.key_id)?;
        if STANDARD
            .decode(&intent.original)
            .map_err(|_| Error::InvalidIntent)?
            .len()
            > key.max_intent_bytes
        {
            return Err(Error::InvalidIntent);
        }
        Ok(token)
    }

    /// Request the expiring digest for the caller's existing approval process.
    pub fn challenge(&self, intent: &WithdrawalIntent) -> Result<ApprovalChallenge, Error> {
        let token = self.signing_token(intent)?;
        let body = json!({"request_id":intent.request_id, "key_id":intent.key_id, "intent":intent.original});
        let response =
            self.transport
                .request("/v1/approval-challenges", token.auth()?, Body::Json(body))?;
        let data = &response["data"];
        let digest = data["digest_b64"].as_str().ok_or(Error::InvalidResponse)?;
        if data["protocol"] != PROTOCOL
            || !unexpired(&data["expires_at"])
            || digest.len() != 44
            || !STANDARD.decode(digest).is_ok_and(|v| v.len() == 32)
        {
            return Err(Error::InvalidResponse);
        }
        Ok(ApprovalChallenge {
            protocol: PROTOCOL,
            expires_at: data["expires_at"].as_u64().ok_or(Error::InvalidResponse)?,
            digest_b64: digest.to_owned(),
        })
    }

    /// Read external approvals from a bounded JSON file and call [Self::submit].
    pub fn submit_file(
        &self,
        intent: &WithdrawalIntent,
        path: impl AsRef<Path>,
    ) -> Result<SigningResult, Error> {
        self.submit(intent, &files::read(path.as_ref(), APPROVAL_LIMIT, false)?)
    }

    /// Record the attempt before the only signing POST. A missing response triggers
    /// at most one read-only lookup, never a second submission.
    pub fn submit(
        &self,
        intent: &WithdrawalIntent,
        approval_json: &str,
    ) -> Result<SigningResult, Error> {
        let proof = approval(approval_json)?;
        let token = self.signing_token(intent)?;
        if !unexpired(&proof["expires_at"]) {
            return Err(Error::InvalidApproval);
        }
        let body = json!({
            "target":{"kind":"key","id":intent.key_id}, "action":"sign",
            "intent":{"request_id":intent.request_id, "original":intent.original, "approval":proof}
        });
        files::mark(&self.root, &intent.request_id)?;
        if !unexpired(&body["intent"]["approval"]["expires_at"]) {
            return Err(Error::InvalidApproval);
        }
        let response =
            self.transport
                .request("/v1/signing-requests", token.auth()?, Body::Json(body));
        match response {
            Ok(doc) => self.result(&doc["data"], intent),
            Err(Error::Transport | Error::Http(500..=599) | Error::Uncertain) => {
                self.status(intent).map_err(|e| {
                    if matches!(e, Error::InvalidReceipt | Error::InvalidResponse) {
                        e
                    } else {
                        Error::Unresolved
                    }
                })
            }
            Err(e) => Err(e),
        }
    }

    /// Reconcile only the original request. This uses a fresh read-only token.
    pub fn status(&self, intent: &WithdrawalIntent) -> Result<SigningResult, Error> {
        let token = self.token(false)?;
        let path = format!("/v1/signing-requests/{}", intent.request_id);
        match self.transport.request(&path, token.auth()?, Body::Get) {
            Ok(doc) => self.result(&doc["data"], intent),
            Err(Error::Http(404 | 500..=599) | Error::Transport) => Err(Error::Unresolved),
            Err(e) => Err(e),
        }
    }

    fn result(&self, data: &Value, intent: &WithdrawalIntent) -> Result<SigningResult, Error> {
        if data["request_id"] != intent.request_id || data["key_id"] != intent.key_id {
            return Err(Error::InvalidResponse);
        }
        Ok(match data["status"].as_str() {
            Some("COMPLETED") => SigningResult::Completed {
                transaction_hash: verify::verify(data, &intent.original, &self.pin)?,
            },
            Some("RESERVED") => SigningResult::Reserved,
            Some("SUBMITTED") => SigningResult::Submitted,
            Some("UNKNOWN") => SigningResult::Unknown,
            Some("FAILED") => SigningResult::Failed,
            _ => return Err(Error::InvalidResponse),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reject_ambiguous_approvals_expiry_and_duplicate_signers() {
        let valid =
            r#"{"expires_at":4102444800,"signatures":[{"approver_id":"a","signature":"QQ=="}]}"#;
        assert!(approval(valid).is_ok());
        for bad in [
            valid.replace("4102444800", "0"),
            valid.replace("QQ==", "Qf=="),
            valid.replace("4102444800", "4102444800.0"),
            valid.replace("4102444800", "1,\"expires_at\":4102444800"),
            valid.replace("QQ==", "QQ==\",\"x\":\"unused"),
            valid.replace("}]", "},{\"approver_id\":\"a\",\"signature\":\"QQ==\"}]"),
        ] {
            assert!(approval(&bad).is_err());
        }
    }

    #[test]
    fn exact_scope_short_lifetime_and_no_header_injection() {
        let valid =
            json!({"access_token":"token","token_type":"Bearer","expires_in":300,"scope":"read"});
        let parse = |doc: &Value| Token::parse(doc, false, Instant::now());
        assert!(parse(&valid).is_ok());
        assert!(Token::parse(&valid, true, Instant::now()).is_err());
        for (field, value) in [
            ("access_token", json!("token\r\n")),
            ("expires_in", json!(301)),
            ("scope", json!("read sign")),
            ("token_type", json!("DPoP")),
        ] {
            let mut invalid = valid.clone();
            invalid[field] = value;
            assert!(parse(&invalid).is_err());
        }
    }
}
