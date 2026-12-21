//! Verify the receipt against the caller's original bytes and enrolled signing key.
//! The surrounding client checks request ID and key ID before calling this module.
use crate::Error;
use base64::{Engine, engine::general_purpose::STANDARD};
use k256::{
    ecdsa::{RecoveryId, Signature, VerifyingKey},
    pkcs8::DecodePublicKey,
};
use rlp::{Rlp, RlpStream};
use serde_json::Value;
use sha3::{Digest, Keccak256};

fn decode(text: &str, limit: usize) -> Option<Vec<u8>> {
    if text.is_empty() || text.len() > 4 * limit.div_ceil(3) {
        return None;
    }
    let bytes = STANDARD.decode(text).ok()?;
    (bytes.len() <= limit && STANDARD.encode(&bytes) == text).then_some(bytes)
}

// Decode only the fixed list of strings and the empty access list. Re-encoding
// prevents a malformed suffix or an alternative serialization from being ignored.
fn fields<const N: usize>(bytes: &[u8]) -> Option<[&[u8]; N]> {
    let payload = bytes.strip_prefix(&[0x02])?;
    let tx = Rlp::new(payload);
    if !tx.is_list() {
        return None;
    }
    let mut canonical = RlpStream::new_list(N);
    let mut result = [&[][..]; N];
    for (index, field) in result.iter_mut().enumerate() {
        let item = tx.at(index).ok()?;
        if index == 8 {
            if item.as_raw() != [0xc0] {
                return None;
            }
            canonical.begin_list(0);
        } else {
            if !item.is_data() {
                return None;
            }
            let value = item.data().ok()?;
            if index != 5 && index != 7 && (value.len() > 32 || value.first() == Some(&0)) {
                return None;
            }
            canonical.append(&value);
            *field = value;
        }
    }
    (canonical.out().as_ref() == payload).then_some(result)
}

fn transfer(bytes: &[u8]) -> Option<[&[u8]; 9]> {
    let fields = fields::<9>(bytes)?;
    let [chain, nonce, priority, cap, gas, token, value, call, _] = fields;
    if chain.is_empty()
        || nonce.len() > 8
        || (priority.len(), priority) > (cap.len(), cap)
        || gas.is_empty()
        || gas.len() > 8
        || token.len() != 20
        || token == [0; 20]
        || !value.is_empty()
        || call.len() != 68
        || call[..4] != [0xa9, 0x05, 0x9c, 0xbb]
        || call[4..16] != [0; 12]
        || call[16..36] == [0; 20]
        || call[36..] == [0; 32]
    {
        return None;
    }
    Some(fields)
}

pub(crate) fn validate_original(original_base64: &str) -> Result<(), Error> {
    let bytes = decode(original_base64, 8192).ok_or(Error::InvalidIntent)?;
    transfer(&bytes).ok_or(Error::InvalidIntent)?;
    Ok(())
}

fn receipt_signature(data: &Value) -> Option<Signature> {
    let bytes = decode(data["signature"].as_str()?, 78)?;
    let signature = match data["signature_format"].as_str()? {
        "RAW" => Signature::from_slice(&bytes).ok()?,
        "DER" => {
            let sig = Signature::from_der(&bytes).ok()?;
            if sig.to_der().as_bytes() != bytes {
                return None;
            }
            sig
        }
        _ => return None,
    };
    // A provider may return the original s while Ethereum carries its low-s form.
    Some(signature.normalize_s().unwrap_or(signature))
}

fn as_hex(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(bytes))
}

fn verified_hash(data: &Value, original: &str, pin: &str) -> Option<String> {
    let evm = &data["evm"];
    if data["status"] != "COMPLETED"
        || data["algorithm"] != "NONE_WITH_ECDSA"
        || data["public_key_der"] != pin
        || evm["unsigned_transaction"] != original
        || evm["intent"]["raw"] != original
    {
        return None;
    }
    let key = VerifyingKey::from_public_key_der(&decode(pin, 384)?).ok()?;
    let unsigned = decode(original, 8192)?;
    let signed = decode(evm["signed_transaction"].as_str()?, 8272)?;
    let tx = transfer(&unsigned)?;
    let envelope = fields::<12>(&signed)?;
    if tx != envelope[..9] {
        return None;
    }
    let nonce = tx[1].iter().fold(0_u64, |n, &b| (n << 8) | u64::from(b));
    let declared = &evm["intent"]["nonce"];
    let digest = Keccak256::digest(&unsigned);
    let hash = as_hex(&Keccak256::digest(&signed));
    if !(declared == &nonce.to_string() || declared.as_u64() == Some(nonce))
        || evm["digest"] != as_hex(&digest)
        || evm["transaction_hash"] != hash
    {
        return None;
    }

    let parity = match envelope[9] {
        [] => false,
        [1] => true,
        _ => return None,
    };
    let signature = receipt_signature(data)?;
    let (r, s) = signature.split_bytes();
    let minimal = |scalar: &[u8]| scalar.iter().position(|&b| b != 0);
    if envelope[10] != &r[minimal(&r)?..] || envelope[11] != &s[minimal(&s)?..] {
        return None;
    }
    let recovered =
        VerifyingKey::recover_from_prehash(&digest, &signature, RecoveryId::new(parity, false))
            .ok()?;
    let point = key.to_encoded_point(false);
    let address = Keccak256::digest(&point.as_bytes()[1..]);
    (recovered == key && evm["sender"] == as_hex(&address[12..])).then_some(hash)
}

pub(crate) fn verify(
    data: &Value,
    original_base64: &str,
    pinned_key_base64: &str,
) -> Result<String, Error> {
    verified_hash(data, original_base64, pinned_key_base64).ok_or(Error::InvalidReceipt)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (Value, String, String) {
        let example: Value = serde_json::from_str(include_str!(
            "../../jvm/sdk/src/test/resources/withdrawal-example.json"
        ))
        .unwrap();
        (
            example["receipt"]["data"].clone(),
            example["original"].as_str().unwrap().into(),
            example["registered_public_key_der"]
                .as_str()
                .unwrap()
                .into(),
        )
    }

    #[test]
    fn accepts_known_signed_transaction_in_both_signature_formats() {
        let (mut data, original, pin) = fixture();
        let expected = data["evm"]["transaction_hash"].clone();
        validate_original(&original).unwrap();
        assert_eq!(verify(&data, &original, &pin).unwrap(), expected);
        data["signature"] = STANDARD
            .encode(receipt_signature(&data).unwrap().to_bytes())
            .into();
        data["signature_format"] = "RAW".into();
        data["evm"]["intent"]["nonce"] = 0.into();
        assert_eq!(verify(&data, &original, &pin).unwrap(), expected);
    }

    #[test]
    fn rejects_mismatched_original_pin_and_receipt() {
        let (receipt, original, pin) = fixture();
        assert!(verify(&receipt, &pin, &pin).is_err());
        assert!(verify(&receipt, &original, &original).is_err());
        for path in [
            "/status",
            "/algorithm",
            "/public_key_der",
            "/signature",
            "/signature_format",
            "/evm/unsigned_transaction",
            "/evm/signed_transaction",
            "/evm/digest",
            "/evm/transaction_hash",
            "/evm/intent/raw",
            "/evm/intent/nonce",
            "/evm/sender",
        ] {
            let mut altered = receipt.clone();
            *altered.pointer_mut(path).unwrap() = "different".into();
            assert!(verify(&altered, &original, &pin).is_err(), "{path}");
        }
    }

    #[test]
    fn signature_parity_is_bound_even_when_the_reported_hash_agrees() {
        let (mut receipt, original, pin) = fixture();
        let evm = &mut receipt["evm"];
        let mut signed = STANDARD
            .decode(evm["signed_transaction"].as_str().unwrap())
            .unwrap();
        let parity = signed.len() - 67;
        assert_eq!(signed[parity], 0x80);
        signed[parity] = 1;
        evm["signed_transaction"] = STANDARD.encode(&signed).into();
        evm["transaction_hash"] = as_hex(&Keccak256::digest(&signed)).into();
        assert!(verify(&receipt, &original, &pin).is_err());
    }

    #[test]
    fn rejects_noncanonical_and_non_transfer_inputs() {
        let (_, original, _) = fixture();
        let bytes = STANDARD.decode(original).unwrap();
        for end in 0..bytes.len() {
            assert!(validate_original(&STANDARD.encode(&bytes[..end])).is_err());
        }
        for offset in [0, 1, 2, bytes.len() - 69, bytes.len() - 1] {
            let mut bad = bytes.clone();
            bad[offset] ^= 1;
            assert!(validate_original(&STANDARD.encode(bad)).is_err());
        }
        let mut trailing = bytes;
        trailing.push(0);
        assert!(validate_original(&STANDARD.encode(trailing)).is_err());
    }
}
