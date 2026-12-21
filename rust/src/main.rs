#![forbid(unsafe_code)]

use seallar_sdk::{Error, SandboxClient, SigningResult, WithdrawalIntent};
use std::{env, process::ExitCode};

const USAGE: &str = "\
Set SBX to an absolute, private sandbox enrollment directory.
Usage:
  seallar-sandbox challenge REQUEST_ID KEY_ID ORIGINAL.base64
  seallar-sandbox submit    REQUEST_ID KEY_ID ORIGINAL.base64 APPROVAL.json
  seallar-sandbox status    REQUEST_ID KEY_ID ORIGINAL.base64
Exit 3 means check status only. Keep the original request ID and transaction.";

fn main() -> ExitCode {
    let Ok(args) = env::args_os()
        .skip(1)
        .map(|a| a.into_string())
        .collect::<Result<Vec<_>, _>>()
    else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    if args == ["--help"] {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    if !matches!(
        (args.first().map(String::as_str), args.len()),
        (Some("challenge" | "status"), 4) | (Some("submit"), 5)
    ) {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    }
    match run(&args) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!("{error}");
            match error {
                Error::AlreadySubmitted | Error::Uncertain | Error::Unresolved => ExitCode::from(3),
                _ => ExitCode::FAILURE,
            }
        }
    }
}

fn run(args: &[String]) -> Result<u8, Error> {
    let rid = &args[1];
    let key = &args[2];
    let intent = WithdrawalIntent::from_file(rid, key, &args[3])?;
    let home = env::var_os("SBX").ok_or(Error::Files)?;
    let client = match env::var_os("SEALLAR_SANDBOX_BIN") {
        Some(bin) => SandboxClient::open_with_bin(home, bin)?,
        None => SandboxClient::open(home)?,
    };
    let result = match args[0].as_str() {
        "challenge" => {
            let challenge = client.challenge(&intent)?;
            println!(
                "request_id={rid}\nkey_id={key}\nprotocol={}\nexpires_at={}\ndigest_b64={}",
                challenge.protocol, challenge.expires_at, challenge.digest_b64
            );
            return Ok(0);
        }
        "submit" => client.submit_file(&intent, &args[4])?,
        _ => client.status(&intent)?,
    };
    let status = match result {
        SigningResult::Completed { transaction_hash } => {
            println!(
                "request_id={rid}\nstatus=COMPLETED\nverified=true\ntransaction_hash={transaction_hash}"
            );
            return Ok(0);
        }
        SigningResult::Failed => {
            println!("request_id={rid}\nstatus=FAILED");
            return Ok(1);
        }
        SigningResult::Reserved => "RESERVED",
        SigningResult::Submitted => "SUBMITTED",
        SigningResult::Unknown => "UNKNOWN",
    };
    println!("request_id={rid}\nstatus={status}\nnext=status");
    Ok(3)
}
