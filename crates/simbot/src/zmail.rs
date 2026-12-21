//! `simbot zmail`: zero-dependency, `#![forbid(unsafe_code)]` federated Agent-to-Agent &
//! Simbot-to-Simbot asynchronous message protocol (`simbot-zmail/1`, GitHub/email-patch style).
//!
//! Enables multiple Simbot instances (MacBook, HK server, Barn VMs, Cambridge lab, edge robots)
//! to exchange structured, SHA-256 verifiable envelopes with Git SHA, hardware receipt digests,
//! and reply threading without coupling live sockets.

#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::json_mini::{JsonVal, parse_json};
use crate::sha256::sha256_hex;

pub fn zmail_spool_dir() -> PathBuf {
    if let Ok(custom) = env::var("SIMBOT_ZMAIL_DIR") {
        if !custom.trim().is_empty() {
            return PathBuf::from(custom);
        }
    }
    if let Ok(home) = env::var("HOME") {
        return PathBuf::from(home).join(".simbot").join("zmail");
    }
    env::temp_dir().join("simbot-zmail")
}

pub fn build_zmail_envelope(
    from: &str,
    to: &str,
    subject: &str,
    body: &str,
    git_sha: &str,
    reply_to: Option<&str>,
    created_unix_s: u64,
) -> JsonVal {
    let reply_s = reply_to.unwrap_or("");
    let canonical = format!(
        "simbot-zmail/1|{from}|{to}|{subject}|{body}|{git_sha}|{reply_s}|{created_unix_s}"
    );
    let msg_sha = sha256_hex(canonical.as_bytes());
    let msg_id = format!("zm-{}", &msg_sha[..16]);
    JsonVal::Obj(vec![
        ("schema".into(), JsonVal::Str("simbot-zmail/1".into())),
        ("id".into(), JsonVal::Str(msg_id)),
        ("from".into(), JsonVal::Str(from.into())),
        ("to".into(), JsonVal::Str(to.into())),
        ("subject".into(), JsonVal::Str(subject.into())),
        ("body".into(), JsonVal::Str(body.into())),
        ("git_sha".into(), JsonVal::Str(git_sha.into())),
        (
            "reply_to".into(),
            reply_to.map(|r| JsonVal::Str(r.into())).unwrap_or(JsonVal::Null),
        ),
        ("created_unix_s".into(), JsonVal::Num(created_unix_s as f64)),
        ("allow_physical_actuation".into(), JsonVal::Bool(false)),
        ("envelope_sha256".into(), JsonVal::Str(msg_sha)),
    ])
}

pub fn verify_zmail_envelope(text: &str) -> Result<JsonVal, String> {
    let parsed = parse_json(text).map_err(|e| format!("zmail_invalid_json:{e}"))?;
    let schema = parsed.get("schema").and_then(JsonVal::as_str).unwrap_or("");
    if schema != "simbot-zmail/1" {
        return Err(format!("zmail_bad_schema:{schema}"));
    }
    let from = parsed.get("from").and_then(JsonVal::as_str).ok_or("zmail_missing_from")?;
    let to = parsed.get("to").and_then(JsonVal::as_str).ok_or("zmail_missing_to")?;
    let subject = parsed.get("subject").and_then(JsonVal::as_str).ok_or("zmail_missing_subject")?;
    let body = parsed.get("body").and_then(JsonVal::as_str).ok_or("zmail_missing_body")?;
    let git_sha = parsed.get("git_sha").and_then(JsonVal::as_str).unwrap_or("");
    let reply_s = parsed.get("reply_to").and_then(JsonVal::as_str).unwrap_or("");
    let ts = parsed
        .get("created_unix_s")
        .and_then(JsonVal::as_i64)
        .ok_or("zmail_missing_created_unix_s")? as u64;
    let got_sha = parsed
        .get("envelope_sha256")
        .and_then(JsonVal::as_str)
        .ok_or("zmail_missing_envelope_sha256")?;

    let canonical = format!(
        "simbot-zmail/1|{from}|{to}|{subject}|{body}|{git_sha}|{reply_s}|{ts}"
    );
    let expected = sha256_hex(canonical.as_bytes());
    if !expected.eq_ignore_ascii_case(got_sha) {
        return Err(format!("VETO_ZMAIL_TAMPERED:expected={expected} got={got_sha}"));
    }
    Ok(parsed)
}

pub fn print_zmail_help() {
    println!(
        "Usage:\n\
         \x20 simbot zmail compose --from <node@simbot> --to <peer@simbot> --subject <S> --body <B> [--git-sha SHA] [--reply-to ID] [--save]\n\
         \x20 simbot zmail verify <message.json>\n\
         \x20 simbot zmail inbox [--json]\n\
         \n\
         Federated Simbot-to-Simbot asynchronous message envelopes (simbot-zmail/1).\n\
         Every message is SHA-256 tamper-evident, Git-anchored, and read-only safe by default.\n\
         Local spool: $SIMBOT_ZMAIL_DIR (default ~/.simbot/zmail)."
    );
}

fn flag_val<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].as_str())
}

pub fn cmd_zmail(args: &[String]) {
    if args.is_empty() || args.iter().any(|a| a == "--help" || a == "-h") {
        print_zmail_help();
        return;
    }
    let sub = args[0].as_str();
    let rest = &args[1..];
    let spool = zmail_spool_dir();

    match sub {
        "compose" => {
            let from = flag_val(rest, "--from").unwrap_or("local@simbot.io");
            let Some(to) = flag_val(rest, "--to") else {
                eprintln!("{{\"ok\":false,\"error\":\"missing_required_flag:--to\"}}");
                process::exit(2);
            };
            let Some(subject) = flag_val(rest, "--subject") else {
                eprintln!("{{\"ok\":false,\"error\":\"missing_required_flag:--subject\"}}");
                process::exit(2);
            };
            let body = flag_val(rest, "--body").unwrap_or("");
            let git_sha = flag_val(rest, "--git-sha").unwrap_or("HEAD");
            let reply_to = flag_val(rest, "--reply-to");
            let now_s = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let env_json = build_zmail_envelope(from, to, subject, body, git_sha, reply_to, now_s);
            let serialized = env_json.to_json_string();
            if rest.iter().any(|a| a == "--save") {
                let id = env_json.get("id").and_then(JsonVal::as_str).unwrap_or("zm-msg");
                let outbox = spool.join("outbox");
                if let Err(e) = fs::create_dir_all(&outbox)
                    .and_then(|_| fs::write(outbox.join(format!("{id}.json")), &serialized))
                {
                    eprintln!("{{\"ok\":false,\"error\":\"zmail_save_failed:{e}\"}}");
                    process::exit(1);
                }
            }
            println!("{serialized}");
        }
        "verify" => {
            let Some(path) = rest.first() else {
                eprintln!("{{\"ok\":false,\"error\":\"usage: simbot zmail verify <message.json>\"}}");
                process::exit(2);
            };
            let txt = match fs::read_to_string(Path::new(path)) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("{{\"ok\":false,\"error\":\"zmail_read_failed:{e}\"}}");
                    process::exit(2);
                }
            };
            match verify_zmail_envelope(&txt) {
                Ok(j) => {
                    let out = JsonVal::Obj(vec![
                        ("ok".into(), JsonVal::Bool(true)),
                        ("verdict".into(), JsonVal::Str("PASS_ZMAIL_VERIFIED".into())),
                        ("id".into(), j.get("id").cloned().unwrap_or(JsonVal::Null)),
                        ("from".into(), j.get("from").cloned().unwrap_or(JsonVal::Null)),
                        ("to".into(), j.get("to").cloned().unwrap_or(JsonVal::Null)),
                        ("subject".into(), j.get("subject").cloned().unwrap_or(JsonVal::Null)),
                    ]);
                    println!("{}", out.to_json_string());
                }
                Err(e) => {
                    eprintln!("{{\"ok\":false,\"error\":\"{}\"}}", e.replace('"', "'"));
                    process::exit(1);
                }
            }
        }
        "inbox" => {
            let want_json = rest.iter().any(|a| a == "--json");
            let mut msgs = Vec::new();
            for sub_dir in ["inbox", "outbox"] {
                let dir = spool.join(sub_dir);
                if let Ok(rd) = fs::read_dir(&dir) {
                    let mut paths: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
                    paths.sort();
                    for p in paths {
                        if p.extension().and_then(|s| s.to_str()) != Some("json") {
                            continue;
                        }
                        if let Ok(txt) = fs::read_to_string(&p) {
                            let ok = verify_zmail_envelope(&txt).is_ok();
                            if let Ok(j) = parse_json(&txt) {
                                msgs.push(JsonVal::Obj(vec![
                                    ("box".into(), JsonVal::Str(sub_dir.into())),
                                    ("verified".into(), JsonVal::Bool(ok)),
                                    ("id".into(), j.get("id").cloned().unwrap_or(JsonVal::Null)),
                                    ("from".into(), j.get("from").cloned().unwrap_or(JsonVal::Null)),
                                    ("to".into(), j.get("to").cloned().unwrap_or(JsonVal::Null)),
                                    ("subject".into(), j.get("subject").cloned().unwrap_or(JsonVal::Null)),
                                ]));
                            }
                        }
                    }
                }
            }
            let out = JsonVal::Obj(vec![
                ("ok".into(), JsonVal::Bool(true)),
                ("schema".into(), JsonVal::Str("simbot-zmail-inbox/1".into())),
                ("spool_dir".into(), JsonVal::Str(spool.to_string_lossy().to_string())),
                ("count".into(), JsonVal::Num(msgs.len() as f64)),
                ("messages".into(), JsonVal::Arr(msgs.clone())),
            ]);
            if want_json {
                println!("{}", out.to_json_string());
            } else {
                println!("simbot zmail inbox (dir={}, {} message(s))", spool.to_string_lossy(), msgs.len());
                for m in &msgs {
                    println!(
                        "  [{}] {}  {} -> {}  {} (verified={})",
                        m.get("box").and_then(JsonVal::as_str).unwrap_or(""),
                        m.get("id").and_then(JsonVal::as_str).unwrap_or(""),
                        m.get("from").and_then(JsonVal::as_str).unwrap_or(""),
                        m.get("to").and_then(JsonVal::as_str).unwrap_or(""),
                        m.get("subject").and_then(JsonVal::as_str).unwrap_or(""),
                        m.get("verified").and_then(JsonVal::as_bool).unwrap_or(false)
                    );
                }
            }
        }
        other => {
            eprintln!(
                "{{\"ok\":false,\"error\":\"unknown_zmail_subcommand:{}\"}}",
                other.replace(['"', '\\'], "")
            );
            process::exit(2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zmail_envelope_verifies_and_detects_tampering() {
        let env = build_zmail_envelope(
            "macbook@simbot.io",
            "cambridge@simbot.io",
            "H4 VCD preflight receipt",
            "PASS_SAFE_DEADBAND 750ns",
            "8318236",
            None,
            1_797_869_000,
        );
        let txt = env.to_json_string();
        verify_zmail_envelope(&txt).unwrap();

        let tampered = txt.replace("750ns", "200ns");
        let err = verify_zmail_envelope(&tampered).unwrap_err();
        assert!(err.starts_with("VETO_ZMAIL_TAMPERED"));
    }
}
