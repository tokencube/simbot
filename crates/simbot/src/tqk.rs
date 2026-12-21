//! `simbot tqk`: ISO 26262-8 Clause 11 / DO-330 TQL-5 Self-Qualification Runner (`simbot-tqk/1`).
//!
//! Runs all 14 `#![no_std]` safety requirements (`REQ-SAFE-001`..`REQ-SAFE-014`) with paired
//! positive and negative counterexamples directly inside the distributed binary on the user's
//! host CPU/OS, binding the receipt to the running binary's exact SHA-256.

#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::process;
use std::time::Instant;

use simbot_core::run_tqk_self_qualification;

use crate::json_mini::JsonVal;
use crate::sha256::sha256_hex;
use crate::style;

fn current_binary_sha256() -> String {
    env::current_exe()
        .ok()
        .and_then(|p| fs::read(p).ok())
        .map(|b| sha256_hex(&b))
        .unwrap_or_else(|| "unavailable".into())
}

pub fn build_tqk_json() -> (bool, JsonVal) {
    let t0 = Instant::now();
    let rep = run_tqk_self_qualification();
    let elapsed_us = t0.elapsed().as_micros().min(u64::MAX as u128) as u64;
    let bin_sha = current_binary_sha256();
    let ver = option_env!("SIMBOT_RELEASE_VERSION").unwrap_or(env!("CARGO_PKG_VERSION"));

    let checks: Vec<JsonVal> = rep
        .results
        .iter()
        .map(|r| {
            JsonVal::Obj(vec![
                ("req_id".into(), JsonVal::Str(r.req_id.into())),
                ("domain".into(), JsonVal::Str(r.domain.into())),
                ("title".into(), JsonVal::Str(r.title.into())),
                ("positive_ok".into(), JsonVal::Bool(r.positive_ok)),
                ("negative_veto_ok".into(), JsonVal::Bool(r.negative_veto_ok)),
                ("passed".into(), JsonVal::Bool(r.passed)),
            ])
        })
        .collect();

    let canonical = format!(
        "simbot-tqk/1|{ver}|{}|{}|{}/{}|{bin_sha}",
        env::consts::OS,
        env::consts::ARCH,
        rep.passed_count,
        rep.total_count
    );
    let receipt_sha = sha256_hex(canonical.as_bytes());

    let j = JsonVal::Obj(vec![
        ("ok".into(), JsonVal::Bool(rep.all_passed)),
        ("schema".into(), JsonVal::Str("simbot-tqk/1".into())),
        ("version".into(), JsonVal::Str(ver.into())),
        ("host_os".into(), JsonVal::Str(env::consts::OS.into())),
        ("host_arch".into(), JsonVal::Str(env::consts::ARCH.into())),
        ("binary_sha256".into(), JsonVal::Str(bin_sha)),
        ("unsafe_forbidden".into(), JsonVal::Bool(true)),
        ("no_std_core".into(), JsonVal::Bool(true)),
        ("passed_count".into(), JsonVal::Num(rep.passed_count as f64)),
        ("total_count".into(), JsonVal::Num(rep.total_count as f64)),
        ("elapsed_us".into(), JsonVal::Num(elapsed_us as f64)),
        (
            "qualification_target".into(),
            JsonVal::Str("ISO 26262-8 Clause 11 (TCL2/3) / DO-330 TQL-5 Readiness".into()),
        ),
        (
            "third_party_certification".into(),
            JsonVal::Str("not_certified".into()),
        ),
        (
            "physical_acceptance".into(),
            JsonVal::Str("not_evaluated".into()),
        ),
        ("receipt_sha256".into(), JsonVal::Str(receipt_sha)),
        ("checks".into(), JsonVal::Arr(checks)),
    ]);
    (rep.all_passed, j)
}

pub fn print_tqk_help() {
    println!(
        "Usage:\n\
         \x20 simbot tqk [--json] [--export <receipt.json>]\n\
         \n\
         ISO 26262-8 Clause 11 / DO-330 TQL-5 Self-Qualification Runner (simbot-tqk/1).\n\
         Executes all 14 deterministic #![no_std] safety requirements (REQ-SAFE-001..014)\n\
         with paired positive & negative counterexamples on the live binary and host CPU.\n\
         Honest boundary: self-qualification readiness only (third_party_certification=not_certified)."
    );
}

pub fn cmd_tqk(args: &[String]) {
    if args.iter().any(|a| a == "--help" || a == "-h") {
        print_tqk_help();
        return;
    }
    let want_json = args.iter().any(|a| a == "--json");
    let export_path = args
        .windows(2)
        .find(|w| w[0] == "--export")
        .map(|w| w[1].as_str());

    let (all_ok, j) = build_tqk_json();
    let serialized = j.to_json_string();
    if let Some(p) = export_path {
        if let Err(e) = fs::write(p, &serialized) {
            eprintln!("{{\"ok\":false,\"error\":\"tqk_export_failed:{e}\"}}");
            process::exit(1);
        }
    }
    if want_json {
        println!("{serialized}");
    } else {
        let passed = j.get("passed_count").and_then(JsonVal::as_i64).unwrap_or(0);
        let total = j.get("total_count").and_then(JsonVal::as_i64).unwrap_or(0);
        let us = j.get("elapsed_us").and_then(JsonVal::as_i64).unwrap_or(0);
        let ver = j.get("version").and_then(JsonVal::as_str).unwrap_or("");
        let bsha = j.get("binary_sha256").and_then(JsonVal::as_str).unwrap_or("");
        let badge = if all_ok {
            style::ok(&format!("✓ {passed}/{total} PASS"))
        } else {
            style::err(&format!("✗ {passed}/{total} FAIL"))
        };
        println!(
            "{} {}  {}  {}  {}",
            style::bold("simbot tqk"),
            style::dim(&format!("v{ver}")),
            badge,
            style::dim(&format!("{us} us")),
            style::dim("ISO 26262-8 / DO-330 TQL-5 Readiness")
        );
        println!("  {} {}", style::dim("binary_sha256:"), style::dim(bsha));
        if let Some(arr) = j.get("checks").and_then(JsonVal::as_arr) {
            for c in arr {
                let id = c.get("req_id").and_then(JsonVal::as_str).unwrap_or("");
                let ok = c.get("passed").and_then(JsonVal::as_bool).unwrap_or(false);
                let title = c.get("title").and_then(JsonVal::as_str).unwrap_or("");
                let mark = if ok { style::ok("✓ PASS") } else { style::err("✗ FAIL") };
                println!("  {mark}  {}  {title}", style::cmd(id));
            }
        }
        println!(
            "  {}",
            style::dim("note: third_party_certification=not_certified · physical_acceptance=not_evaluated")
        );
    }
    if !all_ok {
        process::exit(1);
    }
}
