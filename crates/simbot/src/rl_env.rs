//! `simbot rl-env`: deterministic RLVR (Reinforcement Learning with Verifiable Rewards)
//! physical-compiler environment CLI.
//!
//! Rewards (`0` or `1`) come strictly from `simbot-core`'s deterministic electrical and
//! gate-drive verifiers—never from LLM self-grading.

#![forbid(unsafe_code)]

use std::fs;
use std::process;

use simbot_core::{
    RL_TASKS, RlDomain, WireDecl, check_wiring_task_requirement, evaluate_builtin_rl_pair,
    lookup_rl_task,
};

use crate::json_mini::JsonVal;
use crate::pin_check::{check_wiring, parse_wiring_spec};
use crate::sha256::sha256_hex;

const MAX_ACTION_BYTES: u64 = 1024 * 1024;

pub fn print_rl_env_help() {
    println!(
        "Usage:\n\
           simbot rl-env --list\n\
           simbot rl-env --benchmark\n\
           simbot rl-env --task <task-id> --wiring <action.toml>\n\
         \n\
         Deterministic RLVR physical-compiler environment (0/1 verifiable rewards from Rust).\n\
         Exit codes: 0 = pass / benchmark sharp, 1 = policy vetoed (reward 0), 2 = invalid CLI input.\n\
         Note: software verifier rewards never replace bench sign-off (physical_acceptance: not_evaluated)."
    );
}

fn fail_input(err: &str) -> ! {
    let j = JsonVal::Obj(vec![
        ("ok".into(), JsonVal::Bool(false)),
        ("schema".into(), JsonVal::Str("simbot-rl-env/1".into())),
        ("error".into(), JsonVal::Str(err.into())),
    ]);
    eprintln!("{}", j.to_json_string());
    process::exit(2);
}

fn cmd_list() {
    let tasks: Vec<JsonVal> = RL_TASKS
        .iter()
        .map(|t| {
            JsonVal::Obj(vec![
                ("id".into(), JsonVal::Str(t.id.into())),
                ("domain".into(), JsonVal::Str(t.domain.slug().into())),
                ("board".into(), JsonVal::Str(t.board.slug().into())),
                ("logic_mv".into(), JsonVal::Num(f64::from(t.board.logic_mv()))),
                ("title".into(), JsonVal::Str(t.title.into())),
                ("oracle_rule".into(), JsonVal::Str(t.oracle_rule.into())),
                (
                    "expected_naive_verdict".into(),
                    JsonVal::Str(t.expected_naive_verdict.into()),
                ),
                (
                    "expected_calibrated_verdict".into(),
                    JsonVal::Str(t.expected_calibrated_verdict.into()),
                ),
            ])
        })
        .collect();
    let j = JsonVal::Obj(vec![
        ("ok".into(), JsonVal::Bool(true)),
        ("schema".into(), JsonVal::Str("simbot-rl-env-list/1".into())),
        ("task_count".into(), JsonVal::Num(tasks.len() as f64)),
        (
            "reward_source".into(),
            JsonVal::Str("deterministic_rust_compiler".into()),
        ),
        (
            "physical_acceptance".into(),
            JsonVal::Str("not_evaluated".into()),
        ),
        ("tasks".into(), JsonVal::Arr(tasks)),
    ]);
    println!("{}", j.to_json_string());
}

fn cmd_benchmark() {
    let mut rows = Vec::with_capacity(RL_TASKS.len());
    let mut naive_score = 0u16;
    let mut calibrated_score = 0u16;
    let mut all_sharp = true;

    for t in RL_TASKS {
        let Some(res) = evaluate_builtin_rl_pair(t.id) else {
            fail_input(&format!("missing_builtin_task:{}", t.id));
        };
        naive_score += u16::from(res.naive_reward);
        calibrated_score += u16::from(res.calibrated_reward);
        if !res.sharp {
            all_sharp = false;
        }
        rows.push(JsonVal::Obj(vec![
            ("task_id".into(), JsonVal::Str(res.task_id.into())),
            ("board".into(), JsonVal::Str(t.board.slug().into())),
            ("domain".into(), JsonVal::Str(t.domain.slug().into())),
            ("naive_verdict".into(), JsonVal::Str(res.naive_verdict.into())),
            ("naive_reward".into(), JsonVal::Num(f64::from(res.naive_reward))),
            (
                "calibrated_verdict".into(),
                JsonVal::Str(res.calibrated_verdict.into()),
            ),
            (
                "calibrated_reward".into(),
                JsonVal::Num(f64::from(res.calibrated_reward)),
            ),
            ("sharp".into(), JsonVal::Bool(res.sharp)),
        ]));
    }

    let j = JsonVal::Obj(vec![
        ("ok".into(), JsonVal::Bool(all_sharp)),
        (
            "schema".into(),
            JsonVal::Str("simbot-rl-env-benchmark/1".into()),
        ),
        ("task_count".into(), JsonVal::Num(RL_TASKS.len() as f64)),
        ("naive_score".into(), JsonVal::Num(f64::from(naive_score))),
        (
            "calibrated_score".into(),
            JsonVal::Num(f64::from(calibrated_score)),
        ),
        ("discriminator_sharp".into(), JsonVal::Bool(all_sharp)),
        (
            "reward_source".into(),
            JsonVal::Str("deterministic_rust_compiler".into()),
        ),
        (
            "physical_acceptance".into(),
            JsonVal::Str("not_evaluated".into()),
        ),
        ("episodes".into(), JsonVal::Arr(rows)),
    ]);
    println!("{}", j.to_json_string());
    if !all_sharp {
        process::exit(1);
    }
}

fn cmd_step_wiring(task_id: &str, wiring_path: &str) {
    let Some(task) = lookup_rl_task(task_id) else {
        fail_input(&format!("unknown_rl_task:{task_id}"));
    };
    if task.domain != RlDomain::PinWiring {
        match task.domain {
            RlDomain::GateDrivePwm => fail_input(&format!(
                "task_requires_pwm_vcd_use_pwm_check_or_benchmark:{task_id}"
            )),
            RlDomain::SensorFusionInput | RlDomain::ActuatorOutput => fail_input(&format!(
                "task_is_builtin_shan_io_benchmark_only:{task_id}"
            )),
            RlDomain::PinWiring => {}
        }
    }
    let meta = fs::metadata(wiring_path)
        .unwrap_or_else(|e| fail_input(&format!("read_failed:{wiring_path}:{e}")));
    if meta.len() > MAX_ACTION_BYTES {
        fail_input(&format!("action_too_large:{wiring_path}"));
    }
    let raw = fs::read(wiring_path)
        .unwrap_or_else(|e| fail_input(&format!("read_failed:{wiring_path}:{e}")));
    let text = String::from_utf8(raw.clone()).unwrap_or_else(|_| fail_input("action_not_utf8"));
    let spec = parse_wiring_spec(&text).unwrap_or_else(|e| fail_input(&e));

    let board_matches = spec.board == task.board;
    let report = check_wiring(&spec);
    let decls: Vec<WireDecl<'_>> = spec
        .wires
        .iter()
        .map(|w| WireDecl {
            signal: &w.signal,
            pin: &w.pin,
            role: w.role,
            voltage_mv: w.voltage_mv,
            pulls_at_boot: w.pulls_at_boot,
        })
        .collect();
    let req_check = check_wiring_task_requirement(task.id, spec.power_stage, &decls);

    let (passed, verdict, missing_req) = if !board_matches {
        (false, "VETO_WRONG_TARGET_BOARD", None)
    } else if !report.verdict.is_pass() {
        (false, report.verdict.code(), None)
    } else if let Err(req_err) = req_check {
        (false, "VETO_TASK_REQUIREMENT_UNMET", Some(req_err))
    } else {
        (true, report.verdict.code(), None)
    };
    let reward = if passed { 1.0 } else { 0.0 };

    let j = JsonVal::Obj(vec![
        ("ok".into(), JsonVal::Bool(passed)),
        ("schema".into(), JsonVal::Str("simbot-rl-env/1".into())),
        ("task_id".into(), JsonVal::Str(task.id.into())),
        ("expected_board".into(), JsonVal::Str(task.board.slug().into())),
        ("submitted_board".into(), JsonVal::Str(spec.board.slug().into())),
        ("pin_verdict".into(), JsonVal::Str(report.verdict.code().into())),
        ("verdict".into(), JsonVal::Str(verdict.into())),
        (
            "task_requirement_error".into(),
            missing_req.map(|s| JsonVal::Str(s.into())).unwrap_or(JsonVal::Null),
        ),
        ("reward".into(), JsonVal::Num(reward)),
        ("done".into(), JsonVal::Bool(true)),
        ("action_sha256".into(), JsonVal::Str(sha256_hex(&raw))),
        (
            "reward_source".into(),
            JsonVal::Str("deterministic_rust_compiler".into()),
        ),
        (
            "physical_acceptance".into(),
            JsonVal::Str("not_evaluated".into()),
        ),
    ]);
    println!("{}", j.to_json_string());
    if !passed {
        process::exit(1);
    }
}

pub fn cmd_rl_env(args: &[String]) {
    if args.is_empty() || args.iter().any(|a| a == "--help" || a == "-h") {
        print_rl_env_help();
        return;
    }
    let mut mode_list = false;
    let mut mode_bench = false;
    let mut task_id: Option<&str> = None;
    let mut wiring_path: Option<&str> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--list" => mode_list = true,
            "--benchmark" => mode_bench = true,
            "--json" => {}
            "--task" => {
                i += 1;
                task_id = Some(args.get(i).map(String::as_str).unwrap_or_else(|| fail_input("missing_value_for_task")));
            }
            "--wiring" => {
                i += 1;
                wiring_path = Some(args.get(i).map(String::as_str).unwrap_or_else(|| fail_input("missing_value_for_wiring")));
            }
            other => fail_input(&format!("unknown_flag:{other}")),
        }
        i += 1;
    }

    if mode_list {
        cmd_list();
    } else if mode_bench {
        cmd_benchmark();
    } else if let (Some(tid), Some(wp)) = (task_id, wiring_path) {
        cmd_step_wiring(tid, wp);
    } else {
        fail_input("usage: simbot rl-env --list | --benchmark | --task <id> --wiring <file.toml>");
    }
}
