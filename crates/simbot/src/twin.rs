//! `simbot twin-drift <rows.json>`: apply the `simbot-twin-drift/1` rule to a set of rows.
//!
//! Input (`simbot-twin-drift-input/1`):
//! `{"schema":"simbot-twin-drift-input/1","now_ms":..,"rows":[{"key":"..","unit":"..","source":"..",
//!   "band":[lo,hi]|null,"observed":{"value":..,"observed_ms":..}|null,"fresh_ms":..}]}`
//! Output: one JSON object with each row's `state` and a summary. Exit 0 when no row is `drift`
//! or `stale`, 1 otherwise, 2 for bad input. `unknown` never fails a run: missing data is reported,
//! not invented.

#![forbid(unsafe_code)]

use std::fs;
use std::io::{self, Read};
use std::process;

use simbot_core::{Band, DriftState, Observation, compare_drift};

use crate::json_mini::{JsonVal, parse_json};

fn fail(code: &str) -> ! {
    eprintln!("{{\"ok\":false,\"error\":\"{code}\"}}");
    process::exit(2);
}

fn as_u64(v: &JsonVal) -> Option<u64> {
    v.as_i64().and_then(|n| u64::try_from(n).ok())
}

fn read_input(path: &str) -> String {
    if path == "-" {
        let mut s = String::new();
        if io::stdin()
            .take(4 * 1024 * 1024)
            .read_to_string(&mut s)
            .is_err()
        {
            fail("stdin_unreadable");
        }
        return s;
    }
    match fs::metadata(path) {
        Ok(m) if m.len() <= 4 * 1024 * 1024 => {}
        Ok(_) => fail("input_too_large"),
        Err(_) => fail("input_unreadable"),
    }
    fs::read_to_string(path).unwrap_or_else(|_| fail("input_unreadable"))
}

fn parse_band(v: Option<&JsonVal>) -> Result<Option<Band>, &'static str> {
    match v {
        None | Some(JsonVal::Null) => Ok(None),
        Some(b) => {
            let arr = b.as_arr().ok_or("band_must_be_array_or_null")?;
            if arr.len() != 2 {
                return Err("band_must_have_two_numbers");
            }
            let lo = arr[0].as_i64().ok_or("band_lo_not_integer")?;
            let hi = arr[1].as_i64().ok_or("band_hi_not_integer")?;
            Ok(Some(Band { lo, hi }))
        }
    }
}

fn parse_observed(v: Option<&JsonVal>) -> Result<Option<Observation>, &'static str> {
    match v {
        None | Some(JsonVal::Null) => Ok(None),
        Some(o) => {
            let value = o
                .get("value")
                .and_then(JsonVal::as_i64)
                .ok_or("observed_value_not_integer")?;
            let observed_ms = o
                .get("observed_ms")
                .or_else(|| o.get("observed_utc_ms"))
                .and_then(as_u64)
                .ok_or("observed_ms_not_integer")?;
            Ok(Some(Observation { value, observed_ms }))
        }
    }
}

/// Evaluate an input document and return the output JSON plus whether any row failed.
pub fn evaluate(src: &str) -> Result<(String, bool), &'static str> {
    let doc = parse_json(src).map_err(|_| "invalid_json")?;
    if doc.get("schema").and_then(JsonVal::as_str) != Some("simbot-twin-drift-input/1") {
        return Err("schema_must_be_simbot-twin-drift-input/1");
    }
    let now_ms = doc
        .get("now_ms")
        .and_then(as_u64)
        .ok_or("now_ms_not_integer")?;
    let rows = doc
        .get("rows")
        .and_then(JsonVal::as_arr)
        .ok_or("rows_must_be_array")?;
    if rows.len() > 512 {
        return Err("too_many_rows");
    }
    let mut out_rows = Vec::with_capacity(rows.len());
    let (mut matched, mut drift, mut unknown, mut stale) = (0i64, 0i64, 0i64, 0i64);
    for row in rows {
        let key = row
            .get("key")
            .and_then(JsonVal::as_str)
            .ok_or("row_key_missing")?;
        let unit = row.get("unit").and_then(JsonVal::as_str).unwrap_or("");
        let source = row
            .get("source")
            .and_then(JsonVal::as_str)
            .unwrap_or("unknown");
        let fresh_ms = row
            .get("fresh_ms")
            .and_then(as_u64)
            .ok_or("row_fresh_ms_missing")?;
        let band = parse_band(row.get("band"))?;
        let obs = parse_observed(row.get("observed"))?;
        let state = compare_drift(band, obs, now_ms, fresh_ms);
        match state {
            DriftState::Matched => matched += 1,
            DriftState::Drift => drift += 1,
            DriftState::Unknown => unknown += 1,
            DriftState::Stale => stale += 1,
        }
        out_rows.push(JsonVal::Obj(vec![
            ("key".into(), JsonVal::Str(key.into())),
            ("unit".into(), JsonVal::Str(unit.into())),
            ("source".into(), JsonVal::Str(source.into())),
            (
                "value".into(),
                obs.map_or(JsonVal::Null, |o| JsonVal::Num(o.value as f64)),
            ),
            (
                "observed_utc_ms".into(),
                obs.map_or(JsonVal::Null, |o| JsonVal::Num(o.observed_ms as f64)),
            ),
            ("state".into(), JsonVal::Str(state.code().into())),
        ]));
    }
    let failed = drift > 0 || stale > 0;
    let out = JsonVal::Obj(vec![
        ("schema".into(), JsonVal::Str("simbot-twin-drift/1".into())),
        ("ok".into(), JsonVal::Bool(!failed)),
        ("now_ms".into(), JsonVal::Num(now_ms as f64)),
        ("rows".into(), JsonVal::Arr(out_rows)),
        (
            "summary".into(),
            JsonVal::Obj(vec![
                ("matched".into(), JsonVal::Num(matched as f64)),
                ("drift".into(), JsonVal::Num(drift as f64)),
                ("unknown".into(), JsonVal::Num(unknown as f64)),
                ("stale".into(), JsonVal::Num(stale as f64)),
            ]),
        ),
        (
            "physical_acceptance".into(),
            JsonVal::Str("not_evaluated".into()),
        ),
    ]);
    Ok((out.to_json_string(), failed))
}

pub fn print_twin_help() {
    println!(
        "Usage: simbot twin-drift <rows.json|->\n\
         \n\
         Exit codes: 0 = no drift/stale rows (unknown never fails), 1 = drift or stale detected, 2 = bad input.\n\
         \n\
         Minimal input JSON example (accepts observed.observed_ms or observed.observed_utc_ms):\n\
           {{\"schema\":\"simbot-twin-drift-input/1\",\"now_ms\":100000,\"rows\":[\n\
             {{\"key\":\"vbat_mv\",\"unit\":\"mV\",\"source\":\"vd_v1\",\"band\":[3500,4250],\n\
               \"observed\":{{\"value\":4100,\"observed_ms\":99000}},\"fresh_ms\":30000}}\n\
           ]}}"
    );
}

pub fn cmd_twin_drift(rest: &[String]) {
    if rest.iter().any(|a| a == "--help" || a == "-h") {
        print_twin_help();
        return;
    }
    let Some(path) = rest.first() else {
        fail("missing_input_path: pass <rows.json|-> or run `simbot twin-drift --help`")
    };
    let src = read_input(path);
    match evaluate(&src) {
        Ok((json, failed)) => {
            println!("{json}");
            if failed {
                process::exit(1);
            }
        }
        Err(code) => fail(code),
    }
}

#[cfg(test)]
mod tests {
    use super::evaluate;

    #[test]
    fn unknown_never_fails_but_drift_does() {
        let src = r#"{"schema":"simbot-twin-drift-input/1","now_ms":100000,"rows":[
          {"key":"vbat_mv","unit":"mV","source":"vd_v1","band":[3500,4250],"observed":{"value":4100,"observed_ms":99000},"fresh_ms":30000},
          {"key":"firmware","unit":"","source":"registry","band":null,"observed":null,"fresh_ms":30000}]}"#;
        let (out, failed) = evaluate(src).unwrap();
        assert!(!failed);
        assert!(out.contains("\"matched\"") && out.contains("\"unknown\""));
        let drift = src.replace("4100", "3400");
        assert!(evaluate(&drift).unwrap().1);
        // Output-shaped field alias `observed_utc_ms` roundtrips cleanly without silent `unknown`.
        let alias = src.replace("\"observed_ms\"", "\"observed_utc_ms\"");
        let (alias_out, alias_failed) = evaluate(&alias).unwrap();
        assert!(!alias_failed && alias_out.contains("\"matched\""));
    }

    #[test]
    fn wrong_schema_is_rejected() {
        assert!(evaluate(r#"{"schema":"x","now_ms":1,"rows":[]}"#).is_err());
    }
}
