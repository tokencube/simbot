//! `simbot pwm-check`: read a logic-analyzer VCD capture of gate-drive signals and check it.
//!
//! Checks, in order (first match wins, same order as `formal/pio_probe/PioProbe.lean`):
//! 1. shoot-through: high side and low side of one phase conducting at the same time;
//! 2. unsafe idle: a switch conducting while `moe_en` is low or `bkin_ok` is low;
//! 3. no deadband edge seen: capture too short or switches never toggled (never a pass);
//! 4. deadband shorter than `min_deadband_ns`.
//!
//! Signal levels: a value of `1` means "on" for high-side pins, `bkin_ok` and `moe_en`. Low-side
//! pins follow `low_side_polarity`. Pins not listed in the spec are held off, and an unlisted
//! `bkin_ok` / `moe_en` is assumed asserted and reported in `assumed`.

#![forbid(unsafe_code)]

use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read};
use std::process;
use std::time::Instant;

use simbot_core::{
    LowSidePolarity, PIN_BKIN_OK, PIN_MOE_EN, PIN_UH, PIN_UL, PIN_VH, PIN_VL, PIN_WH, PIN_WL,
    PioEdgeSample, PioProbeReport, PioProbeStream, PioProbeVerdict, analyze_pio_gate_capture,
};

use crate::json_mini::JsonVal;
use crate::sha256::{Sha256Hasher, sha256_hex};

/// Legacy 1 ns/tick rate used by in-memory `Capture` slices.
const NS_TICK_RATE_MHZ: u32 = 1_000;
/// Exact 1 ps/tick rate used by streaming CSV & VCD checkers so sub-nanosecond
/// edges (e.g. `499.5 ns` vs `500.0 ns`) are subtracted before any display rounding.
const PS_TICK_RATE_MHZ: u32 = 1_000_000;
const MAX_SPEC_BYTES: u64 = 1024 * 1024;

const SIGNALS: [(&str, u8); 8] = [
    ("uh", PIN_UH),
    ("ul", PIN_UL),
    ("vh", PIN_VH),
    ("vl", PIN_VL),
    ("wh", PIN_WH),
    ("wl", PIN_WL),
    ("bkin_ok", PIN_BKIN_OK),
    ("moe_en", PIN_MOE_EN),
];
const PHASES: [(u8, u8, &str); 3] = [(PIN_UH, PIN_UL, "U"), (PIN_VH, PIN_VL, "V"), (PIN_WH, PIN_WL, "W")];

/// Parsed `bridge.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BridgeSpec {
    pub low_side: LowSidePolarity,
    pub min_deadband_ns: u32,
    /// `(pin bit, VCD signal name)`.
    pub pins: Vec<(u8, String)>,
}

fn strip_comment(line: &str) -> &str {
    let mut in_str = false;
    for (i, ch) in line.char_indices() {
        match ch {
            '"' => in_str = !in_str,
            '#' if !in_str => return &line[..i],
            _ => {}
        }
    }
    line
}

fn unquote(v: &str) -> Result<&str, String> {
    if v.len() >= 2 && v.starts_with('"') && v.ends_with('"') {
        Ok(&v[1..v.len() - 1])
    } else {
        Err(format!("spec_value_must_be_quoted:{v}"))
    }
}

/// Parse the small TOML subset used by `bridge.toml`.
pub fn parse_bridge_spec(text: &str) -> Result<BridgeSpec, String> {
    let mut section = String::new();
    let mut low_side = None;
    let mut min_db = None;
    let mut pins: Vec<(u8, String)> = Vec::new();
    for (idx, raw) in text.lines().enumerate() {
        let line = strip_comment(raw).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            if !line.ends_with(']') {
                return Err(format!("spec_syntax_error:line_{}", idx + 1));
            }
            section = line[1..line.len() - 1].trim().to_string();
            if section != "pins" {
                return Err(format!("spec_unknown_section:{section}"));
            }
            continue;
        }
        let (k, v) = line
            .split_once('=')
            .ok_or_else(|| format!("spec_syntax_error:line_{}", idx + 1))?;
        let (k, v) = (k.trim(), v.trim());
        if section.is_empty() {
            match k {
                "low_side_polarity" => {
                    low_side = Some(match unquote(v)? {
                        "active_low" => LowSidePolarity::ActiveLow,
                        "active_high" => LowSidePolarity::ActiveHigh,
                        other => return Err(format!("spec_invalid_low_side_polarity:{other}")),
                    })
                }
                "min_deadband_ns" => {
                    min_db = Some(
                        v.parse::<u32>()
                            .map_err(|_| format!("spec_invalid_min_deadband_ns:{v}"))?,
                    )
                }
                other => return Err(format!("spec_unknown_key:{other}")),
            }
        } else {
            let bit = SIGNALS
                .iter()
                .find(|(n, _)| *n == k)
                .map(|(_, b)| *b)
                .ok_or_else(|| format!("spec_unknown_pin:{k}"))?;
            let name = unquote(v)?;
            if name.is_empty()
                || name.trim() != name
                || name.chars().any(|c| c.is_control() || c == '\t')
            {
                return Err(format!("spec_invalid_signal_name:{k}"));
            }
            if pins.iter().any(|(b, _)| *b == bit) {
                return Err(format!("spec_duplicate_pin:{k}"));
            }
            pins.push((bit, name.to_string()));
        }
    }
    let low_side = low_side.ok_or("spec_missing_low_side_polarity")?;
    let min_deadband_ns = min_db.ok_or("spec_missing_min_deadband_ns")?;
    let has = |b: u8| pins.iter().any(|(x, _)| *x == b);
    let mut phases = 0;
    for (h, l, name) in PHASES {
        match (has(h), has(l)) {
            (true, true) => phases += 1,
            (false, false) => {}
            _ => return Err(format!("spec_phase_needs_high_and_low:{name}")),
        }
    }
    if phases == 0 {
        return Err(
            "spec_needs_at_least_one_phase (expected [pins] with uh/ul, vh/vl, or wh/wl; run `simbot pwm-check --help`)"
                .into(),
        );
    }
    Ok(BridgeSpec {
        low_side,
        min_deadband_ns,
        pins,
    })
}

/// Edges ready for the analyzer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capture {
    /// `tick` = nanoseconds since the first emitted sample.
    pub samples: Vec<PioEdgeSample>,
    pub timescale_ps: u64,
    /// VCD timestamp (in timescale units) of the first emitted sample.
    pub start_vcd_time: u64,
    /// Inputs that were not captured and were assumed asserted.
    pub assumed: Vec<&'static str>,
}

fn parse_timescale(s: &str) -> Result<u64, String> {
    let digits: String = s.chars().take_while(char::is_ascii_digit).collect();
    let unit = &s[digits.len()..];
    let n: u64 = match digits.as_str() {
        "1" => 1,
        "10" => 10,
        "100" => 100,
        _ => return Err(format!("vcd_bad_timescale:{s}")),
    };
    let ps = match unit {
        "s" => 1_000_000_000_000,
        "ms" => 1_000_000_000,
        "us" => 1_000_000,
        "ns" => 1_000,
        "ps" => 1,
        "fs" => return Err("vcd_timescale_below_1ps_unsupported".into()),
        _ => return Err(format!("vcd_bad_timescale:{s}")),
    };
    Ok(n * ps)
}

fn skip_to_end<'a>(toks: &mut impl Iterator<Item = &'a str>) -> Vec<&'a str> {
    let mut out = Vec::new();
    for t in toks.by_ref() {
        if t == "$end" {
            break;
        }
        out.push(t);
    }
    out
}

/// Parse a VCD file and turn changes on the spec's signals into edge samples.
pub fn parse_vcd(text: &str, spec: &BridgeSpec) -> Result<Capture, String> {
    let mut toks = text.split_whitespace();
    let mut timescale_ps: Option<u64> = None;
    let mut ids: Vec<(String, u8)> = Vec::new();

    // Header
    loop {
        let Some(t) = toks.next() else {
            return Err("vcd_missing_enddefinitions".into());
        };
        match t {
            "$timescale" => timescale_ps = Some(parse_timescale(&skip_to_end(&mut toks).concat())?),
            "$var" => {
                let parts = skip_to_end(&mut toks);
                if parts.len() < 4 {
                    return Err("vcd_bad_var".into());
                }
                let (size, id, reference) = (parts[1], parts[2], parts[3]);
                if let Some((bit, _)) = spec.pins.iter().find(|(_, n)| n == reference) {
                    if size != "1" {
                        return Err(format!("vcd_signal_not_1bit:{reference}"));
                    }
                    if let Some((other_id, _)) = ids.iter().find(|(_, b)| b == bit) {
                        if other_id != id {
                            return Err(format!("vcd_ambiguous_signal:{reference}"));
                        }
                    } else {
                        ids.push((id.to_string(), *bit));
                    }
                }
            }
            "$enddefinitions" => {
                skip_to_end(&mut toks);
                break;
            }
            _ if t.starts_with('$') => {
                skip_to_end(&mut toks);
            }
            other => return Err(format!("vcd_unexpected_header_token:{other}")),
        }
    }
    let timescale_ps = timescale_ps.ok_or("vcd_missing_timescale")?;
    for (bit, name) in &spec.pins {
        if !ids.iter().any(|(_, b)| b == bit) {
            return Err(format!("vcd_signal_not_found:{name}"));
        }
    }
    let name_of = |bit: u8| {
        spec.pins
            .iter()
            .find(|(b, _)| *b == bit)
            .map(|(_, n)| n.as_str())
            .unwrap_or("?")
    };

    // Unlisted inputs: phases held off, enables assumed asserted.
    let mapped: u8 = spec.pins.iter().fold(0, |m, (b, _)| m | b);
    let mut mask: u8 = 0;
    let mut assumed = Vec::new();
    for (h, l, _) in PHASES {
        if mapped & h == 0 && mapped & l == 0 && spec.low_side == LowSidePolarity::ActiveLow {
            mask |= l;
        }
    }
    if mapped & PIN_BKIN_OK == 0 {
        mask |= PIN_BKIN_OK;
        assumed.push("bkin_ok=1 (not captured)");
    }
    if mapped & PIN_MOE_EN == 0 {
        mask |= PIN_MOE_EN;
        assumed.push("moe_en=1 (not captured)");
    }

    let mut initialized: u8 = 0;
    let mut cur_time: u64 = 0;
    let mut start_time: Option<u64> = None;
    let mut dirty = false;
    let mut samples: Vec<PioEdgeSample> = Vec::new();

    let emit = |time: u64,
                    mask: u8,
                    initialized: u8,
                    samples: &mut Vec<PioEdgeSample>,
                    start_time: &mut Option<u64>|
     -> Result<(), String> {
        if initialized != mapped {
            let missing = spec
                .pins
                .iter()
                .find(|(b, _)| initialized & b == 0)
                .map(|(_, n)| n.as_str())
                .unwrap_or("?");
            return Err(format!("vcd_signal_uninitialized:{missing}@{time}"));
        }
        let t0 = *start_time.get_or_insert(time);
        let ns = u128::from(time - t0) * u128::from(timescale_ps) / 1_000;
        let tick = u32::try_from(ns).map_err(|_| "capture_span_exceeds_u32_ns".to_string())?;
        match samples.last_mut() {
            Some(last) if last.tick == tick => last.pins = mask,
            _ => samples.push(PioEdgeSample { tick, pins: mask }),
        }
        Ok(())
    };

    while let Some(t) = toks.next() {
        let first = t.as_bytes()[0];
        match first {
            b'#' => {
                let nt: u64 = t[1..]
                    .parse()
                    .map_err(|_| format!("vcd_bad_timestamp:{t}"))?;
                if nt < cur_time {
                    return Err(format!("vcd_time_not_monotonic:{t}"));
                }
                if dirty {
                    emit(cur_time, mask, initialized, &mut samples, &mut start_time)?;
                    dirty = false;
                }
                cur_time = nt;
            }
            b'$' => {
                if t == "$comment" {
                    skip_to_end(&mut toks);
                }
            }
            b'b' | b'B' | b'r' | b'R' => {
                let id = toks.next().ok_or("vcd_truncated_vector_change")?;
                if ids.iter().any(|(i, _)| i == id) {
                    return Err(format!("vcd_vector_change_on_1bit_signal:{id}"));
                }
            }
            b'0' | b'1' | b'x' | b'X' | b'z' | b'Z' => {
                let id = &t[1..];
                if let Some((_, bit)) = ids.iter().find(|(i, _)| i == id) {
                    match first {
                        b'1' => mask |= bit,
                        b'0' => mask &= !bit,
                        _ => {
                            return Err(format!(
                                "vcd_undefined_level:{}@{cur_time}",
                                name_of(*bit)
                            ));
                        }
                    }
                    initialized |= bit;
                    dirty = true;
                }
            }
            _ => return Err(format!("vcd_bad_value_token:{t}")),
        }
    }
    if dirty {
        emit(cur_time, mask, initialized, &mut samples, &mut start_time)?;
    }
    Ok(Capture {
        samples,
        timescale_ps,
        start_vcd_time: start_time.unwrap_or(0),
        assumed,
    })
}

/// Outcome of a constant-memory streaming capture check (`.vcd` or Saleae/PulseView `.csv`).
#[derive(Debug, Clone)]
pub struct StreamOutcome {
    pub report: PioProbeReport,
    pub format: &'static str,
    pub timescale_ps: u64,
    pub start_vcd_time: u64,
    pub sample_count: usize,
    pub assumed: Vec<&'static str>,
    pub bytes_processed: u64,
    pub sha256: String,
    pub elapsed_us: u64,
}

struct HashingReader<R> {
    inner: R,
    hasher: Sha256Hasher,
    bytes: u64,
}

impl<R: Read> HashingReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            hasher: Sha256Hasher::new(),
            bytes: 0,
        }
    }

    fn finish(self) -> (u64, String) {
        (self.bytes, self.hasher.finalize_hex())
    }
}

impl<R: Read> Read for HashingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.hasher.update(&buf[..n]);
            self.bytes = self.bytes.saturating_add(n as u64);
        }
        Ok(n)
    }
}

fn default_mask_and_assumed(spec: &BridgeSpec) -> (u8, u8, Vec<&'static str>) {
    let mapped: u8 = spec.pins.iter().fold(0, |m, (b, _)| m | b);
    let mut mask: u8 = 0;
    let mut assumed = Vec::new();
    for (h, l, _) in PHASES {
        if mapped & h == 0 && mapped & l == 0 && spec.low_side == LowSidePolarity::ActiveLow {
            mask |= l;
        }
    }
    if mapped & PIN_BKIN_OK == 0 {
        mask |= PIN_BKIN_OK;
        assumed.push("bkin_ok=1 (not captured)");
    }
    if mapped & PIN_MOE_EN == 0 {
        mask |= PIN_MOE_EN;
        assumed.push("moe_en=1 (not captured)");
    }
    (mapped, mask, assumed)
}

struct StreamEmitter {
    stream: PioProbeStream,
    pending: Option<(u64, u8)>,
    sample_count: usize,
}

impl StreamEmitter {
    fn new(spec: &BridgeSpec) -> Self {
        Self {
            stream: PioProbeStream::new(PS_TICK_RATE_MHZ, spec.low_side, spec.min_deadband_ns),
            pending: None,
            sample_count: 0,
        }
    }

    /// Push a `(tick_ps, mask)` sample, coalescing multiple updates at identical picosecond tick.
    fn push(&mut self, tick_ps: u64, mask: u8) {
        match self.pending {
            Some((prev_tick, _)) if prev_tick == tick_ps => {
                self.pending = Some((tick_ps, mask));
            }
            Some((prev_tick, prev_mask)) => {
                self.stream.push_tick_u64(prev_tick, prev_mask);
                self.sample_count = self.sample_count.saturating_add(1);
                self.pending = Some((tick_ps, mask));
            }
            None => {
                self.pending = Some((tick_ps, mask));
            }
        }
    }

    fn finish(mut self) -> (PioProbeReport, usize) {
        if let Some((t, m)) = self.pending.take() {
            self.stream.push_tick_u64(t, m);
            self.sample_count = self.sample_count.saturating_add(1);
        }
        (self.stream.finish(), self.sample_count)
    }
}

struct LineTokens<R: BufRead> {
    reader: R,
    line: String,
    pos: usize,
    eof: bool,
}

impl<R: BufRead> LineTokens<R> {
    fn new(reader: R) -> Self {
        Self {
            reader,
            line: String::with_capacity(4096),
            pos: 0,
            eof: false,
        }
    }

    fn next_token(&mut self) -> Result<Option<String>, String> {
        loop {
            let bytes = self.line.as_bytes();
            while self.pos < bytes.len() && bytes[self.pos].is_ascii_whitespace() {
                self.pos += 1;
            }
            if self.pos < bytes.len() {
                let start = self.pos;
                while self.pos < bytes.len() && !bytes[self.pos].is_ascii_whitespace() {
                    self.pos += 1;
                }
                return Ok(Some(self.line[start..self.pos].to_string()));
            }
            if self.eof {
                return Ok(None);
            }
            self.line.clear();
            self.pos = 0;
            let n = self
                .reader
                .read_line(&mut self.line)
                .map_err(|e| format!("vcd_read_failed:{e}"))?;
            if n == 0 {
                self.eof = true;
                return Ok(None);
            }
        }
    }

    fn skip_to_end(&mut self) -> Result<Vec<String>, String> {
        let mut out = Vec::new();
        while let Some(t) = self.next_token()? {
            if t == "$end" {
                break;
            }
            out.push(t);
        }
        Ok(out)
    }
}

/// Stream-parse and check a VCD file with constant memory (`O(1)` in capture length).
pub fn stream_check_vcd<R: Read>(reader: R, spec: &BridgeSpec) -> Result<StreamOutcome, String> {
    let t_start = Instant::now();
    let hr = HashingReader::new(reader);
    let mut toks = LineTokens::new(BufReader::with_capacity(64 * 1024, hr));
    let mut timescale_ps: Option<u64> = None;
    let mut ids: Vec<(String, u8)> = Vec::new();

    loop {
        let Some(t) = toks.next_token()? else {
            return Err("vcd_missing_enddefinitions".into());
        };
        match t.as_str() {
            "$timescale" => {
                let ts = toks.skip_to_end()?.concat();
                timescale_ps = Some(parse_timescale(&ts)?);
            }
            "$var" => {
                let parts = toks.skip_to_end()?;
                if parts.len() < 4 {
                    return Err("vcd_bad_var".into());
                }
                let (size, id, reference) = (&parts[1], &parts[2], &parts[3]);
                if let Some((bit, _)) = spec.pins.iter().find(|(_, n)| n == reference) {
                    if size != "1" {
                        return Err(format!("vcd_signal_not_1bit:{reference}"));
                    }
                    if let Some((other_id, _)) = ids.iter().find(|(_, b)| b == bit) {
                        if other_id != id {
                            return Err(format!("vcd_ambiguous_signal:{reference}"));
                        }
                    } else {
                        ids.push((id.clone(), *bit));
                    }
                }
            }
            "$enddefinitions" => {
                toks.skip_to_end()?;
                break;
            }
            _ if t.starts_with('$') => {
                toks.skip_to_end()?;
            }
            other => return Err(format!("vcd_unexpected_header_token:{other}")),
        }
    }

    let timescale_ps = timescale_ps.ok_or("vcd_missing_timescale")?;
    for (bit, name) in &spec.pins {
        if !ids.iter().any(|(_, b)| b == bit) {
            return Err(format!("vcd_signal_not_found:{name}"));
        }
    }
    let name_of = |bit: u8| {
        spec.pins
            .iter()
            .find(|(b, _)| *b == bit)
            .map(|(_, n)| n.as_str())
            .unwrap_or("?")
    };

    let (mapped, mut mask, assumed) = default_mask_and_assumed(spec);
    let mut initialized: u8 = 0;
    let mut cur_time: u64 = 0;
    let mut start_time: Option<u64> = None;
    let mut dirty = false;
    let mut emitter = StreamEmitter::new(spec);

    let emit = |time: u64,
                mask: u8,
                initialized: u8,
                start_time: &mut Option<u64>,
                emitter: &mut StreamEmitter|
     -> Result<(), String> {
        if initialized != mapped {
            let missing = spec
                .pins
                .iter()
                .find(|(b, _)| initialized & b == 0)
                .map(|(_, n)| n.as_str())
                .unwrap_or("?");
            return Err(format!("vcd_signal_uninitialized:{missing}@{time}"));
        }
        let t0 = *start_time.get_or_insert(time);
        let ps128 = u128::from(time - t0) * u128::from(timescale_ps);
        let tick_ps = u64::try_from(ps128).map_err(|_| "capture_span_exceeds_u64_ps".to_string())?;
        emitter.push(tick_ps, mask);
        Ok(())
    };

    while let Some(t) = toks.next_token()? {
        let first = t.as_bytes()[0];
        match first {
            b'#' => {
                let nt: u64 = t[1..]
                    .parse()
                    .map_err(|_| format!("vcd_bad_timestamp:{t}"))?;
                if nt < cur_time {
                    return Err(format!("vcd_time_not_monotonic:{t}"));
                }
                if dirty {
                    emit(cur_time, mask, initialized, &mut start_time, &mut emitter)?;
                    dirty = false;
                }
                cur_time = nt;
            }
            b'$' => {
                if t == "$comment" {
                    toks.skip_to_end()?;
                }
            }
            b'b' | b'B' | b'r' | b'R' => {
                let id = toks.next_token()?.ok_or("vcd_truncated_vector_change")?;
                if ids.iter().any(|(i, _)| i == &id) {
                    return Err(format!("vcd_vector_change_on_1bit_signal:{id}"));
                }
            }
            b'0' | b'1' | b'x' | b'X' | b'z' | b'Z' => {
                let id = &t[1..];
                if let Some((_, bit)) = ids.iter().find(|(i, _)| i == id) {
                    match first {
                        b'1' => mask |= bit,
                        b'0' => mask &= !bit,
                        _ => {
                            return Err(format!(
                                "vcd_undefined_level:{}@{cur_time}",
                                name_of(*bit)
                            ));
                        }
                    }
                    initialized |= bit;
                    dirty = true;
                }
            }
            _ => return Err(format!("vcd_bad_value_token:{t}")),
        }
    }
    if dirty {
        emit(cur_time, mask, initialized, &mut start_time, &mut emitter)?;
    }

    let (report, sample_count) = emitter.finish();
    let (bytes_processed, sha256) = toks.reader.into_inner().finish();
    Ok(StreamOutcome {
        report,
        format: "vcd",
        timescale_ps,
        start_vcd_time: start_time.unwrap_or(0),
        sample_count,
        assumed,
        bytes_processed,
        sha256,
        elapsed_us: t_start.elapsed().as_micros().min(u64::MAX as u128) as u64,
    })
}

#[derive(Debug, Clone, Copy)]
enum CsvTimeUnit {
    Seconds,
    Milliseconds,
    Microseconds,
    Nanoseconds,
    Picoseconds,
}

fn detect_csv_time_unit(col: &str) -> Result<CsvTimeUnit, String> {
    let norm = col.trim().trim_matches('"').to_ascii_lowercase();
    if norm == "time" || norm == "t" || norm == "timestamp" {
        return Err(format!(
            "csv_ambiguous_time_unit:{col} (unitless header forbidden; export explicit unit like 'Time [s]', 'Time [ms]', 'Time [us]', 'Time [ns]', or 'Time [ps]')"
        ));
    }
    if norm.contains("[s]") || norm == "time_s" || norm == "seconds" {
        Ok(CsvTimeUnit::Seconds)
    } else if norm.contains("[ms]") || norm == "time_ms" || norm == "timestamp_ms" {
        Ok(CsvTimeUnit::Milliseconds)
    } else if norm.contains("[us]") || norm.contains("[µs]") || norm == "time_us" || norm == "timestamp_us" {
        Ok(CsvTimeUnit::Microseconds)
    } else if norm.contains("[ns]") || norm == "time_ns" || norm == "timestamp_ns" {
        Ok(CsvTimeUnit::Nanoseconds)
    } else if norm.contains("[ps]") || norm == "time_ps" || norm == "timestamp_ps" {
        Ok(CsvTimeUnit::Picoseconds)
    } else {
        Err(format!("csv_unknown_time_column:{col}"))
    }
}

/// Exact signed integer decimal parser to picoseconds (`i128`):
/// preserves sub-nanosecond edges (e.g. `499.5 ns`, negative pre-trigger `-249.5 ns`) with zero
/// pre-subtraction truncation, and fails closed if any non-zero sub-picosecond digit is present.
fn parse_csv_time_to_ps(raw: &str, unit: CsvTimeUnit) -> Result<i128, String> {
    let s = raw.trim().trim_matches('"');
    if s.is_empty() {
        return Err(format!("csv_bad_timestamp:{raw}"));
    }
    let (neg, unsigned) = if let Some(rest) = s.strip_prefix('-') {
        (true, rest)
    } else if let Some(rest) = s.strip_prefix('+') {
        (false, rest)
    } else {
        (false, s)
    };
    if unsigned.is_empty() {
        return Err(format!("csv_bad_timestamp:{raw}"));
    }
    let scale_pow10: i32 = match unit {
        CsvTimeUnit::Seconds => 12,
        CsvTimeUnit::Milliseconds => 9,
        CsvTimeUnit::Microseconds => 6,
        CsvTimeUnit::Nanoseconds => 3,
        CsvTimeUnit::Picoseconds => 0,
    };
    let (mantissa, exp_part) = match unsigned.find(['e', 'E']) {
        Some(idx) => (
            &unsigned[..idx],
            unsigned[idx + 1..]
                .parse::<i32>()
                .map_err(|_| format!("csv_bad_timestamp:{raw}"))?,
        ),
        None => (unsigned, 0),
    };
    let (int_str, frac_str) = match mantissa.split_once('.') {
        Some((a, b)) => (a, b),
        None => (mantissa, ""),
    };
    if int_str.is_empty() && frac_str.is_empty() {
        return Err(format!("csv_bad_timestamp:{raw}"));
    }
    if !int_str.bytes().all(|b| b.is_ascii_digit()) || !frac_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("csv_bad_timestamp:{raw}"));
    }
    let mut digits = String::with_capacity(int_str.len() + frac_str.len());
    digits.push_str(int_str);
    digits.push_str(frac_str);
    let trimmed = digits.trim_start_matches('0');
    if trimmed.is_empty() {
        return Ok(0);
    }
    let mut val: u128 = trimmed
        .parse()
        .map_err(|_| format!("csv_timestamp_overflow:{raw}"))?;
    let total_exp = scale_pow10 + exp_part - (frac_str.len() as i32);
    if total_exp >= 0 {
        for _ in 0..total_exp {
            val = val
                .checked_mul(10)
                .ok_or_else(|| format!("csv_timestamp_overflow:{raw}"))?;
        }
    } else {
        for _ in 0..(-total_exp) {
            if val % 10 != 0 {
                return Err(format!("csv_sub_picosecond_precision_unsupported:{raw}"));
            }
            val /= 10;
        }
    }
    let signed = i128::try_from(val).map_err(|_| format!("csv_timestamp_overflow:{raw}"))?;
    Ok(if neg { -signed } else { signed })
}

/// Stream-parse and check a Saleae / PulseView digital `.csv` export with constant memory.
pub fn stream_check_csv<R: Read>(reader: R, spec: &BridgeSpec) -> Result<StreamOutcome, String> {
    let t_start = Instant::now();
    let hr = HashingReader::new(reader);
    let mut br = BufReader::with_capacity(64 * 1024, hr);
    let mut line = String::with_capacity(4096);

    // Find header line (skip blank lines or `#` comments emitted by PulseView/sigrok)
    let header_cols: Vec<String> = loop {
        line.clear();
        let n = br
            .read_line(&mut line)
            .map_err(|e| format!("csv_read_failed:{e}"))?;
        if n == 0 {
            return Err("csv_missing_header".into());
        }
        let trimmed = line.trim().trim_start_matches('\u{feff}');
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        break trimmed
            .split(',')
            .map(|c| c.trim().trim_matches('"').to_string())
            .collect();
    };
    if header_cols.len() < 2 {
        return Err("csv_header_needs_time_and_signals".into());
    }
    let time_unit = detect_csv_time_unit(&header_cols[0])?;

    let mut col_map: Vec<(usize, u8)> = Vec::new();
    for (bit, pin_name) in &spec.pins {
        let Some(col_idx) = header_cols.iter().enumerate().skip(1).find(|(_, c)| *c == pin_name).map(|(i, _)| i) else {
            return Err(format!("csv_signal_not_found:{pin_name}"));
        };
        col_map.push((col_idx, *bit));
    }

    let (_, base_mask, assumed) = default_mask_and_assumed(spec);
    let mut emitter = StreamEmitter::new(spec);
    let mut prev_ps: Option<i128> = None;
    let mut start_ps: Option<i128> = None;
    let mut row_num: u64 = 1;

    loop {
        line.clear();
        let n = br
            .read_line(&mut line)
            .map_err(|e| format!("csv_read_failed:{e}"))?;
        if n == 0 {
            break;
        }
        row_num += 1;
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        let fields: Vec<&str> = trimmed.split(',').collect();
        let ps = parse_csv_time_to_ps(fields[0], time_unit)?;
        if let Some(prev) = prev_ps {
            if ps < prev {
                return Err(format!("csv_time_not_monotonic:row_{row_num}"));
            }
        }
        prev_ps = Some(ps);
        let t0 = *start_ps.get_or_insert(ps);
        let rel_ps = u64::try_from(ps - t0).map_err(|_| "csv_capture_span_exceeds_u64_ps".to_string())?;
        let mut mask = base_mask;
        for &(col_idx, bit) in &col_map {
            let val = fields
                .get(col_idx)
                .map(|s| s.trim().trim_matches('"'))
                .ok_or_else(|| format!("csv_short_row:row_{row_num}"))?;
            match val {
                "1" | "high" | "HIGH" | "true" | "TRUE" => mask |= bit,
                "0" | "low" | "LOW" | "false" | "FALSE" => mask &= !bit,
                other => return Err(format!("csv_bad_level:{other}@row_{row_num}")),
            }
        }
        emitter.push(rel_ps, mask);
    }

    let (report, sample_count) = emitter.finish();
    let (bytes_processed, sha256) = br.into_inner().finish();
    Ok(StreamOutcome {
        report,
        format: "csv",
        timescale_ps: 1,
        start_vcd_time: (start_ps.unwrap_or(0) / 1_000).max(0) as u64,
        sample_count,
        assumed,
        bytes_processed,
        sha256,
        elapsed_us: t_start.elapsed().as_micros().min(u64::MAX as u128) as u64,
    })
}

/// Run the analyzer on a parsed capture.
pub fn check_capture(capture: &Capture, spec: &BridgeSpec) -> PioProbeReport {
    analyze_pio_gate_capture(
        &capture.samples,
        NS_TICK_RATE_MHZ,
        spec.low_side,
        spec.min_deadband_ns,
    )
}

fn phases_in_mask(pin_mask: u8) -> Vec<JsonVal> {
    PHASES
        .iter()
        .enumerate()
        .filter(|(i, _)| pin_mask & (1 << i) != 0)
        .map(|(_, (_, _, n))| JsonVal::Str((*n).into()))
        .collect()
}

fn num(v: impl Into<f64>) -> JsonVal {
    JsonVal::Num(v.into())
}

/// Build the `simbot-pwm-check/1` JSON report.
pub fn report_json(
    report: &PioProbeReport,
    capture: &Capture,
    spec: &BridgeSpec,
    capture_sha256: &str,
    spec_sha256: &str,
) -> JsonVal {
    let outcome = StreamOutcome {
        report: *report,
        format: "vcd",
        timescale_ps: capture.timescale_ps,
        start_vcd_time: capture.start_vcd_time,
        sample_count: capture.samples.len(),
        assumed: capture.assumed.clone(),
        bytes_processed: 0,
        sha256: capture_sha256.to_string(),
        elapsed_us: 0,
    };
    stream_report_json(&outcome, spec, spec_sha256)
}

/// Convert `report.first_violation_tick` to nanoseconds using the stream's exact `sample_rate_mhz`.
pub fn first_violation_ns(report: &PioProbeReport) -> Option<u64> {
    let t = report.first_violation_tick?;
    if report.sample_rate_mhz == 0 {
        return None;
    }
    let ns = (u128::from(t) * 1_000u128) / u128::from(report.sample_rate_mhz);
    Some(ns.min(u128::from(u64::MAX)) as u64)
}

/// Build the `simbot-pwm-check/1` JSON report from a streaming check outcome.
pub fn stream_report_json(outcome: &StreamOutcome, spec: &BridgeSpec, spec_sha256: &str) -> JsonVal {
    let report = &outcome.report;
    let pass = report.verdict.is_pass();
    let phases = match report.verdict {
        PioProbeVerdict::VetoShootThrough { phase, .. } => PHASES
            .get(usize::from(phase))
            .map(|(_, _, n)| vec![JsonVal::Str((*n).into())])
            .unwrap_or_default(),
        PioProbeVerdict::VetoIdleNotSafe { pin_mask } => phases_in_mask(pin_mask),
        PioProbeVerdict::VetoDeadbandTooShort { .. } => {
            phases_in_mask(report.short_deadband_phase_mask)
        }
        _ => Vec::new(),
    };
    let fv_ns = first_violation_ns(report);
    JsonVal::Obj(vec![
        ("ok".into(), JsonVal::Bool(pass)),
        ("schema".into(), JsonVal::Str("simbot-pwm-check/1".into())),
        ("verdict".into(), JsonVal::Str(report.verdict.code().into())),
        (
            "first_violation_ns".into(),
            fv_ns.map(JsonVal::U64).unwrap_or(JsonVal::Null),
        ),
        (
            "first_violation_ps".into(),
            report
                .first_violation_tick
                .map(|t| {
                    let ps = if report.sample_rate_mhz == PS_TICK_RATE_MHZ {
                        t
                    } else if report.sample_rate_mhz > 0 {
                        ((u128::from(t) * 1_000_000u128) / u128::from(report.sample_rate_mhz))
                            .min(u128::from(u64::MAX)) as u64
                    } else {
                        0
                    };
                    JsonVal::U64(ps)
                })
                .unwrap_or(JsonVal::Null),
        ),
        ("violating_phases".into(), JsonVal::Arr(phases)),
        ("min_deadband_ns".into(), num(report.min_deadband_ns)),
        ("max_deadband_ns".into(), num(report.max_deadband_ns)),
        ("required_min_deadband_ns".into(), num(spec.min_deadband_ns)),
        ("overlap_events".into(), num(report.overlap_events)),
        ("edges".into(), num(report.transition_count)),
        ("span_ns".into(), JsonVal::Num(report.total_span_ns as f64)),
        ("est_switching_hz".into(), num(report.est_switching_hz)),
        (
            "low_side_polarity".into(),
            JsonVal::Str(
                match spec.low_side {
                    LowSidePolarity::ActiveLow => "active_low",
                    LowSidePolarity::ActiveHigh => "active_high",
                }
                .into(),
            ),
        ),
        (
            "capture".into(),
            JsonVal::Obj(vec![
                ("format".into(), JsonVal::Str(outcome.format.into())),
                ("sha256".into(), JsonVal::Str(outcome.sha256.clone())),
                ("timescale_ps".into(), JsonVal::Num(outcome.timescale_ps as f64)),
                ("start_vcd_time".into(), JsonVal::Num(outcome.start_vcd_time as f64)),
                ("samples".into(), JsonVal::Num(outcome.sample_count as f64)),
                ("bytes_processed".into(), JsonVal::Num(outcome.bytes_processed as f64)),
            ]),
        ),
        ("elapsed_us".into(), JsonVal::Num(outcome.elapsed_us as f64)),
        (
            "spec".into(),
            JsonVal::Obj(vec![("sha256".into(), JsonVal::Str(spec_sha256.into()))]),
        ),
        (
            "assumed".into(),
            JsonVal::Arr(
                outcome
                    .assumed
                    .iter()
                    .map(|a| JsonVal::Str((*a).into()))
                    .collect(),
            ),
        ),
        ("evidence_tier".into(), JsonVal::Str("bench_preflight".into())),
        ("physical_acceptance".into(), JsonVal::Str("not_evaluated".into())),
    ])
}

fn fail_input(err: &str) -> ! {
    let j = JsonVal::Obj(vec![
        ("ok".into(), JsonVal::Bool(false)),
        ("schema".into(), JsonVal::Str("simbot-pwm-check/1".into())),
        ("error".into(), JsonVal::Str(err.into())),
    ]);
    eprintln!("{}", j.to_json_string());
    process::exit(2);
}

fn read_spec_limited(path: &str) -> Result<Vec<u8>, String> {
    let meta = fs::metadata(path).map_err(|e| format!("read_failed:{path}:{e}"))?;
    if meta.len() > MAX_SPEC_BYTES {
        return Err(format!("spec_too_large:{path}"));
    }
    fs::read(path).map_err(|e| format!("read_failed:{path}:{e}"))
}

fn detect_is_csv(path: &str) -> Result<bool, String> {
    if path.to_ascii_lowercase().ends_with(".csv") {
        return Ok(true);
    }
    if path.to_ascii_lowercase().ends_with(".vcd") {
        return Ok(false);
    }
    let f = File::open(path).map_err(|e| format!("read_failed:{path}:{e}"))?;
    let mut br = BufReader::new(f);
    let mut line = String::new();
    while br.read_line(&mut line).map_err(|e| format!("read_failed:{path}:{e}"))? > 0 {
        let t = line.trim().trim_start_matches('\u{feff}');
        if t.is_empty() || t.starts_with('#') || t.starts_with(';') {
            line.clear();
            continue;
        }
        return Ok(!t.starts_with('$') && t.contains(','));
    }
    Ok(false)
}

pub fn print_pwm_help() {
    println!(
        "Usage: simbot pwm-check <capture.vcd|capture.csv> --spec <bridge.toml> [--human]\n\
         \n\
         Exit codes: 0 = PASS_SAFE_DEADBAND, 1 = VETO or HOLD, 2 = invalid CLI/spec/capture input.\n\
         Default output is structured JSON; pass `--human` for a concise 3-line bench summary.\n\
         \n\
         Minimal bridge.toml example:\n\
           low_side_polarity = \"active_high\"   # or \"active_low\"\n\
           min_deadband_ns = 300\n\
         \n\
           [pins]\n\
           uh = \"UH\"\n\
           ul = \"UL\"\n\
           # Optional phases & interlocks: vh, vl, wh, wl, bkin_ok, moe_en"
    );
}

/// `simbot pwm-check <capture.vcd|capture.csv> --spec <bridge.toml>`. Exit 0 = pass, 1 = veto or hold,
/// 2 = input error.
pub fn cmd_pwm_check(args: &[String]) {
    if args.iter().any(|a| a == "--help" || a == "-h") {
        print_pwm_help();
        return;
    }
    let mut capture_path: Option<&str> = None;
    let mut spec_path: Option<&str> = None;
    let mut human = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--spec" => {
                spec_path = args.get(i + 1).map(String::as_str);
                i += 2;
                continue;
            }
            "--human" => human = true,
            "--json" => {}
            a if a.starts_with("--") => fail_input(&format!("unknown_flag:{a}")),
            a => {
                if capture_path.is_some() {
                    fail_input("more_than_one_capture");
                }
                capture_path = Some(a);
            }
        }
        i += 1;
    }
    let (Some(capture_path), Some(spec_path)) = (capture_path, spec_path) else {
        fail_input("usage: simbot pwm-check <capture.vcd|capture.csv> --spec <bridge.toml>");
    };
    let spec_raw = read_spec_limited(spec_path).unwrap_or_else(|e| fail_input(&e));
    let spec_text = String::from_utf8(spec_raw.clone()).unwrap_or_else(|_| fail_input("spec_not_utf8"));
    let spec = parse_bridge_spec(&spec_text).unwrap_or_else(|e| fail_input(&e));
    let is_csv = detect_is_csv(capture_path).unwrap_or_else(|e| fail_input(&e));
    let file = File::open(capture_path).unwrap_or_else(|e| fail_input(&format!("read_failed:{capture_path}:{e}")));
    let outcome = if is_csv {
        stream_check_csv(file, &spec)
    } else {
        stream_check_vcd(file, &spec)
    }
    .unwrap_or_else(|e| fail_input(&e));
    let out = stream_report_json(&outcome, &spec, &sha256_hex(&spec_raw));
    if human {
        let r = &outcome.report;
        let viol = r
            .first_violation_tick
            .map(|t| format!("{t} ns"))
            .unwrap_or_else(|| "none".to_string());
        println!(
            "{}  min_deadband={} ns (req >= {} ns)  edges={}  first_violation={}",
            r.verdict.code(),
            r.min_deadband_ns,
            spec.min_deadband_ns,
            r.transition_count,
            viol
        );
        println!(
            "capture={} ({} B, {} us)  evidence_tier=bench_preflight  physical_acceptance=not_evaluated",
            outcome.format, outcome.bytes_processed, outcome.elapsed_us
        );
    } else {
        println!("{}", out.to_json_string());
    }
    if !outcome.report.verdict.is_pass() {
        process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPEC: &str = "low_side_polarity = \"active_low\" # 0 = on\nmin_deadband_ns = 500\n\n[pins]\nuh = \"UH\"\nul = \"UL\"\n";

    fn vcd(body: &str) -> String {
        format!(
            "$timescale 1ns $end\n$scope module top $end\n$var wire 1 ! UH $end\n$var wire 1 \" UL $end\n$upscope $end\n$enddefinitions $end\n{body}"
        )
    }

    #[test]
    fn spec_parser_accepts_minimal_and_rejects_half_phase() {
        let s = parse_bridge_spec(SPEC).unwrap();
        assert_eq!(s.low_side, LowSidePolarity::ActiveLow);
        assert_eq!(s.min_deadband_ns, 500);
        assert_eq!(s.pins.len(), 2);
        let half = "low_side_polarity = \"active_low\"\nmin_deadband_ns = 500\n[pins]\nuh = \"UH\"\n";
        assert_eq!(parse_bridge_spec(half).unwrap_err(), "spec_phase_needs_high_and_low:U");
        assert!(parse_bridge_spec("min_deadband_ns = 1\n[pins]\nuh=\"a\"\nul=\"b\"\n").is_err());
    }

    #[test]
    fn deadband_and_first_violation_from_vcd() {
        let spec = parse_bridge_spec(SPEC).unwrap();
        // low on (UL=0) -> both off at 1000 -> high on at 1300 (300 ns < 500 ns)
        let cap = parse_vcd(&vcd("#0\n0!\n0\"\n#1000\n1\"\n#1300\n1!\n#5000\n0!\n#5800\n0\"\n"), &spec).unwrap();
        assert_eq!(cap.samples.len(), 5);
        assert_eq!(cap.assumed.len(), 2);
        let rep = check_capture(&cap, &spec);
        assert!(matches!(rep.verdict, PioProbeVerdict::VetoDeadbandTooShort { min_deadband_ns: 300 }));
        assert_eq!(rep.first_violation_tick, Some(1300));
    }

    #[test]
    fn undefined_level_and_missing_signal_fail_closed() {
        let spec = parse_bridge_spec(SPEC).unwrap();
        assert!(parse_vcd(&vcd("#0\nx!\n0\"\n"), &spec).unwrap_err().starts_with("vcd_undefined_level:UH"));
        assert!(parse_vcd(&vcd("#0\n0!\n#10\n1!\n"), &spec).unwrap_err().starts_with("vcd_signal_uninitialized:UL"));
        let other = "low_side_polarity = \"active_low\"\nmin_deadband_ns = 500\n[pins]\nuh = \"AH\"\nul = \"AL\"\n";
        let spec2 = parse_bridge_spec(other).unwrap();
        assert_eq!(parse_vcd(&vcd("#0\n0!\n0\"\n"), &spec2).unwrap_err(), "vcd_signal_not_found:AH");
    }

    #[test]
    fn timescale_and_span_limits() {
        assert_eq!(parse_timescale("10ps").unwrap(), 10);
        assert_eq!(parse_timescale("1us").unwrap(), 1_000_000);
        assert!(parse_timescale("3ns").is_err());
        assert!(parse_timescale("1fs").is_err());
    }

    #[test]
    fn saleae_logic2_spaced_headers_negative_pretrigger_and_non_monotonic_rejection() {
        let spec_txt = "low_side_polarity = \"active_low\"\nmin_deadband_ns = 500\n[pins]\nuh = \"Channel 0\"\nul = \"Channel 1\"\nvh = \"Channel 2\"\nvl = \"Channel 3\"\n";
        let spec = parse_bridge_spec(spec_txt).unwrap();
        let csv_ok = "\u{feff}Time [s], Channel 0, Channel 1, Channel 2, Channel 3\n\
            -0.000001000, 0, 0, 0, 0\n\
            0.000000000, 0, 1, 0, 1\n\
            0.000000750, 1, 1, 1, 1\n\
            0.000002000, 0, 1, 0, 1\n\
            0.000002750, 0, 0, 0, 0\n";
        let out = stream_check_csv(csv_ok.as_bytes(), &spec).unwrap();
        assert_eq!(out.report.verdict, PioProbeVerdict::PassSafeDeadband);
        assert_eq!(out.report.min_deadband_ns, 750);

        // Non-monotonic timestamp must fail closed.
        let csv_bad_time = "Time [s], Channel 0, Channel 1, Channel 2, Channel 3\n\
            0.000001000, 0, 1, 0, 1\n\
            0.000000500, 1, 1, 1, 1\n";
        let err = stream_check_csv(csv_bad_time.as_bytes(), &spec).unwrap_err();
        assert!(err.starts_with("csv_time_not_monotonic"), "unexpected: {err}");

        // Simultaneous multi-phase shoot-through must report first violating phase and overlap count.
        let csv_multi = "Time [s], Channel 0, Channel 1, Channel 2, Channel 3\n\
            0.000000000, 0, 1, 0, 1\n\
            0.000001000, 1, 0, 1, 0\n";
        let out2 = stream_check_csv(csv_multi.as_bytes(), &spec).unwrap();
        assert_eq!(
            out2.report.verdict,
            PioProbeVerdict::VetoShootThrough {
                phase: 0,
                first_tick: 1_000_000,
            }
        );
        assert_eq!(first_violation_ns(&out2.report), Some(1000));
        assert!(out2.report.overlap_events >= 1);
    }

    #[test]
    fn unitless_sigrok_csv_time_header_fails_closed_and_long_capture_keeps_u64_violation() {
        let spec = parse_bridge_spec(SPEC).unwrap();
        // Bare "Time" (e.g. libsigrok CSV) must fail closed instead of assuming seconds and passing a 200 ns violation.
        let bare = "Time,UH,UL\n10,0,0\n1010,0,1\n1210,1,1\n";
        let err = stream_check_csv(bare.as_bytes(), &spec).unwrap_err();
        assert!(
            err.starts_with("csv_ambiguous_time_unit:Time"),
            "bare Time must fail closed, got: {err}"
        );

        // Explicit "Time [ns]" catches the exact 200 ns violation.
        let explicit_ns = "Time [ns],UH,UL\n10,0,0\n1010,0,1\n1210,1,1\n";
        let out_ns = stream_check_csv(explicit_ns.as_bytes(), &spec).unwrap();
        assert_eq!(
            out_ns.report.verdict,
            PioProbeVerdict::VetoDeadbandTooShort {
                min_deadband_ns: 200
            }
        );
        assert_eq!(first_violation_ns(&out_ns.report), Some(1200));

        // Capture with violation at 5.0 s (past u32::MAX = 4_294_967_295 ns) must report exact 5_000_000_000 ns.
        let long_csv = "Time [ns],UH,UL\n0,0,0\n4999999800,0,1\n5000000000,1,1\n";
        let out_long = stream_check_csv(long_csv.as_bytes(), &spec).unwrap();
        assert_eq!(
            out_long.report.verdict,
            PioProbeVerdict::VetoDeadbandTooShort {
                min_deadband_ns: 200
            }
        );
        assert_eq!(first_violation_ns(&out_long.report), Some(5_000_000_000));
        let j = stream_report_json(&out_long, &spec, &"0".repeat(64)).to_json_string();
        assert!(
            j.contains("\"first_violation_ns\":5000000000"),
            "JSON must preserve exact 5s ns timestamp: {j}"
        );
    }

    #[test]
    fn sub_nanosecond_translation_invariance_and_pre_trigger_exact_boundary() {
        let spec = parse_bridge_spec(SPEC).unwrap();
        // Regression from 7eb926b (t056): 499.5 ns deadband MUST veto (never false-pass as 500 ns).
        let t056 = "Time [ns],UH,UL\n0,0,0\n1000.500,0,1\n1500,1,1\n";
        let o56 = stream_check_csv(t056.as_bytes(), &spec).unwrap();
        assert_eq!(
            o56.report.verdict,
            PioProbeVerdict::VetoDeadbandTooShort {
                min_deadband_ns: 499
            }
        );

        // Regression from 7eb926b (t062): shifting by +0.5 ns MUST produce identical veto verdict.
        let t062 = "Time [ns],UH,UL\n0.500,0,0\n1001,0,1\n1500.500,1,1\n";
        let o62 = stream_check_csv(t062.as_bytes(), &spec).unwrap();
        assert_eq!(o56.report.verdict, o62.report.verdict);

        // Regression from 7eb926b (t084): pre-trigger negative timestamps with exact 500.0 ns MUST pass.
        let t084 = "Time [ns],UH,UL\n-1250,0,0\n-249.500,0,1\n250.500,1,1\n";
        let o84 = stream_check_csv(t084.as_bytes(), &spec).unwrap();
        assert_eq!(o84.report.verdict, PioProbeVerdict::PassSafeDeadband);
        assert_eq!(o84.report.min_deadband_ns, 500);

        // 1 ps VCD with 499.5 ns deadband MUST veto (zero /1000 truncation before subtraction).
        let vcd_1ps = "$timescale 1ps $end\n\
            $var wire 1 ! UH $end\n\
            $var wire 1 \" UL $end\n\
            $enddefinitions $end\n\
            #0\n0!\n0\"\n\
            #1000500\n1\"\n\
            #1500000\n1!\n";
        let ov = stream_check_vcd(vcd_1ps.as_bytes(), &spec).unwrap();
        assert_eq!(
            ov.report.verdict,
            PioProbeVerdict::VetoDeadbandTooShort {
                min_deadband_ns: 499
            }
        );

        // Non-zero sub-picosecond precision fails closed explicitly rather than silently truncating.
        let sub_ps = "Time [ps],UH,UL\n0,0,0\n1000.5,0,1\n1500,1,1\n";
        let err = stream_check_csv(sub_ps.as_bytes(), &spec).unwrap_err();
        assert!(err.starts_with("csv_sub_picosecond_precision_unsupported"), "{err}");
    }
}
