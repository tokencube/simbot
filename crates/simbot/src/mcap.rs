//! `simbot mcap-check`: streaming zero-dependency MCAP v0 integrity, monotonic clock & gap check.

#![forbid(unsafe_code)]

use std::fs::File;
use std::io::{self, BufReader, Read};
use std::process;
use std::time::Instant;

use simbot_core::{
    MCAP_MAGIC, MCAP_OP_CHANNEL, MCAP_OP_CHUNK, MCAP_OP_DATA_END, MCAP_OP_FOOTER, MCAP_OP_HEADER,
    MCAP_OP_MESSAGE, McapCheckReport, McapCheckStream, crc32_ieee,
};

use crate::json_mini::JsonVal;
use crate::sha256::Sha256Hasher;

const MAX_RECORD_BODY_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct McapStreamOutcome {
    pub report: McapCheckReport,
    pub profile: String,
    pub library: String,
    pub bytes_processed: u64,
    pub sha256: String,
    pub elapsed_us: u64,
}

struct StreamCrc32 {
    crc: u32,
}

impl StreamCrc32 {
    const fn new() -> Self {
        Self { crc: 0xFFFF_FFFF }
    }

    fn update(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.crc ^= u32::from(b);
            for _ in 0..8 {
                let mask = (self.crc & 1).wrapping_neg();
                self.crc = (self.crc >> 1) ^ (0xEDB8_8320 & mask);
            }
        }
    }

    const fn finish(&self) -> u32 {
        !self.crc
    }
}

struct HasherReader<R> {
    inner: R,
    hasher: Sha256Hasher,
    bytes: u64,
}

impl<R: Read> HasherReader<R> {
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

impl<R: Read> Read for HasherReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.hasher.update(&buf[..n]);
            self.bytes = self.bytes.saturating_add(n as u64);
        }
        Ok(n)
    }
}

fn read_mcap_string(buf: &[u8], pos: &mut usize) -> Option<String> {
    if *pos + 4 > buf.len() {
        return None;
    }
    let len = u32::from_le_bytes(buf[*pos..*pos + 4].try_into().ok()?) as usize;
    *pos += 4;
    if *pos + len > buf.len() {
        return None;
    }
    let s = String::from_utf8_lossy(&buf[*pos..*pos + len]).into_owned();
    *pos += len;
    Some(s)
}

fn parse_chunk_records(records: &[u8], stream: &mut McapCheckStream) {
    let mut pos = 0usize;
    while pos < records.len() {
        if pos + 9 > records.len() {
            stream.mark_bad_framing();
            return;
        }
        let op = records[pos];
        let len = u64::from_le_bytes(records[pos + 1..pos + 9].try_into().unwrap()) as usize;
        pos += 9;
        if pos + len > records.len() {
            stream.mark_bad_framing();
            return;
        }
        let body = &records[pos..pos + len];
        pos += len;
        match op {
            MCAP_OP_CHANNEL => stream.observe_channel(),
            MCAP_OP_MESSAGE => {
                // Message: channel_id(u16) + sequence(u32) + log_time(u64) + publish_time(u64) = 22 B
                if body.len() < 22 {
                    stream.mark_bad_framing();
                    return;
                }
                let log_time_ns = u64::from_le_bytes(body[6..14].try_into().unwrap());
                stream.observe_message(log_time_ns);
            }
            _ => {}
        }
    }
}

/// Stream-check an MCAP v0 file (`max_gap_ms == 0` disables gap veto).
pub fn stream_check_mcap<R: Read>(reader: R, max_gap_ms: u64) -> Result<McapStreamOutcome, String> {
    let t0 = Instant::now();
    let hr = HasherReader::new(reader);
    let mut br = BufReader::with_capacity(64 * 1024, hr);
    let mut stream = McapCheckStream::new(max_gap_ms.saturating_mul(1_000_000));
    let mut data_crc = StreamCrc32::new();
    let mut in_data_section = true;
    let mut saw_header = false;
    let mut saw_footer = false;
    let mut profile = String::new();
    let mut library = String::new();
    let mut unsupported_compressed_chunks: u64 = 0;
    let mut unsupported_codecs: Vec<String> = Vec::new();

    let mut head_magic = [0u8; 8];
    if br.read_exact(&mut head_magic).is_err() || head_magic != MCAP_MAGIC {
        stream.mark_bad_framing();
        let (bytes_processed, sha256) = br.into_inner().finish();
        return Ok(McapStreamOutcome {
            report: stream.finish(),
            profile,
            library,
            bytes_processed,
            sha256,
            elapsed_us: t0.elapsed().as_micros().min(u64::MAX as u128) as u64,
        });
    }
    data_crc.update(&head_magic);

    loop {
        let mut op_buf = [0u8; 1];
        match br.read_exact(&mut op_buf) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                stream.mark_bad_framing();
                break;
            }
            Err(e) => return Err(format!("mcap_read_failed:{e}")),
        }
        let op = op_buf[0];

        // Trailing 8-byte MCAP magic starts with 0x89 after Footer
        if saw_footer && op == MCAP_MAGIC[0] {
            let mut rest_magic = [0u8; 7];
            if br.read_exact(&mut rest_magic).is_err() || rest_magic != MCAP_MAGIC[1..] {
                stream.mark_bad_framing();
            }
            break;
        }

        let mut len_buf = [0u8; 8];
        if br.read_exact(&mut len_buf).is_err() {
            stream.mark_bad_framing();
            break;
        }
        let rec_len = u64::from_le_bytes(len_buf);
        if rec_len > MAX_RECORD_BODY_BYTES {
            return Err(format!("mcap_record_too_large:{rec_len}"));
        }
        let mut body = vec![0u8; rec_len as usize];
        if br.read_exact(&mut body).is_err() {
            stream.mark_bad_framing();
            break;
        }

        if op == MCAP_OP_DATA_END {
            in_data_section = false;
            if body.len() != 4 {
                stream.mark_bad_framing();
            } else {
                let expected = u32::from_le_bytes(body[0..4].try_into().unwrap());
                if expected != 0 {
                    if data_crc.finish() == expected {
                        stream.observe_crc_ok();
                    } else {
                        stream.mark_crc_mismatch();
                    }
                }
            }
            continue;
        }

        if in_data_section {
            data_crc.update(&op_buf);
            data_crc.update(&len_buf);
            data_crc.update(&body);
        }

        match op {
            MCAP_OP_HEADER => {
                saw_header = true;
                let mut pos = 0usize;
                profile = read_mcap_string(&body, &mut pos).unwrap_or_default();
                library = read_mcap_string(&body, &mut pos).unwrap_or_default();
            }
            MCAP_OP_CHANNEL => stream.observe_channel(),
            MCAP_OP_MESSAGE => {
                if body.len() < 22 {
                    stream.mark_bad_framing();
                } else {
                    let log_time_ns = u64::from_le_bytes(body[6..14].try_into().unwrap());
                    stream.observe_message(log_time_ns);
                }
            }
            MCAP_OP_CHUNK => {
                // Chunk: start(8) + end(8) + uncompressed_size(8) + uncompressed_crc(4) + compression(str) + records_len(8) + records
                if body.len() < 32 {
                    stream.mark_bad_framing();
                } else {
                    let expected_crc = u32::from_le_bytes(body[24..28].try_into().unwrap());
                    let mut pos = 28usize;
                    let comp = read_mcap_string(&body, &mut pos).unwrap_or_default();
                    if pos + 8 > body.len() {
                        stream.mark_bad_framing();
                    } else {
                        let rlen = u64::from_le_bytes(body[pos..pos + 8].try_into().unwrap()) as usize;
                        pos += 8;
                        if pos + rlen > body.len() {
                            stream.mark_bad_framing();
                        } else if comp.is_empty() || comp == "none" {
                            let inner = &body[pos..pos + rlen];
                            if expected_crc != 0 {
                                if crc32_ieee(inner) == expected_crc {
                                    stream.observe_crc_ok();
                                } else {
                                    stream.mark_crc_mismatch();
                                }
                            }
                            parse_chunk_records(inner, &mut stream);
                        } else {
                            unsupported_compressed_chunks =
                                unsupported_compressed_chunks.saturating_add(1);
                            if !unsupported_codecs.iter().any(|c| c == &comp) {
                                unsupported_codecs.push(comp);
                            }
                        }
                    }
                }
            }
            MCAP_OP_FOOTER => {
                if body.len() != 20 {
                    stream.mark_bad_framing();
                } else {
                    saw_footer = true;
                }
            }
            _ => {}
        }
    }

    if unsupported_compressed_chunks > 0 {
        return Err(format!(
            "mcap_unsupported_compression:{}:uninspected_chunks={unsupported_compressed_chunks}",
            unsupported_codecs.join(",")
        ));
    }
    if !saw_header || !saw_footer {
        stream.mark_bad_framing();
    }

    let (bytes_processed, sha256) = br.into_inner().finish();
    Ok(McapStreamOutcome {
        report: stream.finish(),
        profile,
        library,
        bytes_processed,
        sha256,
        elapsed_us: t0.elapsed().as_micros().min(u64::MAX as u128) as u64,
    })
}

pub fn report_json(outcome: &McapStreamOutcome) -> JsonVal {
    let r = &outcome.report;
    JsonVal::Obj(vec![
        ("ok".into(), JsonVal::Bool(r.verdict.is_pass())),
        ("schema".into(), JsonVal::Str("simbot-mcap-check/1".into())),
        ("verdict".into(), JsonVal::Str(r.verdict.code().into())),
        ("profile".into(), JsonVal::Str(outcome.profile.clone())),
        ("library".into(), JsonVal::Str(outcome.library.clone())),
        ("messages".into(), JsonVal::U64(r.message_count)),
        ("channels".into(), JsonVal::Num(f64::from(r.channel_count))),
        ("min_log_time_ns".into(), JsonVal::U64(r.min_log_time_ns)),
        ("max_log_time_ns".into(), JsonVal::U64(r.max_log_time_ns)),
        ("min_log_time_ns_str".into(), JsonVal::Str(r.min_log_time_ns.to_string())),
        ("max_log_time_ns_str".into(), JsonVal::Str(r.max_log_time_ns.to_string())),
        ("max_gap_ns".into(), JsonVal::U64(r.max_gap_ns)),
        ("max_allowed_gap_ns".into(), JsonVal::U64(r.max_allowed_gap_ns)),
        ("clock_rollbacks".into(), JsonVal::Num(f64::from(r.clock_rollbacks))),
        (
            "crc_checks_passed".into(),
            JsonVal::Num(f64::from(r.crc_checks_passed)),
        ),
        (
            "first_violation_index".into(),
            r.first_violation_index
                .map(JsonVal::U64)
                .unwrap_or(JsonVal::Null),
        ),
        (
            "first_violation_time_ns".into(),
            r.first_violation_time_ns
                .map(JsonVal::U64)
                .unwrap_or(JsonVal::Null),
        ),
        (
            "first_violation_time_ns_str".into(),
            r.first_violation_time_ns
                .map(|v| JsonVal::Str(v.to_string()))
                .unwrap_or(JsonVal::Null),
        ),
        (
            "capture".into(),
            JsonVal::Obj(vec![
                ("sha256".into(), JsonVal::Str(outcome.sha256.clone())),
                ("bytes_processed".into(), JsonVal::Num(outcome.bytes_processed as f64)),
            ]),
        ),
        ("elapsed_us".into(), JsonVal::Num(outcome.elapsed_us as f64)),
        ("evidence_tier".into(), JsonVal::Str("bench_preflight".into())),
        ("physical_acceptance".into(), JsonVal::Str("not_evaluated".into())),
    ])
}

fn fail_input(err: &str) -> ! {
    let j = JsonVal::Obj(vec![
        ("ok".into(), JsonVal::Bool(false)),
        ("schema".into(), JsonVal::Str("simbot-mcap-check/1".into())),
        ("error".into(), JsonVal::Str(err.into())),
    ]);
    eprintln!("{}", j.to_json_string());
    process::exit(2);
}

pub fn print_mcap_help() {
    println!(
        "Usage: simbot mcap-check <recording.mcap> [--max-gap-ms MS]\n\
         \n\
         Exit codes: 0 = PASS, 1 = VETO or HOLD (bad CRC, timestamp rollback, gap), 2 = bad input."
    );
}

/// `simbot mcap-check <file.mcap> [--max-gap-ms 50]`. Exit 0 = pass, 1 = veto/hold, 2 = bad input.
pub fn cmd_mcap_check(args: &[String]) {
    if args.iter().any(|a| a == "--help" || a == "-h") {
        print_mcap_help();
        return;
    }
    let mut path: Option<&str> = None;
    let mut max_gap_ms: u64 = 0;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--max-gap-ms" => {
                let raw = args.get(i + 1).map(String::as_str).unwrap_or("");
                max_gap_ms = raw
                    .parse::<u64>()
                    .unwrap_or_else(|_| fail_input(&format!("invalid_max_gap_ms:{raw}")));
                i += 2;
                continue;
            }
            "--json" => {}
            f if f.starts_with("--") => fail_input(&format!("unknown_flag:{f}")),
            p => {
                if path.is_some() {
                    fail_input("more_than_one_mcap");
                }
                path = Some(p);
            }
        }
        i += 1;
    }
    let Some(path) = path else {
        fail_input("usage: simbot mcap-check <recording.mcap> [--max-gap-ms MS]");
    };
    let file = File::open(path).unwrap_or_else(|e| fail_input(&format!("read_failed:{path}:{e}")));
    let outcome = stream_check_mcap(file, max_gap_ms).unwrap_or_else(|e| fail_input(&e));
    println!("{}", report_json(&outcome).to_json_string());
    if !outcome.report.verdict.is_pass() {
        process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use simbot_core::McapCheckVerdict;

    fn push_rec(out: &mut Vec<u8>, op: u8, body: &[u8]) {
        out.push(op);
        out.extend_from_slice(&(body.len() as u64).to_le_bytes());
        out.extend_from_slice(body);
    }

    fn build_mcap(times_ns: &[u64], corrupt_crc: bool) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&MCAP_MAGIC);

        let mut hdr = Vec::new();
        hdr.extend_from_slice(&4u32.to_le_bytes());
        hdr.extend_from_slice(b"ros2");
        hdr.extend_from_slice(&6u32.to_le_bytes());
        hdr.extend_from_slice(b"simbot");
        push_rec(&mut out, MCAP_OP_HEADER, &hdr);

        let mut ch = Vec::new();
        ch.extend_from_slice(&1u16.to_le_bytes());
        ch.extend_from_slice(&0u16.to_le_bytes());
        ch.extend_from_slice(&4u32.to_le_bytes());
        ch.extend_from_slice(b"/imu");
        ch.extend_from_slice(&3u32.to_le_bytes());
        ch.extend_from_slice(b"cdr");
        ch.extend_from_slice(&0u32.to_le_bytes());
        push_rec(&mut out, MCAP_OP_CHANNEL, &ch);

        for (seq, &t) in times_ns.iter().enumerate() {
            let mut msg = Vec::new();
            msg.extend_from_slice(&1u16.to_le_bytes());
            msg.extend_from_slice(&(seq as u32).to_le_bytes());
            msg.extend_from_slice(&t.to_le_bytes());
            msg.extend_from_slice(&t.to_le_bytes());
            msg.extend_from_slice(b"imu");
            push_rec(&mut out, MCAP_OP_MESSAGE, &msg);
        }

        let mut crc = crc32_ieee(&out);
        if corrupt_crc {
            crc ^= 0x1;
        }
        push_rec(&mut out, MCAP_OP_DATA_END, &crc.to_le_bytes());

        let mut ftr = Vec::new();
        ftr.extend_from_slice(&0u64.to_le_bytes());
        ftr.extend_from_slice(&0u64.to_le_bytes());
        ftr.extend_from_slice(&0u32.to_le_bytes());
        push_rec(&mut out, MCAP_OP_FOOTER, &ftr);
        out.extend_from_slice(&MCAP_MAGIC);
        out
    }

    #[test]
    fn validates_good_rollback_gap_and_crc_mcap() {
        let ok = build_mcap(&[1_000_000_000, 1_010_000_000, 1_020_000_000], false);
        let r_ok = stream_check_mcap(ok.as_slice(), 50).unwrap();
        assert_eq!(r_ok.report.verdict, McapCheckVerdict::PassValidMcap);
        assert_eq!(r_ok.report.crc_checks_passed, 1);

        let rb = build_mcap(&[1_000_000_000, 1_010_000_000, 1_005_000_000], false);
        let r_rb = stream_check_mcap(rb.as_slice(), 50).unwrap();
        assert_eq!(r_rb.report.verdict, McapCheckVerdict::VetoClockRollback);
        assert_eq!(r_rb.report.first_violation_index, Some(2));

        let gap = build_mcap(&[1_000_000_000, 1_200_000_000], false);
        let r_gap = stream_check_mcap(gap.as_slice(), 50).unwrap();
        assert_eq!(r_gap.report.verdict, McapCheckVerdict::VetoFrameGapExceeded);

        let bad_crc = build_mcap(&[1_000_000_000, 1_010_000_000], true);
        let r_crc = stream_check_mcap(bad_crc.as_slice(), 50).unwrap();
        assert_eq!(r_crc.report.verdict, McapCheckVerdict::VetoCrcMismatch);
    }

    #[test]
    fn compressed_chunk_fails_closed_and_epoch_timestamps_keep_exact_ns_in_json() {
        // Regression from 424db58: 64-bit epoch timestamps past 2^53 must NOT lose precision in JSON.
        let epoch = build_mcap(&[1_700_000_000_100_000_007, 1_700_000_000_156_000_007], false);
        let out = stream_check_mcap(epoch.as_slice(), 25).unwrap();
        assert_eq!(out.report.verdict, McapCheckVerdict::VetoFrameGapExceeded);
        let js = report_json(&out).to_json_string();
        assert!(
            js.contains("\"first_violation_time_ns\":1700000000156000007"),
            "64-bit integer timestamp must remain exact: {js}"
        );
        assert!(
            js.contains("\"first_violation_time_ns_str\":\"1700000000156000007\""),
            "RFC 8259 string mirror must remain exact: {js}"
        );

        // Regression from 424db58: LZ4/Zstd compressed chunk must NOT silently report HOLD_NO_MESSAGES.
        let mut comp = Vec::new();
        comp.extend_from_slice(&MCAP_MAGIC);
        let mut hdr = Vec::new();
        hdr.extend_from_slice(&4u32.to_le_bytes());
        hdr.extend_from_slice(b"ros2");
        hdr.extend_from_slice(&6u32.to_le_bytes());
        hdr.extend_from_slice(b"simbot");
        push_rec(&mut comp, MCAP_OP_HEADER, &hdr);
        let mut chk = Vec::new();
        chk.extend_from_slice(&0u64.to_le_bytes());
        chk.extend_from_slice(&0u64.to_le_bytes());
        chk.extend_from_slice(&16u64.to_le_bytes());
        chk.extend_from_slice(&0u32.to_le_bytes());
        chk.extend_from_slice(&4u32.to_le_bytes());
        chk.extend_from_slice(b"zstd");
        chk.extend_from_slice(&4u64.to_le_bytes());
        chk.extend_from_slice(b"fake");
        push_rec(&mut comp, MCAP_OP_CHUNK, &chk);
        let crc = crc32_ieee(&comp);
        push_rec(&mut comp, MCAP_OP_DATA_END, &crc.to_le_bytes());
        push_rec(&mut comp, MCAP_OP_FOOTER, &[0u8; 20]);
        comp.extend_from_slice(&MCAP_MAGIC);

        let err = stream_check_mcap(comp.as_slice(), 25).unwrap_err();
        assert!(
            err.starts_with("mcap_unsupported_compression:zstd:uninspected_chunks=1"),
            "unexpected err: {err}"
        );
    }
}
