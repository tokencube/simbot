//! Zero-dependency `uv`-style ANSI terminal styling (`#![forbid(unsafe_code)]`).
//!
//! Automatically enables crisp ANSI colors on interactive TTYs and disables them on pipes,
//! redirects, `TERM=dumb`, `NO_COLOR`, or `CLICOLOR=0` (and honors `CLICOLOR_FORCE=1` / `FORCE_COLOR=1`).

#![forbid(unsafe_code)]

use std::env;
use std::io::IsTerminal;

/// Returns `true` when ANSI color codes should be emitted to stdout.
pub fn color_enabled() -> bool {
    if let Ok(v) = env::var("NO_COLOR") {
        if !v.is_empty() {
            return false;
        }
    }
    if env::var("CLICOLOR").ok().as_deref() == Some("0") {
        return false;
    }
    if env::var("TERM").ok().as_deref() == Some("dumb") {
        return false;
    }
    if matches!(
        env::var("CLICOLOR_FORCE").ok().as_deref(),
        Some("1") | Some("true") | Some("yes")
    ) || matches!(
        env::var("FORCE_COLOR").ok().as_deref(),
        Some("1") | Some("true") | Some("yes")
    ) {
        return true;
    }
    std::io::stdout().is_terminal()
}

fn wrap(code: &str, text: &str) -> String {
    if color_enabled() {
        format!("\x1b[{code}m{text}\x1b[0m")
    } else {
        text.to_string()
    }
}

/// Bold green section heading (matches `uv` / `cargo` help sections).
pub fn heading(text: &str) -> String {
    wrap("1;32", text)
}

/// Bold cyan command / identifier accent.
pub fn cmd(text: &str) -> String {
    wrap("1;36", text)
}

/// Cyan option / flag accent.
pub fn opt(text: &str) -> String {
    wrap("36", text)
}

/// Bold white emphasis.
pub fn bold(text: &str) -> String {
    wrap("1", text)
}

/// Dim secondary metadata / tree glyphs.
pub fn dim(text: &str) -> String {
    wrap("2", text)
}

/// Bold green pass / healthy status.
pub fn ok(text: &str) -> String {
    wrap("1;32", text)
}

/// Bold yellow warning / attention status.
pub fn warn(text: &str) -> String {
    wrap("1;33", text)
}

/// Bold red veto / failure status.
pub fn err(text: &str) -> String {
    wrap("1;31", text)
}

/// Format a padded cyan command name (`width` visible chars) for aligned `uv`-style columns.
pub fn cmd_padded(name: &str, width: usize) -> String {
    let pad = width.saturating_sub(name.len());
    format!("{}{}", cmd(name), " ".repeat(pad))
}

/// Current display version (`SIMBOT_RELEASE_VERSION` if set at release build time, else crate version).
pub fn display_version() -> &'static str {
    option_env!("SIMBOT_RELEASE_VERSION").unwrap_or(env!("CARGO_PKG_VERSION"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cmd_padded_preserves_visible_alignment_width() {
        let s = cmd_padded("status", 14);
        assert!(s.contains("status"));
        assert!(s.ends_with("        "));
    }
}
