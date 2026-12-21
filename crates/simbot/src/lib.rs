//! Library behind the `simbot` binary. Only [`dispatch`], [`COMMANDS`] and [`pwm`] are meant for
//! reuse; the other modules are internal and may change without notice.

#![forbid(unsafe_code)]

#[doc(hidden)]
pub mod aead;
pub mod adb;
pub mod commands;
#[doc(hidden)]
pub mod json_mini;
pub mod mcap;
pub mod mcp;
pub mod mesh_token;
#[doc(hidden)]
pub mod net;
pub mod pack;
pub mod pin_check;
pub mod probe;
pub mod pwm;
pub mod rl_env;
pub mod shan_io_cmd;
pub mod tqk;
#[doc(hidden)]
pub mod self_update;
#[doc(hidden)]
pub mod sha256;
#[doc(hidden)]
pub mod style;
#[doc(hidden)]
pub mod trust;
#[doc(hidden)]
pub mod twin;
#[doc(hidden)]
pub mod ui;
pub mod usb;
pub mod zmail;

pub use commands::{COMMANDS, Cmd, dispatch, render_ai_help, render_commands_json};
