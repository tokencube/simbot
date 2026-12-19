//! `simbot`: check gate-drive PWM captures and a few hardware wire formats offline.

#![forbid(unsafe_code)]

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if !simbot_cli::dispatch(&args, &[]) {
        let sub = args.get(1).map(String::as_str).unwrap_or("");
        eprintln!(
            "{{\"ok\":false,\"error\":\"unknown_command:{}\",\"hint\":\"run `simbot commands` for the command list\"}}",
            sub.replace(['"', '\\'], "")
        );
        std::process::exit(2);
    }
}
