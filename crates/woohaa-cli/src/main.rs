use std::env;
use std::process::ExitCode;

fn print_help() {
    println!(
        "woohaa3-cli {} (linux-x64)\n\n\
         Usage:\n\
         \twoohaa3-cli serve --stdio\n\
         \twoohaa3-cli daemon <start|status|stop>\n\
         \twoohaa3-cli agent <run|resume|cancel|events|ls>\n\
         \twoohaa3-cli pkg <status|list|install|verify|remove>\n\
         \twoohaa3-cli provider <list|check|reload>\n\
         \twoohaa3-cli canvas <context|resource|operation>\n",
        env!("CARGO_PKG_VERSION")
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        None | Some("-h") | Some("--help") | Some("help") => {
            print_help();
            ExitCode::SUCCESS
        }
        Some("-V") | Some("--version") => {
            println!("woohaa3-cli {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        // 预留给内嵌 herdr-core 库时的自拉起 PTY holder 钩子 (`hold --socket <path>`)
        Some("hold") => {
            eprintln!("woohaa3-cli: embedded herdr holder is not enabled in M0 scaffold");
            ExitCode::from(2)
        }
        Some(cmd) => {
            eprintln!("woohaa3-cli: subcommand `{cmd}` scaffolded (pending M1+ implementation)");
            ExitCode::from(2)
        }
    }
}
