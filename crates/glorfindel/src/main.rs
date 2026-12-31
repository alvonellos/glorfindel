//! Command-line entry point. Everything it does is in the library, so that it
//! can be tested.

use clap::Parser;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args = glorfindel::Args::parse_from(glorfindel::by_name(std::env::args_os()));
    match glorfindel::run(args, &mut std::io::stdout().lock(), &mut std::io::stderr()) {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("glorfindel: {e}");
            ExitCode::from(2)
        }
    }
}
