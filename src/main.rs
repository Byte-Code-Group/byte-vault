use std::process;

use byte_vault::cli::{run_cli, Cli};
use clap::Parser;

fn main() {
    let cli = Cli::parse();
    if let Err(err) = run_cli(cli) {
        eprintln!("Error: {err}");
        process::exit(1);
    }
}
