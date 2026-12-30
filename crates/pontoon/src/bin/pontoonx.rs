//! `pontoonx [VM]`: launch the project if it is not running, then open a terminal in a VM.

use std::process::ExitCode;

fn main() -> ExitCode {
    pontoon::cli::main_x()
}
