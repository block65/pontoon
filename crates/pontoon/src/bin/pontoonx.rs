//! `pontoonx [VM]`: launch the project if it is not running, then attach to a VM's console.

use std::process::ExitCode;

fn main() -> ExitCode {
    pontoon::cli::main_x()
}
