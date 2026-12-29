use std::process::ExitCode;

use cargo_buildscan::cli::{self, Command};
use cargo_buildscan::error::Result;
use cargo_buildscan::scan;

const EXIT_ERROR: u8 = 2;

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::from(EXIT_ERROR)
        }
    }
}

fn run() -> Result<ExitCode> {
    match cli::parse_args(std::env::args_os().skip(1))? {
        Command::Help => {
            print!("{}", cli::HELP);
            Ok(ExitCode::SUCCESS)
        }
        Command::Version => {
            println!("cargo-buildscan {}", env!("CARGO_PKG_VERSION"));
            Ok(ExitCode::SUCCESS)
        }
        Command::Scan(opts) => {
            let scan_result = scan::scan(&opts)?;
            // TODO(#35): report::human::render に置き換える
            println!("{:?}", scan_result.summary());
            Ok(ExitCode::from(scan_result.exit_code()))
        }
    }
}

#[cfg(test)]
mod tests {
    use cargo_buildscan::cli::ScanOpts;

    /// 本リポジトリ自身を `offline: true` でスキャンする
    #[test]
    fn test_scan_self() {
        let opts = ScanOpts {
            manifest_path: Some(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml").into()),
            offline: true,
            ..Default::default()
        };
        let result = super::scan::scan(&opts).expect("self-scan should succeed");
        let summary = result.summary();

        assert!(summary.build_scripts > 0, "{summary:?}");
        assert!(summary.proc_macros > 0, "{summary:?}");
        assert_eq!(summary.errors, 0, "{summary:?}");
    }
}
