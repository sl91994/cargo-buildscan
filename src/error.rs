//! ツール自体のエラー定義 (終了コード 2)
//!
//! `anyhow` / `thiserror` はどちらも build script を持つため使いません (極力 build script を持つ依存関係を減らす)

use std::fmt;

use crate::report::sanitize::{escape, escape_multiline};

pub type Result<T, E = Error> = std::result::Result<T, E>;

#[derive(Debug)]
pub enum Error {
    /// コマンドライン引数の誤り
    Usage(String),
    /// `cargo metadata` の起動，実行，出力の解釈失敗
    Metadata(cargo_metadata::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Usage(msg) => {
                write!(f, "{}\nRun 'cargo buildscan --help' for usage.", escape(msg))
            }
            Error::Metadata(cargo_metadata::Error::CargoMetadata { stderr }) => {
                write!(f, "cargo metadata failed:\n{}", escape_multiline(stderr.trim_end()))
            }
            Error::Metadata(err) => write!(f, "{}", escape_multiline(&err.to_string())),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Metadata(err) => Some(err),
            _ => None,
        }
    }
}

impl From<cargo_metadata::Error> for Error {
    fn from(err: cargo_metadata::Error) -> Self {
        Error::Metadata(err)
    }
}

impl From<lexopt::Error> for Error {
    fn from(err: lexopt::Error) -> Self {
        Error::Usage(err.to_string())
    }
}

#[cfg(test)]
mod tests {
    use crate::error::Error;

    /// `Display` が外部由来の制御文字をエスケープし，`cargo metadata` の `stderr` の改行は残すこと
    #[test]
    fn display_escapes_untrusted_text() {
        let cases = [
            (
                Error::Usage("bad \x1b[31m".to_string()),
                "bad \\u{1b}[31m\nRun 'cargo buildscan --help' for usage.",
            ),
            (
                Error::Metadata(cargo_metadata::Error::CargoMetadata {
                    stderr: "error: a\n `\u{202E}ok`\n".to_string(),
                }),
                "cargo metadata failed:\nerror: a\n `\\u{202e}ok`",
            ),
            (
                Error::Metadata(std::io::Error::other("a\x1bb").into()),
                "failed to start `cargo metadata`: a\\u{1b}b",
            ),
        ];

        for (i, (err, want)) in cases.into_iter().enumerate() {
            let err = err.to_string();
            assert_eq!(err, want, "case: {i}")
        }
    }
}
