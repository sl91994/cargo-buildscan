//! 監視対象の名前，HTTP クレート，危険なリテラル，解析しない入力の一覧

use std::ops::RangeInclusive;

/// パスの末尾のセグメント列．正規化後のパスと末尾で照合する．
/// - 例: `&["Command", "new"]` は `std::process::Command::new` や `C::new` (`use ... Command as C;`) に一致する．
pub type PathSuffix = &'static [&'static str];

/// モジュールのパス．パスの先頭で照合する
/// - 例: `&["std", "net"]` は `std::net::TcpStream` や `use std::net::*;` に一致する．
pub type ModulePath = &'static [&'static str];

/// 読み込む1ファイルのサイズ上限
pub const MAX_FILE_BYTES: u64 = 256 * 1024; // 256 KiB

/// 出力するスニペットの最大長 (文字数)．文字境界で切り詰める．
pub const MAX_SNIPPET_CHARS: usize = 200;

/// 解析用スレッドのスタックの大きさ (予約のみで，使用分しか消費しない)
pub const ANALYSIS_STACK_BYTES: usize = 1024 * 1024 * 1024;

/// 制御文字 (`char::is_control()`) 以外にエスケープする文字
pub const ESCAPED_CHARS: &[RangeInclusive<char>] = &[
    '\u{061C}'..='\u{061C}',   // 双方向制御 (アラビア文字用)
    '\u{200B}'..='\u{200F}',   // ゼロ幅文字，双方向制御
    '\u{2028}'..='\u{202E}',   // 行・段落の区切り，双方向制御
    '\u{2060}'..='\u{206F}',   // 見えない文字，双方向制御
    '\u{FEFF}'..='\u{FEFF}',   // BOM (ゼロ幅)
    '\u{E0000}'..='\u{E007F}', // タグ文字 (見えない ASCII)
];

/// `unanalyzable`: 解析しない入力
pub mod unanalyzable {
    use super::ModulePath;

    /// `use` のパスの段数の上限
    pub const MAX_USE_DEPTH: usize = 32;

    /// 関数呼び出しの入れ子の上限
    pub const MAX_CALL_DEPTH: usize = 128;

    /// 識別子の長さの上限 (バイト数)
    pub const MAX_IDENT_BYTES: usize = 128;

    /// 読み込まずに `unanalyzable` にするマクロ
    pub const INCLUDE_MACROS: &[&str] = &["include", "include_str", "include_bytes"];

    /// そのモジュール自体からのグロブインポートを `unanalyzable` にするモジュール
    pub const GLOB_FORBIDDEN_MODULES: &[ModulePath] = &[&["std"]];

    /// そのモジュールと配下からのグロブインポートを `unanalyzable` にするモジュール
    pub const GLOB_FORBIDDEN_PREFIXES: &[ModulePath] =
        &[&["std", "process"], &["std", "fs"], &["std", "env"], &["std", "os"]];
}

/// `net`: ネットワークの使用
pub mod net {
    use super::ModulePath;

    /// 使用 (`use` を含む) を `finding` にするモジュール
    pub const MODULES: &[ModulePath] = &[&["std", "net"], &["std", "os", "unix", "net"]];

    /// 既知の HTTP クレート (`reqwest`，`ureq`，`curl`，`hyper`，`attohttpc`，`minreq` など)．
    /// - コード上の名前で記載し，`-` は `_` に正規化しておく．build-dependency のパッケージ名とも，`-` を `_` に正規化して照合する．
    pub const HTTP_CRATES: &[&str] =
        &["reqwest", "ureq", "curl", "hyper", "attohttpc", "minreq", "isahc", "surf", "http_req"];
}

/// `set-executable`: 実行権限の付与
pub mod set_executable {
    /// 名前だけで照合する関数・メソッド・パスの末尾
    pub const NAMES: &[&str] = &["set_mode", "from_mode", "set_permissions"];
}

/// `spawn`: プロセス起動
pub mod spawn {
    use super::PathSuffix;

    /// プロセス起動として検査する関数 (`Command::new`)．第1引数が program
    pub const FNS: &[PathSuffix] = &[&["Command", "new"]];

    /// program の式で許可する環境変数を読む関数．第1引数が名前
    pub const ENV_READ_FNS: &[PathSuffix] = &[&["env", "var"], &["env", "var_os"]];

    /// program の式で許可する環境変数
    pub const ALLOWED_PROGRAM_ENVS: &[&str] =
        &["RUSTC", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER"];

    /// program の式で許可するリテラル
    pub const ALLOWED_PROGRAM_LITERALS: &[&str] = &["rustc"];

    /// 引数を同じ規則で検査する関数
    /// ここにない関数呼び出しを program の式に含めば `finding` になる．
    pub const PASSTHROUGH_FNS: &[PathSuffix] =
        &[&["OsString", "from"], &["PathBuf", "from"], &["String", "from"], &["Some"], &["Ok"]];
}

/// `fs-write`: `OUT_DIR` 外への書き込み・削除・リネーム
pub mod fs_write {
    use super::PathSuffix;

    /// 書き込みに使うかどうかによらず，使用を `finding` にする関数
    pub const OUTSIDE_DIR_FNS: &[PathSuffix] = &[&["env", "temp_dir"], &["env", "home_dir"]];

    /// 書き込み・削除・リネームを行う関数と，書き込み先を検査する引数の位置
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct WriteFn {
        pub path: PathSuffix,
        /// 0始まりの引数の位置 (`fs::copy` は書き込み先の `[1]`，`fs::rename` は `[0, 1]`)
        pub targets: &'static [usize],
    }

    /// 書き込み先を検査する関数 (`fs::write`，`File::create`，`fs::copy`，`fs::rename`，`remove_*`，`create_dir*`)
    pub const WRITE_FNS: &[WriteFn] = &[
        WriteFn { path: &["fs", "write"], targets: &[0] },
        WriteFn { path: &["File", "create"], targets: &[0] },
        WriteFn { path: &["File", "create_new"], targets: &[0] },
        WriteFn { path: &["fs", "create_dir"], targets: &[0] },
        WriteFn { path: &["fs", "create_dir_all"], targets: &[0] },
        WriteFn { path: &["fs", "remove_file"], targets: &[0] },
        WriteFn { path: &["fs", "remove_dir"], targets: &[0] },
        WriteFn { path: &["fs", "remove_dir_all"], targets: &[0] },
        WriteFn { path: &["fs", "copy"], targets: &[1] }, // コピー元は見ない
        WriteFn { path: &["fs", "rename"], targets: &[0, 1] }, // 移動元も消える
    ];

    /// 書き込み先の危険なリテラルの接頭辞．ドライブ文字 (`C:`) は別に判定する
    pub const DANGEROUS_PREFIXES: &[&str] = &["/", "\\", "~"];

    /// 含むと書き込み先の危険なリテラルとする部分文字列
    pub const DANGEROUS_SUBSTRINGS: &[&str] = &[".."];
}
