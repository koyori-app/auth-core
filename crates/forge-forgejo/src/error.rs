/// Forgejo の API 呼び出しの失敗。
///
/// 表示と `Debug` には、応答の本文もトークンも出さない。
#[derive(thiserror::Error)]
pub enum ForgejoError {
    /// 成功でない（2xx 以外の）状態コード。
    ///
    /// `body` は応答の本文の先頭（最大 512 バイト）で、相手が返した任意の文字列。
    /// 秘密を含みうるので、ログに出すかどうかは使う側が決める。
    #[error("forgejo api returned status {status}")]
    Status { status: u16, body: String },
    /// 状態コードを受け取る前の失敗と、成功の応答の本文の受信が途中で切れたとき。
    #[error("forgejo request failed: {0}")]
    Transport(#[source] reqwest::Error),
    /// 成功の応答の本文が、最後まで受け取ったうえで型に合わない。
    ///
    /// serde_json のエラーは応答の値を含みうるので、表示・`Debug`・`source()` には出さず
    /// 位置だけを出す。中身が要るときは使う側が取り出す。
    #[error("forgejo response could not be decoded at line {}, column {}", .0.line(), .0.column())]
    Decode(serde_json::Error),
    /// 渡されたパスの区切りに `.` か `..` がある。URL の正規化で別の API に届くので送らない。
    #[error("forgejo request path has a dot segment")]
    InvalidPath,
    /// 成功の応答の本文が、上限つきの取得（[`ForgejoClient::file_contents_limited`]）に
    /// 渡した `limit` バイトを超えた。超えた時点で読むのをやめる。
    ///
    /// [`ForgejoClient::file_contents_limited`]: crate::ForgejoClient::file_contents_limited
    #[error("forgejo response exceeded {limit} bytes")]
    TooLarge { limit: usize },
}

impl ForgejoError {
    /// [`ForgejoError::Status`] の状態コード。それ以外は `None`。
    pub fn status(&self) -> Option<u16> {
        match self {
            Self::Status { status, .. } => Some(*status),
            _ => None,
        }
    }
}

// 本文を出さない（秘密を含みうる）。
impl std::fmt::Debug for ForgejoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Status { status, body } => f
                .debug_struct("Status")
                .field("status", status)
                .field("body_len", &body.len())
                .finish(),
            Self::Transport(e) => f.debug_tuple("Transport").field(e).finish(),
            Self::Decode(e) => f
                .debug_struct("Decode")
                .field("line", &e.line())
                .field("column", &e.column())
                .finish(),
            Self::InvalidPath => f.write_str("InvalidPath"),
            Self::TooLarge { limit } => f.debug_struct("TooLarge").field("limit", limit).finish(),
        }
    }
}
