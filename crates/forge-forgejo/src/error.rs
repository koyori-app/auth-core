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
    #[error("forgejo response could not be decoded: {0}")]
    Decode(#[source] serde_json::Error),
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
            Self::Decode(e) => f.debug_tuple("Decode").field(e).finish(),
        }
    }
}
