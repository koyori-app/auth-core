/// GitLab の API 呼び出しの失敗。
///
/// 表示と `Debug` には、応答の本文もトークンも出さない。
#[derive(thiserror::Error)]
pub enum GitlabError {
    /// 成功でない（2xx 以外の）状態コード。
    ///
    /// `body` は応答の本文の先頭（最大 512 バイト）で、相手が返した任意の文字列。
    /// 秘密を含みうるので、ログに出すかどうかは使う側が決める。
    ///
    /// `retry_after` は `Retry-After` ヘッダーの秒数（整数の秒で書かれていたときだけ）。
    /// 日付の形や不正な値は `None` にする。
    #[error("gitlab api returned status {status}")]
    Status {
        status: u16,
        body: String,
        retry_after: Option<u64>,
    },
    /// 状態コードを受け取る前の失敗と、成功の応答の本文の受信が途中で切れたとき。
    #[error("gitlab request failed: {0}")]
    Transport(#[source] reqwest::Error),
    /// 成功の応答の本文が、最後まで受け取ったうえで型に合わない。
    ///
    /// serde_json のエラーは応答の値を含みうるので、表示・`Debug`・`source()` には出さず
    /// 位置だけを出す。中身が要るときは使う側が取り出す。
    #[error("gitlab response could not be decoded at line {}, column {}", .0.line(), .0.column())]
    Decode(serde_json::Error),
    /// 渡されたパス（プロジェクトのパス・ファイルのパス）が空か、区切りが空・`.`・`..`。
    /// サーバー側で別のプロジェクトやファイルを指しうるので送らない。
    #[error("gitlab request path is invalid")]
    InvalidPath,
    /// 成功の応答の本文が、上限つきの取得（[`GitlabClient::file_raw_limited`]）に
    /// 渡した `limit` バイトを超えた。超えた時点で読むのをやめる。
    ///
    /// [`GitlabClient::file_raw_limited`]: crate::GitlabClient::file_raw_limited
    #[error("gitlab response exceeded {limit} bytes")]
    TooLarge { limit: usize },
}

impl GitlabError {
    /// [`GitlabError::Status`] の状態コード。それ以外は `None`。
    pub fn status(&self) -> Option<u16> {
        match self {
            Self::Status { status, .. } => Some(*status),
            _ => None,
        }
    }

    /// [`GitlabError::Status`] の `Retry-After`（秒）。無ければ `None`。
    pub fn retry_after(&self) -> Option<u64> {
        match self {
            Self::Status { retry_after, .. } => *retry_after,
            _ => None,
        }
    }

    /// 時間を置けば通りうる失敗か。`429`・`5xx`・[`GitlabError::Transport`] で `true`。
    ///
    /// 再試行するか、何秒待つかは使う側が決める（このクレートは再試行しない）。
    pub fn is_transient(&self) -> bool {
        match self {
            Self::Status { status, .. } => *status == 429 || *status >= 500,
            Self::Transport(_) => true,
            Self::Decode(_) | Self::InvalidPath | Self::TooLarge { .. } => false,
        }
    }
}

// 本文を出さない（秘密を含みうる）。
impl std::fmt::Debug for GitlabError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Status {
                status,
                body,
                retry_after,
            } => f
                .debug_struct("Status")
                .field("status", status)
                .field("body_len", &body.len())
                .field("retry_after", retry_after)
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
