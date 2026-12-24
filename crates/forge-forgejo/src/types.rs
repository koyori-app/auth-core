//! Forgejo の REST API の型。値は Forgejo が返すまま持ち、知らない項目は無視する。

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// 一覧の 1 ページ。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page<T> {
    pub items: Vec<T>,
    /// 次のページがありうる。最後のページが端数のとき、空の次のページを指すことがある。
    pub has_next: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct User {
    pub id: i64,
    pub login: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct RepositoryInfo {
    pub id: i64,
    pub owner: User,
    pub name: String,
    pub html_url: String,
    /// 認証した利用者の権限。匿名の要求では返らない。
    #[serde(default)]
    pub permissions: Option<Permissions>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub struct Permissions {
    #[serde(default)]
    pub admin: bool,
    #[serde(default)]
    pub push: bool,
    #[serde(default)]
    pub pull: bool,
}

/// 利用者がリポジトリに持つ権限。
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct CollaboratorPermission {
    /// `none` / `read` / `write` / `admin` / `owner`
    pub permission: String,
}

/// Webhook のイベント名。[`NewHook::events`] にはこの定数だけを渡す。
#[derive(Debug, Clone, Copy)]
pub struct HookEvent;

impl HookEvent {
    pub const PUSH: &'static str = "push";
    pub const CREATE: &'static str = "create";
    pub const DELETE: &'static str = "delete";
    pub const ISSUES_ONLY: &'static str = "issues_only";
    /// PR の作成・編集・クローズなど。push による更新は [`HookEvent::PULL_REQUEST_SYNC`]。
    pub const PULL_REQUEST_ONLY: &'static str = "pull_request_only";
    pub const PULL_REQUEST_SYNC: &'static str = "pull_request_sync";
}

/// 作る Webhook。`type: "forgejo"`・`content_type: "json"`・`active: true` はクライアントが入れる。
#[derive(Clone)]
pub struct NewHook {
    pub url: String,
    pub secret: String,
    pub events: Vec<&'static str>,
}

// 署名の秘密鍵を出さない。
impl std::fmt::Debug for NewHook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewHook")
            .field("url", &self.url)
            .field("secret", &"<redacted>")
            .field("events", &self.events)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Hook {
    pub id: i64,
    pub config: HookConfig,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct HookConfig {
    #[serde(default)]
    pub url: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct PullRequest {
    pub number: i64,
    pub title: String,
    #[serde(default)]
    pub body: String,
    pub user: User,
    /// `open` / `closed`
    pub state: String,
    #[serde(default)]
    pub draft: bool,
    #[serde(default)]
    pub merged: bool,
    #[serde(default)]
    pub merged_at: Option<DateTime<Utc>>,
    pub head: PrBranch,
    pub base: PrBranch,
    pub html_url: String,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct PrBranch {
    #[serde(rename = "ref")]
    pub ref_name: String,
    pub sha: String,
    /// フォークが消えていると `null`。
    #[serde(default)]
    pub repo: Option<RepositoryInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Commit {
    pub sha: String,
    pub html_url: String,
    pub commit: CommitDetail,
    /// コミットのメールに対応するアカウント。見つからなければ `null`。
    #[serde(default)]
    pub author: Option<User>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct CommitDetail {
    pub message: String,
    pub author: CommitUser,
    pub committer: CommitUser,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct CommitUser {
    pub name: String,
    pub date: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Comparison {
    pub commits: Vec<Commit>,
    /// `commits` より多いことがある（Forgejo が一覧を切り詰める）。
    pub total_commits: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Issue {
    pub number: i64,
    pub title: String,
    #[serde(default)]
    pub body: String,
    /// `open` / `closed`
    pub state: String,
    pub html_url: String,
    pub updated_at: DateTime<Utc>,
}

/// Issue の編集。`None` の項目は送らない。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct EditIssue {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    /// `open` / `closed`
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Comment {
    pub id: i64,
    #[serde(default)]
    pub body: String,
    pub user: User,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct PullReview {
    pub id: i64,
    /// `APPROVED` / `REQUEST_CHANGES` / `COMMENT` / `PENDING` など
    pub state: String,
    #[serde(default)]
    pub dismissed: bool,
    /// チームへのレビュー依頼では `null`。
    #[serde(default)]
    pub user: Option<User>,
    #[serde(default)]
    pub commit_id: String,
    /// 本文。`null`・欠落は空文字。
    #[serde(default, deserialize_with = "null_as_empty")]
    pub body: String,
}

fn null_as_empty<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    Ok(Option::<String>::deserialize(d)?.unwrap_or_default())
}

/// 投稿するレビューの種類。Forgejo は `APPROVE` も受理するが保留のレビューにするので、
/// 値はこの列挙で固定する。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum ReviewEvent {
    #[serde(rename = "APPROVED")]
    Approved,
    #[serde(rename = "REQUEST_CHANGES")]
    RequestChanges,
    #[serde(rename = "COMMENT")]
    Comment,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NewPullReview {
    pub event: ReviewEvent,
    pub body: String,
    /// レビューを付けるコミット。省くと Forgejo は PR の最新のコミットに付けるので、
    /// 判定した版を承認したいなら必ず渡す。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub commit_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct FileContents {
    /// `file` / `symlink` / `submodule`。ディレクトリのパスは配列が返るので
    /// [`crate::ForgejoError::Decode`] になる。
    #[serde(rename = "type")]
    pub kind: String,
    /// `base64`。ファイル以外では `null`。
    #[serde(default)]
    pub encoding: Option<String>,
    #[serde(default)]
    pub content: Option<String>,
    pub size: i64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn pull_review_body_reads_present_missing_and_null() {
        let base = json!({"id": 1, "state": "REQUEST_CHANGES", "user": null});
        let read = |body: Option<serde_json::Value>| {
            let mut v = base.clone();
            if let Some(b) = body {
                v["body"] = b;
            }
            serde_json::from_value::<PullReview>(v).unwrap().body
        };
        assert_eq!(read(Some(json!("直して"))), "直して");
        assert_eq!(read(None), "");
        assert_eq!(read(Some(json!(null))), "");
    }
}
