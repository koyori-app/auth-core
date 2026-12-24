//! GitLab の REST API（v4）の型。値は GitLab が返すまま持ち、知らない項目は無視する。

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::webhook::SigningToken;

/// 一覧の 1 ページ。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page<T> {
    pub items: Vec<T>,
    /// 次のページの番号。`x-next-page` があればその値（空なら最後のページ）、
    /// 無ければ `Link` に `rel="next"` があるとき今のページ + 1。どちらも無ければ `None`。
    pub next_page: Option<u32>,
}

/// `GET /metadata` の応答。
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Metadata {
    /// `19.6.2-ee` のような版の文字列。
    pub version: String,
    #[serde(default)]
    pub revision: String,
    /// Enterprise Edition で動いているか。
    #[serde(default)]
    pub enterprise: bool,
    /// ライセンスのプラン（`free` など）。GitLab 19.6 で入った項目で、それより前の版は返さない。
    #[serde(default)]
    pub plan: Option<String>,
}

impl Metadata {
    /// `version` の先頭の `major.minor.patch` を数で返す。読めなければ `None`。
    ///
    /// `19.6.2-ee` → `(19, 6, 2)`。`-ee` などの後ろは見ない。
    pub fn version_triple(&self) -> Option<(u32, u32, u32)> {
        let core = self.version.split(['-', '+']).next()?;
        let mut parts = core.split('.');
        let major = parts.next()?.parse().ok()?;
        let minor = parts.next()?.parse().ok()?;
        let patch = parts.next()?.parse().ok()?;
        if parts.next().is_some() {
            return None;
        }
        Some((major, minor, patch))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct User {
    pub id: i64,
    pub username: String,
    #[serde(default)]
    pub name: String,
}

/// プロジェクトでの役の数値（`access_level`）。
///
/// GitLab の文書が挙げる値のうち、連携で比べに使うものだけを置く。
#[derive(Debug, Clone, Copy)]
pub struct AccessLevel;

impl AccessLevel {
    pub const GUEST: i64 = 10;
    pub const REPORTER: i64 = 20;
    pub const DEVELOPER: i64 = 30;
    pub const MAINTAINER: i64 = 40;
    pub const OWNER: i64 = 50;
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Project {
    pub id: i64,
    pub name: String,
    pub path: String,
    /// 入れ子の group を含む全体のパス（`group/sub/project`）。
    pub path_with_namespace: String,
    pub web_url: String,
    #[serde(default)]
    pub default_branch: Option<String>,
    /// 認証した利用者の役。匿名の要求や一部の一覧では返らない。
    #[serde(default)]
    pub permissions: Option<ProjectPermissions>,
}

impl Project {
    /// 認証した利用者の役のうち大きい方（プロジェクトの member と group の member）。
    /// `permissions` が無ければ `None`。
    pub fn access_level(&self) -> Option<i64> {
        let p = self.permissions.as_ref()?;
        let levels = [&p.project_access, &p.group_access];
        levels
            .iter()
            .filter_map(|a| a.map(|a| a.access_level))
            .max()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub struct ProjectPermissions {
    #[serde(default)]
    pub project_access: Option<MemberAccess>,
    #[serde(default)]
    pub group_access: Option<MemberAccess>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub struct MemberAccess {
    pub access_level: i64,
}

/// 作る Webhook で受け取る事象。ここに無い事象（タグ・機密の Issue と note・
/// pipeline など）は常に `false` で登録する。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HookEvents {
    pub push: bool,
    pub merge_requests: bool,
    pub note: bool,
    pub issues: bool,
}

/// 作る Webhook。`enable_ssl_verification: true` と、[`HookEvents`] に無い事象の `false`
/// はクライアントが入れる。旧い秘密の字（`token`）は送らず、署名の token だけを渡す。
#[derive(Clone)]
pub struct NewHook {
    pub url: String,
    pub signing_token: SigningToken,
    pub events: HookEvents,
}

// 署名の token を出さない。
impl std::fmt::Debug for NewHook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewHook")
            .field("url", &self.url)
            .field("signing_token", &self.signing_token)
            .field("events", &self.events)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Hook {
    pub id: i64,
    pub url: String,
    /// 署名の token が登録されているか。GitLab 19.0 で入った項目。
    /// 署名の token そのものは応答に返らない。
    #[serde(default)]
    pub signing_token_present: Option<bool>,
    #[serde(default)]
    pub enable_ssl_verification: bool,
    #[serde(default)]
    pub push_events: bool,
    #[serde(default)]
    pub merge_requests_events: bool,
    #[serde(default)]
    pub note_events: bool,
    #[serde(default)]
    pub issues_events: bool,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct MergeRequest {
    /// インスタンス全体での番号。API の口には使わない。
    pub id: i64,
    /// プロジェクトの中の番号（画面の `!123`）。API の口はこちらを取る。
    pub iid: i64,
    pub project_id: i64,
    /// source ブランチのあるプロジェクト。フォークが削除されていると `None`。
    #[serde(default)]
    pub source_project_id: Option<i64>,
    /// 応答に欄が無ければ `None`。source も `None` のとき、同じプロジェクトとみなさないこと。
    #[serde(default)]
    pub target_project_id: Option<i64>,
    pub title: String,
    #[serde(default)]
    pub description: Option<String>,
    /// `opened` / `closed` / `locked` / `merged`
    pub state: String,
    #[serde(default)]
    pub draft: bool,
    /// head のコミット。
    #[serde(default)]
    pub sha: Option<String>,
    pub source_branch: String,
    pub target_branch: String,
    pub web_url: String,
    pub author: User,
    pub updated_at: DateTime<Utc>,
    #[serde(default)]
    pub merged_at: Option<DateTime<Utc>>,
}

/// コミット。メールアドレスは持たない（応答にはある）。
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Commit {
    /// 省略しない SHA。SHA-1 のリポジトリで 40 桁、SHA-256 で 64 桁。
    pub id: String,
    /// 題と本文。
    pub message: String,
    /// git の author の名前。GitLab の利用者名ではない（応答に利用者は無い）。
    pub author_name: String,
    pub authored_date: DateTime<Utc>,
    pub committed_date: DateTime<Utc>,
    pub web_url: String,
}

/// [`GitlabClient::compare`] の結果。差分（`diffs`）は持たない。
///
/// [`GitlabClient::compare`]: crate::GitlabClient::compare
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Comparison {
    /// 古い順。`max_commits` を超えたときは新しい方の `max_commits` 件。
    pub commits: Vec<Commit>,
    /// `max_commits` で切る前の件数。`commits` より多ければ、古い方が欠けている。
    pub total_commits: i64,
    /// GitLab が差分の一覧を上限か時間切れで打ち切った。`commits` は欠けない。
    pub compare_timeout: bool,
    /// `from` と `to` が同じコミットを指す（`commits` は空）。
    pub compare_same_ref: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Note {
    pub id: i64,
    pub body: String,
    pub author: User,
    /// GitLab が自ら付けた note（状態の変化の記録など）。
    #[serde(default)]
    pub system: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// MR の reviewer と、その人の review の状態（`GET .../merge_requests/:iid/reviewers`）。
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct MergeRequestReviewer {
    pub user: User,
    /// `unreviewed` / `reviewed` / `requested_changes` / `approved` など。GitLab の値のまま持つ。
    pub state: String,
}

/// 下書きの一括公開（`bulk_publish`）で設定する、呼んだ利用者の review の状態。
///
/// GitLab の文書の値は `requested_changes` と `reviewed` の二つ。承認（`approved`）は無い。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReviewerState {
    RequestedChanges,
    Reviewed,
}

impl ReviewerState {
    /// API に送る値。
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RequestedChanges => "requested_changes",
            Self::Reviewed => "reviewed",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Issue {
    pub id: i64,
    pub iid: i64,
    pub project_id: i64,
    pub title: String,
    #[serde(default)]
    pub description: Option<String>,
    /// `opened` / `closed`
    pub state: String,
    #[serde(default)]
    pub labels: Vec<String>,
    /// 閲覧を絞った Issue。同期するかは使う側が決める。
    #[serde(default)]
    pub confidential: bool,
    /// `issue` / `incident` / `test_case` / `task` など。
    #[serde(default)]
    pub issue_type: Option<String>,
    pub web_url: String,
    pub updated_at: DateTime<Utc>,
}

/// `PUT /projects/:id/issues/:issue_iid` で変える項目。`None` の項目は送らない。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct EditIssue {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// `close` / `reopen`
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state_event: Option<String>,
    /// カンマ区切りのラベル名（全体を置き換える）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub labels: Option<String>,
}
