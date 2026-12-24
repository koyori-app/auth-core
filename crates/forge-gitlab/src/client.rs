use reqwest::header::{ACCEPT, AUTHORIZATION, HeaderMap, LINK, RETRY_AFTER, USER_AGENT};
use reqwest::{Method, RequestBuilder, Response};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::error::GitlabError;
use crate::types::*;

/// 成功でない応答から読む本文の上限（バイト）。
const ERROR_BODY_LIMIT: usize = 512;

const PRIVATE_TOKEN: &str = "PRIVATE-TOKEN";

/// API の資格情報。種別で送るヘッダーが変わる。
#[derive(Clone)]
pub enum GitlabAuth {
    /// OAuth 2.0 のアクセストークン。`Authorization: Bearer {token}`。
    OAuth(String),
    /// personal・project・group のアクセストークン。`PRIVATE-TOKEN: {token}`
    /// （GitLab の文書が勧めるヘッダー）。
    AccessToken(String),
}

// トークンを出さない。
impl std::fmt::Debug for GitlabAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let kind = match self {
            Self::OAuth(_) => "OAuth",
            Self::AccessToken(_) => "AccessToken",
        };
        f.debug_tuple(kind).field(&"<redacted>").finish()
    }
}

/// API の口でプロジェクトを指す値。
///
/// GitLab の口は数値の ID か、URL-encode した全体のパスを取る。入れ子の group の
/// パス（`group/sub/project`）は `/` も含めて 1 つのパスの区切りとして encode する
/// （`group%2Fsub%2Fproject`）。改名に強いので、分かっていれば ID を使うこと。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProjectRef {
    Id(i64),
    /// `path_with_namespace`（`group/sub/project`）。
    Path(String),
}

impl ProjectRef {
    fn segment(&self) -> Result<String, GitlabError> {
        match self {
            Self::Id(id) => Ok(id.to_string()),
            Self::Path(path) => encode_path_param(path),
        }
    }
}

/// `/` を含むパス（プロジェクトの全体のパス・ファイルのパス）を 1 つのパスの区切りとして
/// percent-encode する。空・空の区切り・`.`・`..` は送らない。
fn encode_path_param(path: &str) -> Result<String, GitlabError> {
    if path.is_empty()
        || path
            .split('/')
            .any(|s| s.is_empty() || s == "." || s == "..")
    {
        return Err(GitlabError::InvalidPath);
    }
    Ok(urlencoding::encode(path).into_owned())
}

/// GitLab の REST API（v4）のクライアント。状態を持たず、1 メソッドが 1 回の API 呼び出しになる。
///
/// `base_url` は検証しない。使う側は検証済みの URL（許可したインスタンス）だけを渡すこと。
/// パスを持てる（`https://example.org/gitlab`）。API は `{base_url}/api/v4` の下に送る。
#[derive(Clone)]
pub struct GitlabClient {
    http: reqwest::Client,
    base_url: String,
    auth: GitlabAuth,
    user_agent: Option<String>,
}

impl std::fmt::Debug for GitlabClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GitlabClient")
            .field("base_url", &self.base_url)
            .field("auth", &self.auth)
            .field("user_agent", &self.user_agent)
            .finish()
    }
}

/// 応答のヘッダーから次のページの番号を決める。
///
/// `x-next-page` があればその値（空なら最後のページ）。無ければ `Link` に `rel="next"` が
/// あるとき `page + 1`。どちらも無ければ `None`。`Link` の URL は辿らない。
fn next_page(headers: &HeaderMap, page: u32) -> Option<u32> {
    if let Some(value) = headers.get("x-next-page") {
        let value = value.to_str().ok()?.trim();
        if value.is_empty() {
            return None;
        }
        return value.parse().ok().filter(|&next| next > page);
    }
    let has_next = headers
        .get_all(LINK)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|part| part.split(';').skip(1).any(|p| p.trim() == r#"rel="next""#));
    if has_next { page.checked_add(1) } else { None }
}

/// `Retry-After` の整数の秒。日付の形や不正な値は `None`。
fn retry_after(headers: &HeaderMap) -> Option<u64> {
    headers.get(RETRY_AFTER)?.to_str().ok()?.trim().parse().ok()
}

/// 成功でない応答の本文を最大 [`ERROR_BODY_LIMIT`] バイト読んで `Status` にする。
/// 読み取りの失敗は読めた分で打ち切る（`Transport` にしない）。
async fn status_error(mut resp: Response) -> GitlabError {
    let status = resp.status().as_u16();
    let retry_after = retry_after(resp.headers());
    let mut buf = Vec::new();
    while buf.len() < ERROR_BODY_LIMIT {
        match resp.chunk().await {
            Ok(Some(chunk)) => buf.extend_from_slice(&chunk),
            Ok(None) | Err(_) => break,
        }
    }
    let lossy = String::from_utf8_lossy(&buf);
    let body = lossy[..lossy.floor_char_boundary(ERROR_BODY_LIMIT)].to_string();
    GitlabError::Status {
        status,
        body,
        retry_after,
    }
}

/// 要求を送り、成功なら本文を受け取り切って返す。
async fn send(req: RequestBuilder) -> Result<(HeaderMap, Vec<u8>), GitlabError> {
    let resp = req.send().await.map_err(GitlabError::Transport)?;
    if !resp.status().is_success() {
        return Err(status_error(resp).await);
    }
    let headers = resp.headers().clone();
    let body = resp.bytes().await.map_err(GitlabError::Transport)?;
    Ok((headers, body.to_vec()))
}

/// [`send`] と同じだが、本文は最大 `limit` バイトまでしか受け取らない。
async fn send_limited(req: RequestBuilder, limit: usize) -> Result<Vec<u8>, GitlabError> {
    let mut resp = req.send().await.map_err(GitlabError::Transport)?;
    if !resp.status().is_success() {
        return Err(status_error(resp).await);
    }
    if resp.content_length().is_some_and(|n| n > limit as u64) {
        return Err(GitlabError::TooLarge { limit });
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(GitlabError::Transport)? {
        if body.len() + chunk.len() > limit {
            return Err(GitlabError::TooLarge { limit });
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn decode<T: DeserializeOwned>(body: &[u8]) -> Result<T, GitlabError> {
    serde_json::from_slice(body).map_err(GitlabError::Decode)
}

/// `GET /projects/:id/repository/compare` の応答のうち使う項目。
#[derive(Deserialize)]
struct CompareResponse {
    commits: Vec<Commit>,
    #[serde(default)]
    compare_timeout: bool,
    #[serde(default)]
    compare_same_ref: bool,
}

impl GitlabClient {
    pub fn new(http: reqwest::Client, base_url: impl Into<String>, auth: GitlabAuth) -> Self {
        Self {
            http,
            base_url: base_url.into().trim_end_matches('/').to_string(),
            auth,
            user_agent: None,
        }
    }

    pub fn with_user_agent(mut self, user_agent: impl Into<String>) -> Self {
        self.user_agent = Some(user_agent.into());
        self
    }

    /// `path` は `/api/v4` からの相対で、percent-encode 済みであること。
    fn request(&self, method: Method, path: &str) -> Result<RequestBuilder, GitlabError> {
        // `.` / `..` は URL の正規化で畳まれ、別の API に届く。パスの引数は
        // `encode_path_param` が `/` も符号化するので、ここに残るのは固定の区切りだけ。
        if path.split('/').any(|s| s == "." || s == "..") {
            return Err(GitlabError::InvalidPath);
        }
        // Url::join はベースのパス（/gitlab など）を落とすので、文字列でつなぐ。
        let mut req = self
            .http
            .request(method, format!("{}/api/v4{path}", self.base_url))
            .header(ACCEPT, "application/json");
        req = match &self.auth {
            GitlabAuth::OAuth(token) => req.header(AUTHORIZATION, format!("Bearer {token}")),
            GitlabAuth::AccessToken(token) => req.header(PRIVATE_TOKEN, token),
        };
        if let Some(ua) = &self.user_agent {
            req = req.header(USER_AGENT, ua);
        }
        Ok(req)
    }

    async fn get<T: DeserializeOwned>(
        &self,
        path: &str,
        query: &[(&str, &str)],
    ) -> Result<T, GitlabError> {
        let (_, body) = send(self.request(Method::GET, path)?.query(query)).await?;
        decode(&body)
    }

    async fn get_page<T: DeserializeOwned>(
        &self,
        path: &str,
        page: u32,
        per_page: u32,
        query: &[(&str, &str)],
    ) -> Result<Page<T>, GitlabError> {
        let req = self
            .request(Method::GET, path)?
            .query(&[("page", page), ("per_page", per_page)])
            .query(query);
        let (headers, body) = send(req).await?;
        let items: Vec<T> = decode(&body)?;
        let next_page = next_page(&headers, page);
        Ok(Page { items, next_page })
    }

    async fn send_json<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: &impl Serialize,
    ) -> Result<T, GitlabError> {
        let (_, body) = send(self.request(method, path)?.json(body)).await?;
        decode(&body)
    }

    /// 本文を読まずに捨てる（応答の形に依らない）。
    async fn send_discard(&self, method: Method, path: &str) -> Result<(), GitlabError> {
        send(self.request(method, path)?).await?;
        Ok(())
    }

    fn project_path(project: &ProjectRef) -> Result<String, GitlabError> {
        Ok(format!("/projects/{}", project.segment()?))
    }

    /// `GET /metadata`
    pub async fn metadata(&self) -> Result<Metadata, GitlabError> {
        self.get("/metadata", &[]).await
    }

    /// `GET /user`
    pub async fn current_user(&self) -> Result<User, GitlabError> {
        self.get("/user", &[]).await
    }

    /// `GET /projects/:id`
    pub async fn project(&self, project: &ProjectRef) -> Result<Project, GitlabError> {
        self.get(&Self::project_path(project)?, &[]).await
    }

    /// `GET /projects?membership=true&min_access_level={min_access_level}`
    ///
    /// 認証した利用者が member で、役が `min_access_level`（[`AccessLevel`]）以上のプロジェクト。
    pub async fn list_member_projects(
        &self,
        min_access_level: i64,
        page: u32,
        per_page: u32,
    ) -> Result<Page<Project>, GitlabError> {
        let level = min_access_level.to_string();
        let query = [("membership", "true"), ("min_access_level", level.as_str())];
        self.get_page("/projects", page, per_page, &query).await
    }

    /// `POST /projects/:id/hooks`
    ///
    /// 応答に署名の token は返らない。登録できたかは [`Hook::signing_token_present`] で見る。
    pub async fn create_hook(
        &self,
        project: &ProjectRef,
        hook: &NewHook,
    ) -> Result<Hook, GitlabError> {
        let e = hook.events;
        let body = json!({
            "url": hook.url,
            "signing_token": hook.signing_token.to_whsec(),
            "enable_ssl_verification": true,
            "push_events": e.push,
            "merge_requests_events": e.merge_requests,
            "note_events": e.note,
            "issues_events": e.issues,
            "confidential_issues_events": false,
            "confidential_note_events": false,
            "tag_push_events": false,
            "job_events": false,
            "pipeline_events": false,
            "wiki_page_events": false,
            "deployment_events": false,
            "releases_events": false,
        });
        let path = format!("{}/hooks", Self::project_path(project)?);
        self.send_json(Method::POST, &path, &body).await
    }

    /// `DELETE /projects/:id/hooks/:hook_id`。`404` も [`GitlabError::Status`] で返す。
    pub async fn delete_hook(&self, project: &ProjectRef, hook_id: i64) -> Result<(), GitlabError> {
        let path = format!("{}/hooks/{hook_id}", Self::project_path(project)?);
        self.send_discard(Method::DELETE, &path).await
    }

    /// `GET /projects/:id/merge_requests/:merge_request_iid`
    pub async fn merge_request(
        &self,
        project: &ProjectRef,
        iid: i64,
    ) -> Result<MergeRequest, GitlabError> {
        let path = format!("{}/merge_requests/{iid}", Self::project_path(project)?);
        self.get(&path, &[]).await
    }

    /// `GET /projects/:id/merge_requests/:merge_request_iid/commits`
    ///
    /// 並びは新しい順（[`GitlabClient::compare`] と逆）。並びは文書に無く、向きを選ぶ引数も
    /// 無い。GitLab の実装が、古い順の比較の結果を逆にして保存し、その順で返す。
    ///
    /// GitLab は `per_page` を 100 で頭打ちにする。続きがあるかは件数でなく
    /// [`Page::next_page`] で見る。
    pub async fn list_merge_request_commits(
        &self,
        project: &ProjectRef,
        iid: i64,
        page: u32,
        per_page: u32,
    ) -> Result<Page<Commit>, GitlabError> {
        let path = format!(
            "{}/merge_requests/{iid}/commits",
            Self::project_path(project)?
        );
        self.get_page(&path, page, per_page, &[]).await
    }

    /// `GET /projects/:id/repository/compare?from={from}&to={to}&straight={straight}`
    ///
    /// `to` から辿れて `from` から辿れないコミットを古い順に返す（並びは文書に無く、
    /// GitLab の実装による）。`straight` は差分の取り方（`true` で `from..to`、`false` で
    /// merge base からの `from...to`）で、実装ではコミットの一覧は変わらない。
    /// `from` か `to` が無ければ `404`（[`GitlabError::Status`]）。
    ///
    /// GitLab はページに分けず、コミットを全件返す。`compare_timeout` が `true` でも欠けるのは
    /// 差分だけ（文書に明記がある）。そのため、こちらで 2 つの上限を置く。
    ///
    /// - `max_commits`: 超えたら新しい方を残して切る。切ったことは
    ///   [`Comparison::total_commits`] で分かる。
    /// - `max_bytes`: 応答の本文の上限。超えたら [`GitlabError::TooLarge`] で、コミットは
    ///   1 件も返さない。本文は省けない差分を含むので、コミットが少なくても超えうる。
    pub async fn compare(
        &self,
        project: &ProjectRef,
        from: &str,
        to: &str,
        straight: bool,
        max_commits: usize,
        max_bytes: usize,
    ) -> Result<Comparison, GitlabError> {
        let path = format!("{}/repository/compare", Self::project_path(project)?);
        let straight = if straight { "true" } else { "false" };
        let req = self.request(Method::GET, &path)?.query(&[
            ("from", from),
            ("to", to),
            ("straight", straight),
        ]);
        let mut resp: CompareResponse = decode(&send_limited(req, max_bytes).await?)?;
        let total = resp.commits.len();
        resp.commits.drain(..total.saturating_sub(max_commits));
        Ok(Comparison {
            commits: resp.commits,
            total_commits: total as i64,
            compare_timeout: resp.compare_timeout,
            compare_same_ref: resp.compare_same_ref,
        })
    }

    /// `GET /projects/:id/merge_requests/:merge_request_iid/notes?sort=asc&order_by=created_at`
    ///
    /// GitLab が自ら付けた note（[`Note::system`]）も含む。
    pub async fn list_merge_request_notes(
        &self,
        project: &ProjectRef,
        iid: i64,
        page: u32,
        per_page: u32,
    ) -> Result<Page<Note>, GitlabError> {
        let path = format!(
            "{}/merge_requests/{iid}/notes",
            Self::project_path(project)?
        );
        let query = [("sort", "asc"), ("order_by", "created_at")];
        self.get_page(&path, page, per_page, &query).await
    }

    /// `POST /projects/:id/merge_requests/:merge_request_iid/notes`
    pub async fn create_merge_request_note(
        &self,
        project: &ProjectRef,
        iid: i64,
        body: &str,
    ) -> Result<Note, GitlabError> {
        let path = format!(
            "{}/merge_requests/{iid}/notes",
            Self::project_path(project)?
        );
        self.send_json(Method::POST, &path, &json!({ "body": body }))
            .await
    }

    /// `PUT /projects/:id/merge_requests/:merge_request_iid/notes/:note_id`
    pub async fn edit_merge_request_note(
        &self,
        project: &ProjectRef,
        iid: i64,
        note_id: i64,
        body: &str,
    ) -> Result<Note, GitlabError> {
        let path = format!(
            "{}/merge_requests/{iid}/notes/{note_id}",
            Self::project_path(project)?
        );
        self.send_json(Method::PUT, &path, &json!({ "body": body }))
            .await
    }

    /// `POST /projects/:id/merge_requests/:merge_request_iid/approve`
    ///
    /// `sha` を渡すと、MR の head と違うか diff が変わっていれば GitLab は `409` を返す
    /// （[`GitlabError::Status`]）。既に承認済みのときに何が返るかは文書に無く、
    /// 実機で確かめていない。
    pub async fn approve(
        &self,
        project: &ProjectRef,
        iid: i64,
        sha: Option<&str>,
    ) -> Result<(), GitlabError> {
        let path = format!(
            "{}/merge_requests/{iid}/approve",
            Self::project_path(project)?
        );
        let body = match sha {
            Some(sha) => json!({ "sha": sha }),
            None => json!({}),
        };
        send(self.request(Method::POST, &path)?.json(&body)).await?;
        Ok(())
    }

    /// `POST /projects/:id/merge_requests/:merge_request_iid/unapprove`
    pub async fn unapprove(&self, project: &ProjectRef, iid: i64) -> Result<(), GitlabError> {
        let path = format!(
            "{}/merge_requests/{iid}/unapprove",
            Self::project_path(project)?
        );
        self.send_discard(Method::POST, &path).await
    }

    /// `GET /projects/:id/merge_requests/:merge_request_iid/reviewers`
    ///
    /// MR の reviewer と、それぞれの review の状態。reviewer が居なければ空。
    /// GitLab はページに分けて返す（既定は 20 件）ので、続きは [`Page::next_page`] で読む。
    pub async fn list_merge_request_reviewers(
        &self,
        project: &ProjectRef,
        iid: i64,
        page: u32,
        per_page: u32,
    ) -> Result<Page<MergeRequestReviewer>, GitlabError> {
        let path = format!(
            "{}/merge_requests/{iid}/reviewers",
            Self::project_path(project)?
        );
        self.get_page(&path, page, per_page, &[]).await
    }

    /// `POST /projects/:id/merge_requests/:merge_request_iid/draft_notes/bulk_publish`
    ///
    /// 呼んだ利用者の下書きを全て公開し、`reviewer_state` があれば review の状態を変える。
    /// 下書きが 0 件でも `204` で、状態だけが変わる。応答に本文は無い。
    ///
    /// `reviewer_state` は、文書では 19.7 で入った `ids` と別の欄で、入った版を文書は書かない。
    /// v19.1.0-ee の `lib/api/draft_notes.rb` の `bulk_publish` は `id` と `merge_request_iid` しか
    /// 宣言せず、古い版では黙って無視される見込みなので、効いたかは
    /// [`list_merge_request_reviewers`](Self::list_merge_request_reviewers) で読み直すこと。
    /// 「変更要求できぬ時は `reviewed` になる」と文書にある（19.6 から変更の要求には承認の権限が要る）。
    pub async fn bulk_publish_draft_notes(
        &self,
        project: &ProjectRef,
        iid: i64,
        reviewer_state: Option<ReviewerState>,
    ) -> Result<(), GitlabError> {
        let path = format!(
            "{}/merge_requests/{iid}/draft_notes/bulk_publish",
            Self::project_path(project)?
        );
        let body = match reviewer_state {
            Some(state) => json!({ "reviewer_state": state.as_str() }),
            None => json!({}),
        };
        send(self.request(Method::POST, &path)?.json(&body)).await?;
        Ok(())
    }

    /// `GET /projects/:id/issues`
    ///
    /// 状態を絞らず全て返す。機密の Issue（[`Issue::confidential`]）を除くかは使う側が決める。
    pub async fn list_issues(
        &self,
        project: &ProjectRef,
        page: u32,
        per_page: u32,
    ) -> Result<Page<Issue>, GitlabError> {
        let path = format!("{}/issues", Self::project_path(project)?);
        let query = [("order_by", "created_at"), ("sort", "asc")];
        self.get_page(&path, page, per_page, &query).await
    }

    /// `GET /projects/:id/issues/:issue_iid`
    pub async fn issue(&self, project: &ProjectRef, iid: i64) -> Result<Issue, GitlabError> {
        let path = format!("{}/issues/{iid}", Self::project_path(project)?);
        self.get(&path, &[]).await
    }

    /// `PUT /projects/:id/issues/:issue_iid`
    pub async fn edit_issue(
        &self,
        project: &ProjectRef,
        iid: i64,
        edit: &EditIssue,
    ) -> Result<Issue, GitlabError> {
        let path = format!("{}/issues/{iid}", Self::project_path(project)?);
        self.send_json(Method::PUT, &path, edit).await
    }

    /// `GET /projects/:id/repository/files/:file_path/raw?ref={git_ref}` の本文を、
    /// 最大 `max_bytes` バイトまで受け取る。
    ///
    /// `file_path` は `/` も含めて 1 つの区切りとして encode する（`a/b.rs` → `a%2Fb.rs`）。
    /// `Content-Length` が `max_bytes` を超えていれば本文を読まずに、無ければ読んだ累計が
    /// 超えた時点で、[`GitlabError::TooLarge`] を返す。
    pub async fn file_raw_limited(
        &self,
        project: &ProjectRef,
        file_path: &str,
        git_ref: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, GitlabError> {
        let path = format!(
            "{}/repository/files/{}/raw",
            Self::project_path(project)?,
            encode_path_param(file_path)?
        );
        let req = self.request(Method::GET, &path)?.query(&[("ref", git_ref)]);
        send_limited(req, max_bytes).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::webhook::SigningToken;
    use serde_json::Value;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use wiremock::matchers::{body_json, header, method, path, query_param};
    use wiremock::{Mock, MockBuilder, MockServer, ResponseTemplate};

    const TOKEN: &str = "secret-token";
    const DATE: &str = "2026-12-01T10:00:00+09:00";

    fn nested() -> ProjectRef {
        ProjectRef::Path("group/sub/app".into())
    }

    fn client(base: impl Into<String>) -> GitlabClient {
        GitlabClient::new(
            reqwest::Client::new(),
            base,
            GitlabAuth::AccessToken(TOKEN.into()),
        )
    }

    /// 要求のメソッド・パス・資格を照合するモック。
    fn mock(m: &str, p: &str) -> MockBuilder {
        Mock::given(method(m))
            .and(path(p))
            .and(header("private-token", TOKEN))
            .and(header("accept", "application/json"))
    }

    fn ok(body: Value) -> ResponseTemplate {
        ResponseTemplate::new(200).set_body_json(body)
    }

    fn user() -> Value {
        json!({"id": 1, "username": "u", "name": "U"})
    }

    fn project_json(id: usize) -> Value {
        json!({
            "id": id, "name": "app", "path": "app",
            "path_with_namespace": "group/sub/app",
            "web_url": "https://gitlab.example.com/group/sub/app",
            "default_branch": "main",
            "permissions": {
                "project_access": {"access_level": 30, "notification_level": 3},
                "group_access": {"access_level": 40, "notification_level": 3},
            },
        })
    }

    fn hook_json(id: usize) -> Value {
        json!({
            "id": id, "url": "https://task.example.com/hook", "signing_token_present": true,
            "enable_ssl_verification": true, "push_events": true,
            "merge_requests_events": true, "note_events": true, "issues_events": false,
            "created_at": DATE,
        })
    }

    fn mr_json() -> Value {
        json!({
            "id": 99, "iid": 3, "project_id": 15, "title": "t", "description": null,
            "source_project_id": 16, "target_project_id": 15,
            "state": "opened", "draft": true, "sha": "abc",
            "source_branch": "feat/a", "target_branch": "main",
            "web_url": "https://gitlab.example.com/group/sub/app/-/merge_requests/3",
            "author": user(), "updated_at": DATE, "merged_at": null,
        })
    }

    fn note_json(id: usize) -> Value {
        json!({
            "id": id, "body": "b", "author": user(), "system": id.is_multiple_of(2),
            "created_at": DATE, "updated_at": DATE,
        })
    }

    fn issue_json(iid: usize) -> Value {
        json!({
            "id": 300 + iid, "iid": iid, "project_id": 15, "title": "t", "description": "d",
            "state": "opened", "labels": ["bug", "scope::a"], "confidential": false,
            "issue_type": "issue",
            "web_url": "https://gitlab.example.com/group/sub/app/-/issues/4",
            "updated_at": DATE,
        })
    }

    fn items(n: usize, f: impl Fn(usize) -> Value) -> Value {
        Value::Array((0..n).map(f).collect())
    }

    #[tokio::test]
    async fn auth_kinds_use_their_own_header() {
        let server = MockServer::start().await;
        Mock::given(path("/api/v4/user"))
            .and(header("authorization", "Bearer t"))
            .respond_with(ok(user()))
            .with_priority(1)
            .mount(&server)
            .await;
        Mock::given(path("/api/v4/user"))
            .and(header("private-token", "p"))
            .respond_with(ok(user()))
            .with_priority(1)
            .mount(&server)
            .await;
        Mock::given(path("/api/v4/user"))
            .respond_with(ResponseTemplate::new(401))
            .mount(&server)
            .await;
        let with = |auth| GitlabClient::new(reqwest::Client::new(), server.uri(), auth);
        assert!(
            with(GitlabAuth::OAuth("t".into()))
                .current_user()
                .await
                .is_ok()
        );
        assert!(
            with(GitlabAuth::AccessToken("p".into()))
                .current_user()
                .await
                .is_ok()
        );
        // 逆の方式は受け付けられない。
        let err = with(GitlabAuth::OAuth("p".into()))
            .current_user()
            .await
            .unwrap_err();
        assert_eq!(err.status(), Some(401));
        let err = with(GitlabAuth::AccessToken("t".into()))
            .current_user()
            .await
            .unwrap_err();
        assert_eq!(err.status(), Some(401));
    }

    #[test]
    fn debug_hides_tokens() {
        let c = client("https://gitlab.example.com").with_user_agent("ua");
        let oauth = GitlabAuth::OAuth(TOKEN.into());
        let signing = SigningToken::from_key([3u8; 32]);
        let whsec = signing.to_whsec();
        let hook = NewHook {
            url: "u".into(),
            signing_token: signing,
            events: HookEvents::default(),
        };
        for s in [format!("{c:?}"), format!("{oauth:?}"), format!("{hook:?}")] {
            assert!(!s.contains(TOKEN), "{s}");
            assert!(!s.contains(&whsec), "{s}");
            assert!(s.contains("<redacted>"), "{s}");
        }
    }

    #[tokio::test]
    async fn base_url_keeps_its_subpath() {
        let server = MockServer::start().await;
        mock("GET", "/gitlab/api/v4/metadata")
            .respond_with(ok(
                json!({"version": "19.6.2-ee", "enterprise": true, "plan": "free"}),
            ))
            .expect(2)
            .mount(&server)
            .await;
        mock("GET", "/api/v4/metadata")
            .respond_with(ok(json!({"version": "19.1.0", "revision": "abc"})))
            .expect(1)
            .mount(&server)
            .await;
        for base in [
            format!("{}/gitlab", server.uri()),
            format!("{}/gitlab/", server.uri()),
        ] {
            let m = client(base).metadata().await.unwrap();
            assert_eq!(m.version_triple(), Some((19, 6, 2)));
            assert!(m.enterprise);
            assert_eq!(m.plan.as_deref(), Some("free"));
        }
        // 19.6 より前の版は plan を返さない。
        let m = client(server.uri()).metadata().await.unwrap();
        assert_eq!(
            (m.version_triple(), m.plan, m.enterprise),
            (Some((19, 1, 0)), None, false)
        );
    }

    #[test]
    fn version_triple_reads_only_the_numeric_core() {
        let m = |v: &str| Metadata {
            version: v.into(),
            revision: String::new(),
            enterprise: false,
            plan: None,
        };
        assert_eq!(m("19.6.2-ee").version_triple(), Some((19, 6, 2)));
        assert_eq!(m("19.10.0").version_triple(), Some((19, 10, 0)));
        assert_eq!(m("19.1.0-pre+abc").version_triple(), Some((19, 1, 0)));
        for bad in ["", "19", "19.6", "19.6.x", "19.6.2.1", "v19.6.2"] {
            assert_eq!(m(bad).version_triple(), None, "{bad}");
        }
    }

    #[tokio::test]
    async fn sends_user_agent_when_set() {
        let server = MockServer::start().await;
        mock("GET", "/api/v4/user")
            .and(header("user-agent", "task/1"))
            .respond_with(ok(user()))
            .expect(1)
            .mount(&server)
            .await;
        client(server.uri())
            .with_user_agent("task/1")
            .current_user()
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn nested_namespace_and_file_path_are_one_encoded_segment() {
        let server = MockServer::start().await;
        mock("GET", "/api/v4/projects/group%2Fsub%2Fapp")
            .respond_with(ok(project_json(15)))
            .expect(1)
            .mount(&server)
            .await;
        mock(
            "GET",
            "/api/v4/projects/group%2Fsub%2Fapp/repository/files/dir%2Fa%20b%23%25.md/raw",
        )
        .and(query_param("ref", "feat/x y"))
        .respond_with(ResponseTemplate::new(200).set_body_string("hello"))
        .expect(1)
        .mount(&server)
        .await;
        let c = client(server.uri());
        let p = c.project(&nested()).await.unwrap();
        assert_eq!(p.path_with_namespace, "group/sub/app");
        // project の役（30）と group の役（40）の大きい方。
        assert_eq!(p.access_level(), Some(AccessLevel::MAINTAINER));
        let raw = c
            .file_raw_limited(&nested(), "dir/a b#%.md", "feat/x y", 100)
            .await
            .unwrap();
        assert_eq!(raw, b"hello");
    }

    #[tokio::test]
    async fn invalid_paths_are_rejected_before_sending() {
        let server = MockServer::start().await;
        mock(
            "GET",
            "/api/v4/projects/15/repository/files/a%2F.b%2Fc..d/raw",
        )
        .respond_with(ResponseTemplate::new(200).set_body_string(""))
        .expect(1)
        .mount(&server)
        .await;
        let c = client(server.uri());
        for p in ["", "../x", "a/./b", "a//b", "/a", "a/", ".."] {
            let err = c
                .file_raw_limited(&ProjectRef::Id(15), p, "main", 10)
                .await
                .unwrap_err();
            assert!(matches!(err, GitlabError::InvalidPath), "{p:?}: {err:?}");
            let err = c.project(&ProjectRef::Path(p.into())).await.unwrap_err();
            assert!(matches!(err, GitlabError::InvalidPath), "{p:?}: {err:?}");
        }
        // 対照: 区切りの一部の `.` は通る。
        c.file_raw_limited(&ProjectRef::Id(15), "a/.b/c..d", "main", 10)
            .await
            .unwrap();
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn every_method_sends_the_documented_request() {
        let server = MockServer::start().await;
        let c = client(server.uri());
        let p = ProjectRef::Id(15);
        let mounts = [
            mock("GET", "/api/v4/projects")
                .and(query_param("membership", "true"))
                .and(query_param("min_access_level", "40"))
                .and(query_param("page", "1"))
                .and(query_param("per_page", "20"))
                .respond_with(ok(items(2, project_json))),
            mock("DELETE", "/api/v4/projects/15/hooks/9").respond_with(ResponseTemplate::new(204)),
            mock("GET", "/api/v4/projects/15/merge_requests/3").respond_with(ok(mr_json())),
            mock("GET", "/api/v4/projects/15/merge_requests/3/notes")
                .and(query_param("sort", "asc"))
                .and(query_param("order_by", "created_at"))
                .and(query_param("page", "2"))
                .and(query_param("per_page", "50"))
                .respond_with(ok(items(2, note_json))),
            mock("POST", "/api/v4/projects/15/merge_requests/3/notes")
                .and(body_json(json!({"body": "hello"})))
                .respond_with(ResponseTemplate::new(201).set_body_json(note_json(5))),
            mock("PUT", "/api/v4/projects/15/merge_requests/3/notes/5")
                .and(body_json(json!({"body": "edited"})))
                .respond_with(ok(note_json(5))),
            mock("POST", "/api/v4/projects/15/merge_requests/3/unapprove")
                .respond_with(ResponseTemplate::new(201).set_body_json(json!({}))),
            mock("GET", "/api/v4/projects/15/issues")
                .and(query_param("order_by", "created_at"))
                .and(query_param("sort", "asc"))
                .and(query_param("page", "1"))
                .and(query_param("per_page", "10"))
                .respond_with(ok(items(2, issue_json))),
            mock("GET", "/api/v4/projects/15/issues/4").respond_with(ok(issue_json(4))),
            mock("PUT", "/api/v4/projects/15/issues/4")
                .and(body_json(json!({"state_event": "close"})))
                .respond_with(ok(issue_json(4))),
        ];
        for m in mounts {
            m.expect(1).mount(&server).await;
        }

        let projects = c
            .list_member_projects(AccessLevel::MAINTAINER, 1, 20)
            .await
            .unwrap();
        assert_eq!(projects.items.len(), 2);
        c.delete_hook(&p, 9).await.unwrap();
        let mr = c.merge_request(&p, 3).await.unwrap();
        assert_eq!((mr.iid, mr.id, mr.draft), (3, 99, true));
        assert_eq!(mr.sha.as_deref(), Some("abc"));
        assert_eq!(mr.description, None);
        assert_eq!(
            (mr.source_project_id, mr.target_project_id),
            (Some(16), Some(15))
        );
        let notes = c.list_merge_request_notes(&p, 3, 2, 50).await.unwrap();
        assert_eq!(
            notes.items.iter().map(|n| n.system).collect::<Vec<_>>(),
            [true, false]
        );
        assert_eq!(
            c.create_merge_request_note(&p, 3, "hello")
                .await
                .unwrap()
                .id,
            5
        );
        c.edit_merge_request_note(&p, 3, 5, "edited").await.unwrap();
        c.unapprove(&p, 3).await.unwrap();
        assert_eq!(c.list_issues(&p, 1, 10).await.unwrap().items.len(), 2);
        let issue = c.issue(&p, 4).await.unwrap();
        assert_eq!((issue.iid, issue.id), (4, 304));
        assert_eq!(issue.labels, ["bug", "scope::a"]);
        assert_eq!(issue.issue_type.as_deref(), Some("issue"));
        let edit = EditIssue {
            state_event: Some("close".into()),
            ..Default::default()
        };
        c.edit_issue(&p, 4, &edit).await.unwrap();
    }

    #[tokio::test]
    async fn merge_request_of_a_deleted_fork_has_no_source_project() {
        let server = MockServer::start().await;
        let mut body = mr_json();
        body["source_project_id"] = Value::Null;
        mock("GET", "/api/v4/projects/15/merge_requests/3")
            .respond_with(ok(body))
            .mount(&server)
            .await;
        let mr = client(server.uri())
            .merge_request(&ProjectRef::Id(15), 3)
            .await
            .unwrap();
        assert_eq!(
            (mr.source_project_id, mr.target_project_id),
            (None, Some(15))
        );
    }

    #[test]
    fn merge_request_without_project_ids_still_decodes() {
        let mut body = mr_json();
        let fields = body.as_object_mut().unwrap();
        fields.remove("source_project_id").unwrap();
        fields.remove("target_project_id").unwrap();
        let mr: MergeRequest = serde_json::from_value(body).unwrap();
        assert_eq!((mr.source_project_id, mr.target_project_id), (None, None));
    }

    #[tokio::test]
    async fn create_hook_sends_signing_token_and_fixed_flags() {
        let server = MockServer::start().await;
        let signing = SigningToken::from_key([5u8; 32]);
        mock("POST", "/api/v4/projects/group%2Fsub%2Fapp/hooks")
            .and(body_json(json!({
                "url": "https://task.example.com/hook",
                "signing_token": signing.to_whsec(),
                "enable_ssl_verification": true,
                "push_events": true,
                "merge_requests_events": true,
                "note_events": true,
                "issues_events": false,
                "confidential_issues_events": false,
                "confidential_note_events": false,
                "tag_push_events": false,
                "job_events": false,
                "pipeline_events": false,
                "wiki_page_events": false,
                "deployment_events": false,
                "releases_events": false,
            })))
            .respond_with(ResponseTemplate::new(201).set_body_json(hook_json(3)))
            .expect(1)
            .mount(&server)
            .await;
        let hook = client(server.uri())
            .create_hook(
                &nested(),
                &NewHook {
                    url: "https://task.example.com/hook".into(),
                    signing_token: signing,
                    events: HookEvents {
                        push: true,
                        merge_requests: true,
                        note: true,
                        issues: false,
                    },
                },
            )
            .await
            .unwrap();
        assert_eq!((hook.id, hook.signing_token_present), (3, Some(true)));
        assert!(hook.enable_ssl_verification);
    }

    #[tokio::test]
    async fn approve_sends_sha_only_when_given() {
        let server = MockServer::start().await;
        mock("POST", "/api/v4/projects/15/merge_requests/3/approve")
            .and(body_json(json!({"sha": "abc"})))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({"id": 1})))
            .expect(1)
            .mount(&server)
            .await;
        mock("POST", "/api/v4/projects/15/merge_requests/3/approve")
            .and(body_json(json!({})))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({"id": 1})))
            .expect(1)
            .mount(&server)
            .await;
        mock("POST", "/api/v4/projects/15/merge_requests/4/approve")
            .respond_with(ResponseTemplate::new(409).set_body_string("{}"))
            .mount(&server)
            .await;
        let c = client(server.uri());
        c.approve(&ProjectRef::Id(15), 3, Some("abc"))
            .await
            .unwrap();
        c.approve(&ProjectRef::Id(15), 3, None).await.unwrap();
        // head と違う sha は 409 のまま返す（再試行の類にしない）。
        let err = c
            .approve(&ProjectRef::Id(15), 4, Some("old"))
            .await
            .unwrap_err();
        assert_eq!(err.status(), Some(409));
        assert!(!err.is_transient());
    }

    fn reviewer_json(id: usize) -> Value {
        json!({
            "user": {"id": id, "username": format!("u{id}"), "name": format!("U{id}")},
            "state": if id.is_multiple_of(2) { "requested_changes" } else { "unreviewed" },
            "created_at": DATE,
        })
    }

    #[tokio::test]
    async fn reviewers_are_read_with_their_states() {
        let server = MockServer::start().await;
        mock("GET", "/api/v4/projects/15/merge_requests/3/reviewers")
            .and(query_param("page", "1"))
            .and(query_param("per_page", "100"))
            .respond_with(ok(json!([
                {"user": user(), "state": "requested_changes", "created_at": DATE},
                {"user": {"id": 2, "username": "v", "name": "V"}, "state": "unreviewed", "created_at": DATE},
            ]))
            .insert_header("x-next-page", ""))
            .expect(1)
            .mount(&server)
            .await;
        mock("GET", "/api/v4/projects/15/merge_requests/4/reviewers")
            .respond_with(ok(json!([])).insert_header("x-next-page", ""))
            .expect(1)
            .mount(&server)
            .await;
        let c = client(server.uri());
        let reviewers = c
            .list_merge_request_reviewers(&ProjectRef::Id(15), 3, 1, 100)
            .await
            .unwrap();
        assert_eq!(reviewers.next_page, None);
        let reviewers = reviewers.items;
        assert_eq!(reviewers.len(), 2);
        assert_eq!(reviewers[0].user.id, 1);
        assert_eq!(reviewers[0].state, "requested_changes");
        assert_eq!(reviewers[1].state, "unreviewed");
        // reviewer が居なければ空の最後のページ
        let empty = c
            .list_merge_request_reviewers(&ProjectRef::Id(15), 4, 1, 100)
            .await
            .unwrap();
        assert_eq!((empty.items, empty.next_page), (vec![], None));
    }

    /// 既定の 20 件を超えると二ページ目がある。`x-next-page` でも、`Link` の `rel="next"` だけでも
    /// 続きを読み、最後の reviewer まで届く（応答の URL は辿らない）。
    #[tokio::test]
    async fn reviewers_beyond_one_page_are_read_page_by_page() {
        for (label, page1) in [
            (
                "x-next-page",
                ok(items(20, |i| reviewer_json(i + 1))).insert_header("x-next-page", "2"),
            ),
            (
                "link",
                ok(items(20, |i| reviewer_json(i + 1))).insert_header("link", link(&[("next", 2)])),
            ),
        ] {
            let server = MockServer::start().await;
            mock_pages_of_reviewers(
                &server,
                vec![
                    page1,
                    ok(items(3, |i| reviewer_json(i + 21))).insert_header("x-next-page", ""),
                ],
            )
            .await;
            let c = client(server.uri());
            let (mut page, mut seen, mut nexts) = (1, vec![], vec![]);
            // 続きを取り違えて回り続ける時に止める歯止め（ページは 2 つ）
            for _ in 0..5 {
                let p = c
                    .list_merge_request_reviewers(&ProjectRef::Id(15), 3, page, 20)
                    .await
                    .unwrap();
                seen.extend(p.items.into_iter().map(|r| r.user.id));
                nexts.push(p.next_page);
                match p.next_page {
                    Some(next) => page = next,
                    None => break,
                }
            }
            assert_eq!(seen, (1..=23).collect::<Vec<i64>>(), "{label}");
            assert_eq!(nexts, vec![Some(2), None], "{label}");
            let hosts: Vec<_> = server
                .received_requests()
                .await
                .unwrap()
                .iter()
                .map(|r| r.url.host_str().unwrap().to_string())
                .collect();
            assert!(
                hosts.iter().all(|h| !h.contains("elsewhere")),
                "{label}: {hosts:?}"
            );
        }
    }

    async fn mock_pages_of_reviewers(server: &MockServer, pages: Vec<ResponseTemplate>) {
        for (i, page) in pages.into_iter().enumerate() {
            mock("GET", "/api/v4/projects/15/merge_requests/3/reviewers")
                .and(query_param("page", (i + 1).to_string()))
                .and(query_param("per_page", "20"))
                .respond_with(page)
                .expect(1)
                .mount(server)
                .await;
        }
    }

    #[tokio::test]
    async fn bulk_publish_sends_the_reviewer_state_and_nothing_else() {
        let server = MockServer::start().await;
        mock(
            "POST",
            "/api/v4/projects/group%2Fsub%2Fapp/merge_requests/3/draft_notes/bulk_publish",
        )
        .and(body_json(json!({"reviewer_state": "requested_changes"})))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;
        mock(
            "POST",
            "/api/v4/projects/group%2Fsub%2Fapp/merge_requests/3/draft_notes/bulk_publish",
        )
        .and(body_json(json!({"reviewer_state": "reviewed"})))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;
        mock(
            "POST",
            "/api/v4/projects/group%2Fsub%2Fapp/merge_requests/3/draft_notes/bulk_publish",
        )
        .and(body_json(json!({})))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;
        let c = client(server.uri());
        let p = nested();
        c.bulk_publish_draft_notes(&p, 3, Some(ReviewerState::RequestedChanges))
            .await
            .unwrap();
        c.bulk_publish_draft_notes(&p, 3, Some(ReviewerState::Reviewed))
            .await
            .unwrap();
        c.bulk_publish_draft_notes(&p, 3, None).await.unwrap();
    }

    #[tokio::test]
    async fn bulk_publish_errors_keep_their_status() {
        let server = MockServer::start().await;
        for (iid, status) in [(1, 401), (2, 403), (3, 404), (4, 429), (5, 500)] {
            mock(
                "POST",
                &format!("/api/v4/projects/15/merge_requests/{iid}/draft_notes/bulk_publish"),
            )
            .respond_with(ResponseTemplate::new(status).set_body_string("{}"))
            .mount(&server)
            .await;
        }
        let c = client(server.uri());
        for (iid, status) in [(1, 401), (2, 403), (3, 404), (4, 429), (5, 500)] {
            let err = c
                .bulk_publish_draft_notes(&ProjectRef::Id(15), iid, Some(ReviewerState::Reviewed))
                .await
                .unwrap_err();
            assert_eq!(err.status(), Some(status));
        }
    }

    async fn mount_pages(server: &MockServer, p: &str, pages: Vec<ResponseTemplate>) {
        for (i, page) in pages.into_iter().enumerate() {
            mock("GET", p)
                .and(query_param("page", (i + 1).to_string()))
                .respond_with(page)
                .expect(1)
                .mount(server)
                .await;
        }
    }

    fn link(rels: &[(&str, u32)]) -> String {
        rels.iter()
            .map(|(rel, page)| {
                format!(r#"<https://elsewhere.example.com/api/v4/projects/15/issues?page={page}>; rel="{rel}""#)
            })
            .collect::<Vec<_>>()
            .join(", ")
    }

    #[tokio::test]
    async fn pages_follow_x_next_page_to_the_end() {
        let server = MockServer::start().await;
        mount_pages(
            &server,
            "/api/v4/projects/15/issues",
            vec![
                ok(items(2, issue_json))
                    .insert_header("x-next-page", "2")
                    .insert_header("link", link(&[("next", 2)])),
                ok(items(2, issue_json)).insert_header("x-next-page", "3"),
                ok(items(1, issue_json)).insert_header("x-next-page", ""),
            ],
        )
        .await;
        let c = client(server.uri());
        let (mut page, mut seen, mut nexts) = (1, 0, vec![]);
        loop {
            let p = c.list_issues(&ProjectRef::Id(15), page, 2).await.unwrap();
            seen += p.items.len();
            nexts.push(p.next_page);
            match p.next_page {
                Some(next) => page = next,
                None => break,
            }
        }
        assert_eq!((seen, nexts), (5, vec![Some(2), Some(3), None]));
        // Link の URL（別のホストを指す）には要求を送っていない。
        let hosts: Vec<_> = server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .map(|r| r.url.host_str().unwrap().to_string())
            .collect();
        assert_eq!(hosts.len(), 3);
        assert!(hosts.iter().all(|h| !h.contains("elsewhere")), "{hosts:?}");
    }

    #[test]
    fn next_page_rules() {
        let headers = |pairs: &[(&'static str, String)]| {
            let mut h = HeaderMap::new();
            for (k, v) in pairs {
                h.append(*k, v.parse().unwrap());
            }
            h
        };
        // x-next-page を Link より先に見る。
        let both = headers(&[("x-next-page", "".into()), ("link", link(&[("next", 3)]))]);
        assert_eq!(next_page(&both, 2), None);
        assert_eq!(
            next_page(&headers(&[("x-next-page", " 4 ".into())]), 3),
            Some(4)
        );
        // 戻る・同じ・読めない値は次として扱わない。
        for v in ["2", "1", "x", "-1"] {
            assert_eq!(
                next_page(&headers(&[("x-next-page", v.into())]), 2),
                None,
                "{v}"
            );
        }
        // x-next-page が無ければ Link の rel="next" の有無だけを見る（URL は使わない）。
        let link_only = headers(&[("link", link(&[("prev", 1), ("next", 99)]))]);
        assert_eq!(next_page(&link_only, 2), Some(3));
        let prev_only = headers(&[("link", link(&[("prev", 1), ("last", 2)]))]);
        assert_eq!(next_page(&prev_only, 2), None);
        let split = headers(&[
            ("link", link(&[("prev", 1)])),
            ("link", link(&[("next", 3)])),
        ]);
        assert_eq!(next_page(&split, 2), Some(3));
        assert_eq!(next_page(&HeaderMap::new(), 1), None);
        assert_eq!(next_page(&link_only, u32::MAX), None);
    }

    /// `n` を 64 桁（SHA-256）の 16 進にした SHA。
    fn sha256(n: usize) -> String {
        format!("{n:064x}")
    }

    fn commit_json(n: usize) -> Value {
        let id = sha256(n);
        json!({
            "id": id, "short_id": &id[..11], "title": "t", "message": format!("t{n}\n\nbody"),
            "parent_ids": [], "author_name": "A",
            "authored_date": DATE, "committer_name": "C",
            "committed_date": "2026-12-02T10:00:00+09:00", "created_at": DATE,
            "trailers": {}, "extended_trailers": {},
            "web_url": format!("https://gitlab.example.com/group/sub/app/-/commit/{id}"),
        })
    }

    fn compare_json(commits: usize, timeout: bool) -> Value {
        json!({
            "commit": null, "commits": items(commits, commit_json),
            "diffs": [{"old_path": "a", "new_path": "a", "diff": "@@ -1 +1 @@"}],
            "compare_timeout": timeout, "compare_same_ref": commits == 0,
            "web_url": "https://gitlab.example.com/group/sub/app/-/compare/a...b",
        })
    }

    fn ids(commits: &[Commit]) -> Vec<&str> {
        commits.iter().map(|c| c.id.as_str()).collect()
    }

    #[tokio::test]
    async fn merge_request_commits_are_paged_in_the_order_sent() {
        let server = MockServer::start().await;
        // 新しい順（番号の大きい方が新しい）。2 ページ目は per_page に満たないが続きがある。
        let page = |ns: &[usize]| ok(ns.iter().map(|&n| commit_json(n)).collect());
        for (n, response) in [
            (1, page(&[4, 3]).insert_header("x-next-page", "2")),
            (
                2,
                page(&[2])
                    .insert_header("x-next-page", "3")
                    .insert_header("link", link(&[("next", 3)])),
            ),
            (3, page(&[1]).insert_header("x-next-page", "")),
        ] {
            mock(
                "GET",
                "/gitlab/api/v4/projects/group%2Fsub%2Fapp/merge_requests/3/commits",
            )
            .and(query_param("page", n.to_string()))
            .and(query_param("per_page", "2"))
            .respond_with(response)
            .expect(1)
            .mount(&server)
            .await;
        }
        let c = client(format!("{}/gitlab", server.uri()));
        let (mut next, mut seen) = (Some(1), vec![]);
        while let Some(page) = next {
            let p = c
                .list_merge_request_commits(&nested(), 3, page, 2)
                .await
                .unwrap();
            seen.extend(p.items);
            next = p.next_page;
        }
        assert_eq!(ids(&seen), [sha256(4), sha256(3), sha256(2), sha256(1)]);
        let first = &seen[0];
        assert_eq!(first.id.len(), 64);
        assert_eq!(first.message, "t4\n\nbody");
        assert_eq!(first.author_name, "A");
        assert_eq!(
            first.authored_date.to_rfc3339(),
            "2026-12-01T01:00:00+00:00"
        );
        assert_eq!(
            first.committed_date.to_rfc3339(),
            "2026-12-02T01:00:00+00:00"
        );
        assert!(first.web_url.ends_with(&sha256(4)), "{}", first.web_url);
    }

    #[tokio::test]
    async fn merge_request_without_commits_is_an_empty_last_page() {
        let server = MockServer::start().await;
        mock("GET", "/api/v4/projects/15/merge_requests/3/commits")
            .respond_with(ok(json!([])).insert_header("x-next-page", ""))
            .mount(&server)
            .await;
        let p = client(server.uri())
            .list_merge_request_commits(&ProjectRef::Id(15), 3, 1, 100)
            .await
            .unwrap();
        assert_eq!((p.items, p.next_page), (vec![], None));
    }

    #[tokio::test]
    async fn compare_sends_refs_as_query_under_the_subpath() {
        let server = MockServer::start().await;
        let (from, to) = (sha256(10), "feat/x y&z");
        for (straight, commits) in [("false", 3), ("true", 1)] {
            mock(
                "GET",
                "/gitlab/api/v4/projects/group%2Fsub%2Fapp/repository/compare",
            )
            .and(query_param("from", from.as_str()))
            .and(query_param("to", to))
            .and(query_param("straight", straight))
            .respond_with(ok(compare_json(commits, false)))
            .expect(1)
            .mount(&server)
            .await;
        }
        let c = client(format!("{}/gitlab", server.uri()));
        for (straight, commits) in [(false, 3), (true, 1)] {
            let got = c
                .compare(&nested(), &from, to, straight, 100, 1 << 20)
                .await
                .unwrap();
            assert_eq!(
                ids(&got.commits),
                (0..commits).map(sha256).collect::<Vec<_>>()
            );
            assert_eq!(got.total_commits, commits as i64);
            assert!(!got.compare_timeout && !got.compare_same_ref);
        }
    }

    async fn compare_with(
        response: ResponseTemplate,
        max_commits: usize,
        max_bytes: usize,
    ) -> Result<Comparison, GitlabError> {
        let server = MockServer::start().await;
        mock("GET", "/api/v4/projects/15/repository/compare")
            .respond_with(response)
            .expect(1)
            .mount(&server)
            .await;
        client(server.uri())
            .compare(&ProjectRef::Id(15), "a", "b", false, max_commits, max_bytes)
            .await
    }

    #[tokio::test]
    async fn compare_keeps_the_newest_commits_and_tells_the_total() {
        // 古い順に 0..5。上限ちょうどは切らない。
        for (max, kept) in [(6, 0..5), (5, 0..5), (4, 1..5), (1, 4..5), (0, 5..5)] {
            let got = compare_with(ok(compare_json(5, false)), max, 1 << 20)
                .await
                .unwrap();
            assert_eq!(
                ids(&got.commits),
                kept.map(sha256).collect::<Vec<_>>(),
                "max {max}"
            );
            assert_eq!(got.total_commits, 5, "max {max}");
        }
    }

    #[tokio::test]
    async fn compare_timeout_does_not_drop_commits() {
        let got = compare_with(ok(compare_json(3, true)), 3, 1 << 20)
            .await
            .unwrap();
        assert!(got.compare_timeout);
        assert_eq!((got.commits.len(), got.total_commits), (3, 3));
    }

    #[tokio::test]
    async fn compare_of_the_same_ref_is_empty() {
        let got = compare_with(ok(compare_json(0, false)), 3, 1 << 20)
            .await
            .unwrap();
        assert!(got.compare_same_ref);
        assert_eq!((got.commits, got.total_commits), (vec![], 0));
    }

    #[tokio::test]
    async fn compare_rejects_a_body_over_max_bytes() {
        let body = compare_json(1, false);
        let len = serde_json::to_vec(&body).unwrap().len();
        // 上限ちょうどは通る。
        let got = compare_with(ok(body.clone()), 3, len).await.unwrap();
        assert_eq!(got.commits.len(), 1);
        let err = compare_with(ok(body), 3, len - 1).await.unwrap_err();
        assert!(
            matches!(err, GitlabError::TooLarge { limit } if limit == len - 1),
            "{err:?}"
        );
        assert!(!err.is_transient());
    }

    #[tokio::test]
    async fn commit_endpoints_return_not_found_and_rate_limit_as_status() {
        for (code, transient, wait) in [(404, false, None), (429, true, Some(30))] {
            let response = || {
                let r = ResponseTemplate::new(code).set_body_string("{}");
                match wait {
                    Some(secs) => r.insert_header("retry-after", secs.to_string()),
                    None => r,
                }
            };
            let server = MockServer::start().await;
            mock("GET", "/api/v4/projects/15/merge_requests/3/commits")
                .respond_with(response())
                .expect(1)
                .mount(&server)
                .await;
            let list = client(server.uri())
                .list_merge_request_commits(&ProjectRef::Id(15), 3, 1, 100)
                .await
                .unwrap_err();
            let compare = compare_with(response(), 3, 1 << 20).await.unwrap_err();
            for err in [list, compare] {
                assert_eq!(err.status(), Some(code), "{err:?}");
                assert_eq!(err.retry_after(), wait, "{err:?}");
                assert_eq!(err.is_transient(), transient, "{err:?}");
            }
        }
    }

    async fn status_of(response: ResponseTemplate) -> GitlabError {
        let server = MockServer::start().await;
        mock("GET", "/api/v4/user")
            .respond_with(response)
            .mount(&server)
            .await;
        client(server.uri()).current_user().await.unwrap_err()
    }

    #[tokio::test]
    async fn rate_limit_and_server_errors_are_transient() {
        let err = status_of(ResponseTemplate::new(429).insert_header("retry-after", "30")).await;
        assert_eq!((err.status(), err.retry_after()), (Some(429), Some(30)));
        assert!(err.is_transient());
        // 日付の形の Retry-After は秒として読まない。
        let err = status_of(
            ResponseTemplate::new(429)
                .insert_header("retry-after", "Wed, 21 Oct 2026 07:28:00 GMT"),
        )
        .await;
        assert_eq!((err.status(), err.retry_after()), (Some(429), None));
        assert!(err.is_transient());
        for code in [500, 502, 503] {
            let err = status_of(ResponseTemplate::new(code)).await;
            assert!(err.is_transient(), "{code}");
        }
        for code in [400, 401, 403, 404, 409, 422] {
            let err = status_of(ResponseTemplate::new(code).set_body_string("{}")).await;
            assert_eq!(err.status(), Some(code));
            assert!(!err.is_transient(), "{code}");
        }
    }

    #[tokio::test]
    async fn error_body_is_capped_and_hidden_from_display() {
        let err = status_of(ResponseTemplate::new(403).set_body_string("x".repeat(2000))).await;
        let GitlabError::Status { status, body, .. } = &err else {
            panic!("{err:?}")
        };
        assert_eq!((*status, body.len()), (403, 512));

        // 512 バイト目が複数バイト文字の途中（1 + 3 × 170 = 511）。
        let err =
            status_of(ResponseTemplate::new(403).set_body_string(format!("a{}", "あ".repeat(700))))
                .await;
        let GitlabError::Status { body, .. } = &err else {
            panic!("{err:?}")
        };
        assert!(
            body.len() <= 512 && body.starts_with("aあ"),
            "{}",
            body.len()
        );

        let err =
            status_of(ResponseTemplate::new(403).set_body_string("token secret-in-body")).await;
        for shown in [err.to_string(), format!("{err:?}")] {
            assert!(!shown.contains("secret-in-body"), "{shown}");
            assert!(!shown.contains(TOKEN), "{shown}");
            assert!(shown.contains("403"), "{shown}");
        }
    }

    #[tokio::test]
    async fn decode_error_does_not_show_response_values() {
        let err = status_of(ok(json!({"id": "secret-in-body", "username": "u"}))).await;
        assert!(matches!(err, GitlabError::Decode(_)), "{err:?}");
        for shown in [err.to_string(), format!("{err:?}")] {
            assert!(!shown.contains("secret-in-body"), "{shown}");
        }
        assert!(std::error::Error::source(&err).is_none());
        assert!(!err.is_transient());
    }

    /// 1 回だけ接続を受け、要求を読んで `response` を書いて切るサーバー。
    async fn raw_server(response: &'static str) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await;
            sock.write_all(response.as_bytes()).await.unwrap();
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn file_raw_limited_reads_within_limit_and_rejects_over() {
        let server = MockServer::start().await;
        mock("GET", "/api/v4/projects/15/repository/files/a.md/raw")
            .and(query_param("ref", "main"))
            .respond_with(ResponseTemplate::new(200).set_body_string("12345"))
            .mount(&server)
            .await;
        let c = client(server.uri());
        // 上限ちょうどは通る。
        let raw = c
            .file_raw_limited(&ProjectRef::Id(15), "a.md", "main", 5)
            .await
            .unwrap();
        assert_eq!(raw, b"12345");
        let err = c
            .file_raw_limited(&ProjectRef::Id(15), "a.md", "main", 4)
            .await
            .unwrap_err();
        assert!(matches!(err, GitlabError::TooLarge { limit: 4 }), "{err:?}");
    }

    #[tokio::test]
    async fn file_raw_limited_rejects_large_chunked_body() {
        // Content-Length の無い応答。本文は 5 + 4 = 9 バイトの 2 チャンク。
        let base = raw_server(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n4\r\nmore\r\n0\r\n\r\n",
        )
        .await;
        let err = client(base)
            .file_raw_limited(&ProjectRef::Id(15), "a.md", "main", 8)
            .await
            .unwrap_err();
        assert!(matches!(err, GitlabError::TooLarge { limit: 8 }), "{err:?}");
    }

    #[tokio::test]
    async fn cut_body_on_success_is_transport() {
        let base = raw_server(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"id\": 1",
        )
        .await;
        let err = client(base).current_user().await.unwrap_err();
        assert!(matches!(err, GitlabError::Transport(_)), "{err:?}");
        assert!(err.is_transient());
    }

    #[tokio::test]
    async fn connection_failure_is_transport() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let err = client(format!("http://{addr}"))
            .current_user()
            .await
            .unwrap_err();
        assert!(matches!(err, GitlabError::Transport(_)), "{err:?}");
        assert!(!format!("{err} {err:?}").contains(TOKEN));
    }
}
