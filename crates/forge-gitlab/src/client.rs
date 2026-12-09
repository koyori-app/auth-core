use reqwest::header::{ACCEPT, AUTHORIZATION, HeaderMap, LINK, RETRY_AFTER, USER_AGENT};
use reqwest::{Method, RequestBuilder, Response};
use serde::Serialize;
use serde::de::DeserializeOwned;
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
