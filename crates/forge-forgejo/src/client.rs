use forge_core::Repository;
use reqwest::header::{ACCEPT, AUTHORIZATION, HeaderMap, LINK, USER_AGENT};
use reqwest::{Method, RequestBuilder, Response};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::json;

use crate::error::ForgejoError;
use crate::types::*;

/// 成功でない応答から読む本文の上限（バイト）。
const ERROR_BODY_LIMIT: usize = 512;

/// API の資格情報。種別で `Authorization` の方式が変わる。
#[derive(Clone)]
pub enum ForgejoAuth {
    /// OAuth2 のアクセストークン。`Authorization: Bearer {token}`。
    OAuth(String),
    /// アクセストークン（PAT）。`Authorization: token {token}`。
    AccessToken(String),
}

// トークンを出さない。
impl std::fmt::Debug for ForgejoAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let kind = match self {
            Self::OAuth(_) => "OAuth",
            Self::AccessToken(_) => "AccessToken",
        };
        f.debug_tuple(kind).field(&"<redacted>").finish()
    }
}

impl ForgejoAuth {
    fn header_value(&self) -> String {
        match self {
            Self::OAuth(token) => format!("Bearer {token}"),
            Self::AccessToken(token) => format!("token {token}"),
        }
    }
}

/// Forgejo の REST API クライアント。状態を持たず、1 メソッドが 1 回の API 呼び出しになる。
///
/// `base_url` は検証しない。使う側は検証済みの URL（許可したインスタンス）だけを渡すこと。
/// パスを持てる（`https://example.org/git`）。
#[derive(Clone)]
pub struct ForgejoClient {
    http: reqwest::Client,
    base_url: String,
    auth: ForgejoAuth,
    user_agent: Option<String>,
}

impl std::fmt::Debug for ForgejoClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ForgejoClient")
            .field("base_url", &self.base_url)
            .field("auth", &self.auth)
            .field("user_agent", &self.user_agent)
            .finish()
    }
}

/// パスの 1 区切りを percent-encode する。
fn seg(s: &str) -> String {
    urlencoding::encode(s).into_owned()
}

/// `/` を区切りとして残し、区切りごとに percent-encode する（ブランチ名・ファイルのパス）。
fn segs(s: &str) -> String {
    s.split('/').map(seg).collect::<Vec<_>>().join("/")
}

fn repo_path(repo: &Repository) -> String {
    format!("/repos/{}/{}", seg(&repo.owner), seg(&repo.name))
}

/// 応答のヘッダーから次のページの有無を決める。
///
/// `Link` があれば `rel="next"` の有無。`Link` が無く `X-Total-Count` があれば
/// `page × 受け取った件数 < 合計`（一部の一覧は `Link` を付けないため）。どちらも無ければ `false`。
fn has_next(headers: &HeaderMap, page: u32, received: usize) -> bool {
    let mut links = headers.get_all(LINK).iter().peekable();
    if links.peek().is_some() {
        return links
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
            .any(|part| part.split(';').skip(1).any(|p| p.trim() == r#"rel="next""#));
    }
    let total = headers
        .get("x-total-count")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok());
    match total {
        Some(total) => received > 0 && u64::from(page) * (received as u64) < total,
        None => false,
    }
}

/// 成功でない応答の本文を最大 [`ERROR_BODY_LIMIT`] バイト読んで `Status` にする。
/// 読み取りの失敗は読めた分で打ち切る（`Transport` にしない）。
async fn status_error(mut resp: Response) -> ForgejoError {
    let status = resp.status().as_u16();
    let mut buf = Vec::new();
    while buf.len() < ERROR_BODY_LIMIT {
        match resp.chunk().await {
            Ok(Some(chunk)) => buf.extend_from_slice(&chunk),
            Ok(None) | Err(_) => break,
        }
    }
    let lossy = String::from_utf8_lossy(&buf);
    let body = lossy[..lossy.floor_char_boundary(ERROR_BODY_LIMIT)].to_string();
    ForgejoError::Status { status, body }
}

/// 要求を送り、成功なら本文を受け取り切って返す。
async fn send(req: RequestBuilder) -> Result<(HeaderMap, Vec<u8>), ForgejoError> {
    let resp = req.send().await.map_err(ForgejoError::Transport)?;
    if !resp.status().is_success() {
        return Err(status_error(resp).await);
    }
    let headers = resp.headers().clone();
    let body = resp.bytes().await.map_err(ForgejoError::Transport)?;
    Ok((headers, body.to_vec()))
}

/// [`send`] と同じだが、本文は最大 `limit` バイトまでしか受け取らない。
async fn send_limited(req: RequestBuilder, limit: usize) -> Result<Vec<u8>, ForgejoError> {
    let mut resp = req.send().await.map_err(ForgejoError::Transport)?;
    if !resp.status().is_success() {
        return Err(status_error(resp).await);
    }
    if resp.content_length().is_some_and(|n| n > limit as u64) {
        return Err(ForgejoError::TooLarge { limit });
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(ForgejoError::Transport)? {
        if body.len() + chunk.len() > limit {
            return Err(ForgejoError::TooLarge { limit });
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn decode<T: DeserializeOwned>(body: &[u8]) -> Result<T, ForgejoError> {
    serde_json::from_slice(body).map_err(ForgejoError::Decode)
}

impl ForgejoClient {
    pub fn new(http: reqwest::Client, base_url: impl Into<String>, auth: ForgejoAuth) -> Self {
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

    /// `path` は `/api/v1` からの相対で、percent-encode 済みであること。
    fn request(&self, method: Method, path: &str) -> Result<RequestBuilder, ForgejoError> {
        // `.` / `..` は URL の正規化で畳まれ、渡したリポジトリやパスの外へ届く。
        // 入力の `%` は `%25` に符号化されるので、`%2e` の形では来ない。
        if path.split('/').any(|s| s == "." || s == "..") {
            return Err(ForgejoError::InvalidPath);
        }
        // Url::join はベースのパス（/git など）を落とすので、文字列でつなぐ。
        let mut req = self
            .http
            .request(method, format!("{}/api/v1{path}", self.base_url))
            .header(AUTHORIZATION, self.auth.header_value())
            .header(ACCEPT, "application/json");
        if let Some(ua) = &self.user_agent {
            req = req.header(USER_AGENT, ua);
        }
        Ok(req)
    }

    async fn get<T: DeserializeOwned>(
        &self,
        path: &str,
        query: &[(&str, &str)],
    ) -> Result<T, ForgejoError> {
        let (_, body) = send(self.request(Method::GET, path)?.query(query)).await?;
        decode(&body)
    }

    async fn get_page<T: DeserializeOwned>(
        &self,
        path: &str,
        page: u32,
        limit: u32,
        query: &[(&str, &str)],
    ) -> Result<Page<T>, ForgejoError> {
        let req = self
            .request(Method::GET, path)?
            .query(&[("page", page), ("limit", limit)])
            .query(query);
        let (headers, body) = send(req).await?;
        let items: Vec<T> = decode(&body)?;
        let has_next = has_next(&headers, page, items.len());
        Ok(Page { items, has_next })
    }

    async fn send_json<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: &impl Serialize,
    ) -> Result<T, ForgejoError> {
        let (_, body) = send(self.request(method, path)?.json(body)).await?;
        decode(&body)
    }

    /// `GET /user`
    pub async fn current_user(&self) -> Result<User, ForgejoError> {
        self.get("/user", &[]).await
    }

    /// `GET /repos/{owner}/{repo}`
    pub async fn repository(&self, repo: &Repository) -> Result<RepositoryInfo, ForgejoError> {
        self.get(&repo_path(repo), &[]).await
    }

    /// `GET /repos/{owner}/{repo}/collaborators/{collaborator}/permission`
    ///
    /// 認証した利用者がサイトの管理者・リポジトリの admin・本人のどれでもなければ `403`、
    /// 利用者が居なければ `404` を [`ForgejoError::Status`] で返す。
    pub async fn collaborator_permission(
        &self,
        repo: &Repository,
        username: &str,
    ) -> Result<CollaboratorPermission, ForgejoError> {
        let path = format!(
            "{}/collaborators/{}/permission",
            repo_path(repo),
            seg(username)
        );
        self.get(&path, &[]).await
    }

    /// `GET /user/repos`
    pub async fn list_user_repositories(
        &self,
        page: u32,
        limit: u32,
    ) -> Result<Page<RepositoryInfo>, ForgejoError> {
        self.get_page("/user/repos", page, limit, &[]).await
    }

    /// `POST /repos/{owner}/{repo}/hooks`
    pub async fn create_hook(
        &self,
        repo: &Repository,
        hook: &NewHook,
    ) -> Result<Hook, ForgejoError> {
        let body = json!({
            "type": "forgejo",
            "config": {
                "content_type": "json",
                "url": hook.url,
                "secret": hook.secret,
            },
            "events": hook.events,
            "active": true,
        });
        let path = format!("{}/hooks", repo_path(repo));
        self.send_json(Method::POST, &path, &body).await
    }

    /// `GET /repos/{owner}/{repo}/hooks`
    pub async fn list_hooks(
        &self,
        repo: &Repository,
        page: u32,
        limit: u32,
    ) -> Result<Page<Hook>, ForgejoError> {
        let path = format!("{}/hooks", repo_path(repo));
        self.get_page(&path, page, limit, &[]).await
    }

    /// `DELETE /repos/{owner}/{repo}/hooks/{id}`。`404` も [`ForgejoError::Status`] で返す。
    pub async fn delete_hook(&self, repo: &Repository, id: i64) -> Result<(), ForgejoError> {
        let path = format!("{}/hooks/{id}", repo_path(repo));
        send(self.request(Method::DELETE, &path)?).await?;
        Ok(())
    }

    /// `GET /repos/{owner}/{repo}/pulls/{number}`
    pub async fn pull_request(
        &self,
        repo: &Repository,
        number: i64,
    ) -> Result<PullRequest, ForgejoError> {
        let path = format!("{}/pulls/{number}", repo_path(repo));
        self.get(&path, &[]).await
    }

    /// `GET /repos/{owner}/{repo}/pulls/{number}/commits`
    pub async fn list_pull_request_commits(
        &self,
        repo: &Repository,
        number: i64,
        page: u32,
        limit: u32,
    ) -> Result<Page<Commit>, ForgejoError> {
        let path = format!("{}/pulls/{number}/commits", repo_path(repo));
        let query = [("verification", "false"), ("files", "false")];
        self.get_page(&path, page, limit, &query).await
    }

    /// `GET /repos/{owner}/{repo}/compare/{base}...{head}`。ページングは無く、
    /// `commits` が `total_commits` より少ないことがある（どうするかは使う側が決める）。
    pub async fn compare(
        &self,
        repo: &Repository,
        base: &str,
        head: &str,
    ) -> Result<Comparison, ForgejoError> {
        let path = format!(
            "{}/compare/{}...{}",
            repo_path(repo),
            segs(base),
            segs(head)
        );
        let query = [("verification", "false"), ("files", "false")];
        self.get(&path, &query).await
    }

    /// `GET /repos/{owner}/{repo}/commits?sha={sha}`
    pub async fn list_commits(
        &self,
        repo: &Repository,
        sha: &str,
        page: u32,
        limit: u32,
    ) -> Result<Page<Commit>, ForgejoError> {
        let path = format!("{}/commits", repo_path(repo));
        let query = [
            ("sha", sha),
            ("stat", "false"),
            ("verification", "false"),
            ("files", "false"),
        ];
        self.get_page(&path, page, limit, &query).await
    }

    /// `GET /repos/{owner}/{repo}/issues?state=all&type=issues`
    pub async fn list_issues(
        &self,
        repo: &Repository,
        page: u32,
        limit: u32,
    ) -> Result<Page<Issue>, ForgejoError> {
        let path = format!("{}/issues", repo_path(repo));
        let query = [("state", "all"), ("type", "issues")];
        self.get_page(&path, page, limit, &query).await
    }

    /// `GET /repos/{owner}/{repo}/issues/{number}`
    pub async fn issue(&self, repo: &Repository, number: i64) -> Result<Issue, ForgejoError> {
        let path = format!("{}/issues/{number}", repo_path(repo));
        self.get(&path, &[]).await
    }

    /// `PATCH /repos/{owner}/{repo}/issues/{number}`
    pub async fn edit_issue(
        &self,
        repo: &Repository,
        number: i64,
        edit: &EditIssue,
    ) -> Result<Issue, ForgejoError> {
        let path = format!("{}/issues/{number}", repo_path(repo));
        self.send_json(Method::PATCH, &path, edit).await
    }

    /// `GET /repos/{owner}/{repo}/issues/{number}/comments`。この API はページングを受けないので全件を返す。
    pub async fn list_issue_comments(
        &self,
        repo: &Repository,
        number: i64,
    ) -> Result<Vec<Comment>, ForgejoError> {
        let path = format!("{}/issues/{number}/comments", repo_path(repo));
        self.get(&path, &[]).await
    }

    /// `POST /repos/{owner}/{repo}/issues/{number}/comments`
    pub async fn create_issue_comment(
        &self,
        repo: &Repository,
        number: i64,
        body: &str,
    ) -> Result<Comment, ForgejoError> {
        let path = format!("{}/issues/{number}/comments", repo_path(repo));
        self.send_json(Method::POST, &path, &json!({ "body": body }))
            .await
    }

    /// `PATCH /repos/{owner}/{repo}/issues/comments/{id}`
    pub async fn edit_issue_comment(
        &self,
        repo: &Repository,
        comment_id: i64,
        body: &str,
    ) -> Result<Comment, ForgejoError> {
        let path = format!("{}/issues/comments/{comment_id}", repo_path(repo));
        self.send_json(Method::PATCH, &path, &json!({ "body": body }))
            .await
    }

    /// `GET /repos/{owner}/{repo}/pulls/{number}/reviews`
    pub async fn list_pull_reviews(
        &self,
        repo: &Repository,
        number: i64,
        page: u32,
        limit: u32,
    ) -> Result<Page<PullReview>, ForgejoError> {
        let path = format!("{}/pulls/{number}/reviews", repo_path(repo));
        self.get_page(&path, page, limit, &[]).await
    }

    /// `POST /repos/{owner}/{repo}/pulls/{number}/reviews`
    pub async fn create_pull_review(
        &self,
        repo: &Repository,
        number: i64,
        review: &NewPullReview,
    ) -> Result<PullReview, ForgejoError> {
        let path = format!("{}/pulls/{number}/reviews", repo_path(repo));
        self.send_json(Method::POST, &path, review).await
    }

    /// `GET /repos/{owner}/{repo}/contents/{path}?ref={git_ref}`
    pub async fn file_contents(
        &self,
        repo: &Repository,
        path: &str,
        git_ref: &str,
    ) -> Result<FileContents, ForgejoError> {
        let url = format!("{}/contents/{}", repo_path(repo), segs(path));
        self.get(&url, &[("ref", git_ref)]).await
    }

    /// [`Self::file_contents`] と同じ要求で、応答の本文を最大 `max_bytes` バイトまで受け取る。
    ///
    /// `Content-Length` が `max_bytes` を超えていれば本文を読まずに、無ければ読んだ累計が
    /// 超えた時点で、[`ForgejoError::TooLarge`] を返す。
    pub async fn file_contents_limited(
        &self,
        repo: &Repository,
        path: &str,
        git_ref: &str,
        max_bytes: usize,
    ) -> Result<FileContents, ForgejoError> {
        let url = format!("{}/contents/{}", repo_path(repo), segs(path));
        let req = self.request(Method::GET, &url)?.query(&[("ref", git_ref)]);
        decode(&send_limited(req, max_bytes).await?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use wiremock::matchers::{body_json, header, method, path, query_param};
    use wiremock::{Mock, MockBuilder, MockServer, ResponseTemplate};

    const TOKEN: &str = "secret-token";
    const DATE: &str = "2026-12-01T10:00:00+09:00";

    fn repo() -> Repository {
        Repository::new("o", "r")
    }

    fn client(base: impl Into<String>) -> ForgejoClient {
        ForgejoClient::new(
            reqwest::Client::new(),
            base,
            ForgejoAuth::OAuth(TOKEN.into()),
        )
    }

    /// 要求のメソッド・パス・`Authorization` を照合するモック。
    fn mock(m: &str, p: &str) -> MockBuilder {
        Mock::given(method(m))
            .and(path(p))
            .and(header("authorization", format!("Bearer {TOKEN}")))
            .and(header("accept", "application/json"))
    }

    fn ok(body: Value) -> ResponseTemplate {
        ResponseTemplate::new(200).set_body_json(body)
    }

    fn user() -> Value {
        json!({"id": 1, "login": "u", "email": "u@example.com"})
    }

    fn repo_json(id: usize) -> Value {
        json!({
            "id": id, "owner": user(), "name": format!("r{id}"),
            "html_url": format!("https://code.example/o/r{id}"),
            "permissions": {"admin": true, "push": true, "pull": true},
            "private": false,
        })
    }

    fn hook_json(id: usize) -> Value {
        json!({
            "id": id, "type": "forgejo", "events": ["push"], "active": true,
            "config": {"url": "https://task.example/hook", "content_type": "json"},
            "created_at": DATE,
        })
    }

    fn review_json(id: usize, state: &str) -> Value {
        json!({"id": id, "state": state, "dismissed": false, "user": user(), "commit_id": "abc"})
    }

    fn commit_json(sha: usize) -> Value {
        let who = json!({"name": "n", "email": "n@example.com", "date": DATE});
        json!({
            "sha": format!("{sha:040x}"), "html_url": "https://code.example/o/r/commit/x",
            "commit": {"message": "m", "author": who, "committer": who},
            "author": null, "committer": null,
        })
    }

    fn issue_json(number: usize) -> Value {
        json!({
            "number": number, "title": "t", "body": "b", "state": "open",
            "html_url": "https://code.example/o/r/issues/1", "updated_at": DATE,
        })
    }

    fn comment_json(id: usize) -> Value {
        json!({"id": id, "body": "b", "user": user()})
    }

    fn pr_json() -> Value {
        json!({
            "number": 12, "title": "t", "body": "b", "user": user(), "state": "open",
            "draft": true, "merged": false, "merged_at": null,
            "head": {"ref": "feat/a", "sha": "22", "repo": null},
            "base": {"ref": "main", "sha": "11", "repo": repo_json(1)},
            "html_url": "https://code.example/o/r/pulls/12", "updated_at": DATE,
        })
    }

    fn items(n: usize, f: impl Fn(usize) -> Value) -> Value {
        Value::Array((0..n).map(f).collect())
    }

    #[tokio::test]
    async fn auth_kinds_use_their_own_scheme() {
        for (auth, accepted) in [
            (ForgejoAuth::OAuth("t".into()), "Bearer t"),
            (ForgejoAuth::AccessToken("t".into()), "token t"),
        ] {
            let server = MockServer::start().await;
            Mock::given(path("/api/v1/user"))
                .and(header("authorization", accepted))
                .respond_with(ok(user()))
                .with_priority(1)
                .mount(&server)
                .await;
            Mock::given(path("/api/v1/user"))
                .respond_with(ResponseTemplate::new(401))
                .mount(&server)
                .await;
            let c = ForgejoClient::new(reqwest::Client::new(), server.uri(), auth.clone());
            assert_eq!(c.current_user().await.unwrap().login, "u");

            // 逆の方式は受け付けられない。
            let other = match auth {
                ForgejoAuth::OAuth(t) => ForgejoAuth::AccessToken(t),
                ForgejoAuth::AccessToken(t) => ForgejoAuth::OAuth(t),
            };
            let c = ForgejoClient::new(reqwest::Client::new(), server.uri(), other);
            assert_eq!(c.current_user().await.unwrap_err().status(), Some(401));
        }
    }

    #[test]
    fn debug_hides_tokens() {
        let c = client("https://code.example").with_user_agent("ua");
        let access = ForgejoAuth::AccessToken(TOKEN.into());
        for s in [format!("{c:?}"), format!("{access:?}")] {
            assert!(!s.contains(TOKEN), "{s}");
            assert!(s.contains("<redacted>"), "{s}");
        }
        let hook = NewHook {
            url: "u".into(),
            secret: TOKEN.into(),
            events: vec![],
        };
        assert!(!format!("{hook:?}").contains(TOKEN));
    }

    #[tokio::test]
    async fn base_url_keeps_its_path() {
        let server = MockServer::start().await;
        mock("GET", "/git/api/v1/user")
            .respond_with(ok(user()))
            .expect(1)
            .mount(&server)
            .await;
        mock("GET", "/api/v1/user")
            .respond_with(ok(user()))
            .expect(2)
            .mount(&server)
            .await;
        client(format!("{}/git/", server.uri()))
            .current_user()
            .await
            .unwrap();
        client(server.uri()).current_user().await.unwrap();
        client(format!("{}/", server.uri()))
            .current_user()
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn sends_user_agent_when_set() {
        let server = MockServer::start().await;
        mock("GET", "/api/v1/user")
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
    async fn branch_and_file_paths_are_encoded_per_segment() {
        let server = MockServer::start().await;
        mock(
            "GET",
            "/api/v1/repos/o%20w/r%23/compare/feat/a%23b...x%25y%20z",
        )
        .and(query_param("verification", "false"))
        .and(query_param("files", "false"))
        .respond_with(ok(json!({"commits": [], "total_commits": 0})))
        .expect(1)
        .mount(&server)
        .await;
        mock("GET", "/api/v1/repos/o/r/contents/dir/a%20b%23%25.md")
            .and(query_param("ref", "feat/x y"))
            .respond_with(ok(json!({
                "type": "file", "encoding": "base64", "content": "aGk=", "size": 2,
                "name": "a b#%.md", "path": "dir/a b#%.md",
            })))
            .expect(1)
            .mount(&server)
            .await;
        let c = client(server.uri());
        c.compare(&Repository::new("o w", "r#"), "feat/a#b", "x%y z")
            .await
            .unwrap();
        let f = c
            .file_contents(&repo(), "dir/a b#%.md", "feat/x y")
            .await
            .unwrap();
        assert_eq!(f.kind, "file");
        assert_eq!(f.encoding.as_deref(), Some("base64"));
        assert_eq!(f.content.as_deref(), Some("aGk="));
        assert_eq!(f.size, 2);
    }

    #[tokio::test]
    async fn dot_segments_are_rejected_before_sending() {
        let server = MockServer::start().await;
        mock("GET", "/api/v1/repos/o/r/contents/a/.b/c..d")
            .respond_with(ok(json!({"type": "file", "size": 0})))
            .expect(1)
            .mount(&server)
            .await;
        let c = client(server.uri());
        for p in ["../../../other/private/contents/x", "a/./b", ".."] {
            let err = c.file_contents(&repo(), p, "main").await.unwrap_err();
            assert!(matches!(err, ForgejoError::InvalidPath), "{p}: {err:?}");
        }
        let err = c
            .repository(&Repository::new("..", "user"))
            .await
            .unwrap_err();
        assert!(matches!(err, ForgejoError::InvalidPath), "{err:?}");
        let err = c.compare(&repo(), "main", "x/../../y").await.unwrap_err();
        assert!(matches!(err, ForgejoError::InvalidPath), "{err:?}");
        // 対照: 区切りの一部の `.` は通る。
        c.file_contents(&repo(), "a/.b/c..d", "main").await.unwrap();
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn decode_error_does_not_show_response_values() {
        let server = MockServer::start().await;
        mock("GET", "/api/v1/user")
            .respond_with(ok(json!({"id": "secret-in-body", "login": "u"})))
            .mount(&server)
            .await;
        let err = client(server.uri()).current_user().await.unwrap_err();
        assert!(matches!(err, ForgejoError::Decode(_)), "{err:?}");
        for shown in [err.to_string(), format!("{err:?}")] {
            assert!(!shown.contains("secret-in-body"), "{shown}");
        }
        assert!(std::error::Error::source(&err).is_none());
    }

    #[tokio::test]
    async fn every_method_sends_the_documented_request() {
        let server = MockServer::start().await;
        let c = client(server.uri());
        let r = repo();
        let mounts = [
            mock("GET", "/api/v1/repos/o/r").respond_with(ok(repo_json(7))),
            mock("DELETE", "/api/v1/repos/o/r/hooks/9").respond_with(ResponseTemplate::new(204)),
            mock("GET", "/api/v1/repos/o/r/pulls/12").respond_with(ok(pr_json())),
            mock("GET", "/api/v1/repos/o/r/pulls/12/commits")
                .and(query_param("page", "2"))
                .and(query_param("limit", "30"))
                .and(query_param("verification", "false"))
                .and(query_param("files", "false"))
                .respond_with(ok(items(1, commit_json))),
            mock("GET", "/api/v1/repos/o/r/commits")
                .and(query_param("sha", "main"))
                .and(query_param("stat", "false"))
                .and(query_param("verification", "false"))
                .and(query_param("files", "false"))
                .and(query_param("page", "1"))
                .and(query_param("limit", "10"))
                .respond_with(ok(items(1, commit_json))),
            mock("GET", "/api/v1/repos/o/r/issues")
                .and(query_param("state", "all"))
                .and(query_param("type", "issues"))
                .and(query_param("page", "1"))
                .and(query_param("limit", "10"))
                .respond_with(ok(items(2, issue_json))),
            mock("GET", "/api/v1/repos/o/r/issues/4").respond_with(ok(issue_json(4))),
            mock("PATCH", "/api/v1/repos/o/r/issues/4")
                .and(body_json(json!({"state": "closed"})))
                .respond_with(ok(issue_json(4))),
            mock("GET", "/api/v1/repos/o/r/issues/4/comments")
                .respond_with(ok(items(2, comment_json))),
            mock("POST", "/api/v1/repos/o/r/issues/4/comments")
                .and(body_json(json!({"body": "hello"})))
                .respond_with(ResponseTemplate::new(201).set_body_json(comment_json(5))),
            mock("PATCH", "/api/v1/repos/o/r/issues/comments/5")
                .and(body_json(json!({"body": "edited"})))
                .respond_with(ok(comment_json(5))),
        ];
        for m in mounts {
            m.expect(1).mount(&server).await;
        }

        let info = c.repository(&r).await.unwrap();
        assert_eq!((info.id, info.owner.login.as_str()), (7, "u"));
        assert!(info.permissions.unwrap().admin);
        c.delete_hook(&r, 9).await.unwrap();
        let pr = c.pull_request(&r, 12).await.unwrap();
        assert!(pr.draft);
        assert_eq!(pr.head.repo, None);
        assert_eq!(pr.base.repo.unwrap().id, 1);
        let commits = c.list_pull_request_commits(&r, 12, 2, 30).await.unwrap();
        assert_eq!(commits.items[0].commit.author.name, "n");
        c.list_commits(&r, "main", 1, 10).await.unwrap();
        assert_eq!(c.list_issues(&r, 1, 10).await.unwrap().items.len(), 2);
        let issue = c.issue(&r, 4).await.unwrap();
        assert_eq!(
            (issue.number, issue.title.as_str(), issue.body.as_str()),
            (4, "t", "b")
        );
        assert_eq!(issue.state, "open");
        let edit = EditIssue {
            state: Some("closed".into()),
            ..Default::default()
        };
        c.edit_issue(&r, 4, &edit).await.unwrap();
        assert_eq!(c.list_issue_comments(&r, 4).await.unwrap().len(), 2);
        assert_eq!(c.create_issue_comment(&r, 4, "hello").await.unwrap().id, 5);
        c.edit_issue_comment(&r, 5, "edited").await.unwrap();
    }

    #[tokio::test]
    async fn create_hook_sends_fixed_type_and_config() {
        let server = MockServer::start().await;
        mock("POST", "/api/v1/repos/o/r/hooks")
            .and(body_json(json!({
                "type": "forgejo",
                "config": {"content_type": "json", "url": "https://task.example/hook", "secret": "s"},
                "events": ["push", "pull_request_only", "pull_request_sync"],
                "active": true,
            })))
            .respond_with(ResponseTemplate::new(201).set_body_json(hook_json(3)))
            .expect(1)
            .mount(&server)
            .await;
        let hook = client(server.uri())
            .create_hook(
                &repo(),
                &NewHook {
                    url: "https://task.example/hook".into(),
                    secret: "s".into(),
                    events: vec![
                        HookEvent::PUSH,
                        HookEvent::PULL_REQUEST_ONLY,
                        HookEvent::PULL_REQUEST_SYNC,
                    ],
                },
            )
            .await
            .unwrap();
        assert_eq!(hook.id, 3);
        assert_eq!(hook.config.url, "https://task.example/hook");
    }

    #[tokio::test]
    async fn create_pull_review_sends_forgejo_event_values() {
        let server = MockServer::start().await;
        mock("POST", "/api/v1/repos/o/r/pulls/12/reviews")
            .and(body_json(
                json!({"event": "APPROVED", "body": "ok", "commit_id": "abc"}),
            ))
            .respond_with(ok(review_json(1, "APPROVED")))
            .expect(1)
            .mount(&server)
            .await;
        // commit_id の項目が無いことまで照合する。
        mock("POST", "/api/v1/repos/o/r/pulls/12/reviews")
            .and(body_json(json!({"event": "REQUEST_CHANGES", "body": "no"})))
            .respond_with(ok(review_json(2, "PENDING")))
            .expect(1)
            .mount(&server)
            .await;
        let c = client(server.uri());
        let approved = c
            .create_pull_review(
                &repo(),
                12,
                &NewPullReview {
                    event: ReviewEvent::Approved,
                    body: "ok".into(),
                    commit_id: Some("abc".into()),
                },
            )
            .await
            .unwrap();
        assert_eq!(approved.state, "APPROVED");
        let changes = c
            .create_pull_review(
                &repo(),
                12,
                &NewPullReview {
                    event: ReviewEvent::RequestChanges,
                    body: "no".into(),
                    commit_id: None,
                },
            )
            .await
            .unwrap();
        // 応答の state を解釈せずに返す。
        assert_eq!(changes.state, "PENDING");
        assert_eq!(
            serde_json::to_value(ReviewEvent::Comment).unwrap(),
            "COMMENT"
        );
    }

    #[tokio::test]
    async fn compare_returns_commits_and_total_as_sent() {
        let server = MockServer::start().await;
        let path_of = |head: &str| format!("/api/v1/repos/o/r/compare/main...{head}");
        let mounts = [
            mock("GET", &path_of("a")).respond_with(ok(json!({
                "commits": items(3, commit_json), "total_commits": 3,
            }))),
            mock("GET", &path_of("b")).respond_with(ok(json!({
                "commits": items(250, commit_json), "total_commits": 300,
            }))),
            mock("GET", &path_of("c")).respond_with(ok(items(3, commit_json))),
            mock("GET", &path_of("d")).respond_with(ok(json!({"commits": []}))),
        ];
        for m in mounts {
            m.expect(1).mount(&server).await;
        }
        let c = client(server.uri());
        let a = c.compare(&repo(), "main", "a").await.unwrap();
        assert_eq!((a.commits.len(), a.total_commits), (3, 3));
        let b = c.compare(&repo(), "main", "b").await.unwrap();
        assert_eq!((b.commits.len(), b.total_commits), (250, 300));
        for head in ["c", "d"] {
            let err = c.compare(&repo(), "main", head).await.unwrap_err();
            assert!(matches!(err, ForgejoError::Decode(_)), "{err:?}");
        }
    }

    /// `page` ごとの応答を返すモックを付ける。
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
                format!(r#"<https://code.example/api/v1/user/repos?page={page}>; rel="{rel}""#)
            })
            .collect::<Vec<_>>()
            .join(",")
    }

    #[tokio::test]
    async fn has_next_follows_link_header() {
        let server = MockServer::start().await;
        mount_pages(
            &server,
            "/api/v1/user/repos",
            vec![
                ok(items(50, repo_json))
                    .insert_header("link", link(&[("next", 2), ("last", 2)]))
                    .insert_header("x-total-count", "55"),
                ok(items(5, repo_json))
                    .insert_header("link", link(&[("first", 1), ("prev", 1)]))
                    .insert_header("x-total-count", "55"),
            ],
        )
        .await;
        let c = client(server.uri());
        let p1 = c.list_user_repositories(1, 50).await.unwrap();
        assert_eq!((p1.items.len(), p1.has_next), (50, true));
        let p2 = c.list_user_repositories(2, 50).await.unwrap();
        assert_eq!((p2.items.len(), p2.has_next), (5, false));
    }

    #[test]
    fn has_next_rules() {
        let headers = |pairs: &[(&'static str, String)]| {
            let mut h = HeaderMap::new();
            for (k, v) in pairs {
                h.append(*k, v.parse().unwrap());
            }
            h
        };
        // ちょうど 50 件で終わる（Link が無く、合計と同じ）。
        assert!(!has_next(
            &headers(&[("x-total-count", "50".into())]),
            1,
            50
        ));
        // Link があって next が無ければ、合計が大きくても false（Link を優先）。
        let prev_only = headers(&[
            ("link", link(&[("prev", 1)])),
            ("x-total-count", "500".into()),
        ]);
        assert!(!has_next(&prev_only, 2, 5));
        // 複数の Link ヘッダーのどれかに next があれば true。
        let split = headers(&[
            ("link", link(&[("prev", 1)])),
            ("link", link(&[("next", 3)])),
        ]);
        assert!(has_next(&split, 2, 50));
        // どちらのヘッダーも無い。
        assert!(!has_next(&HeaderMap::new(), 1, 50));
        // 空のページは合計に関わらず false。
        assert!(!has_next(&headers(&[("x-total-count", "55".into())]), 3, 0));
    }

    /// `Link` を付けない一覧（hook・PR レビュー）を、has_next が true のあいだ読み進める。
    #[tokio::test]
    async fn total_count_only_lists_reach_the_last_item() {
        let server = MockServer::start().await;
        let total =
            |n: usize, f: fn(usize) -> Value| ok(items(n, f)).insert_header("x-total-count", "55");
        mount_pages(
            &server,
            "/api/v1/repos/o/r/hooks",
            vec![
                total(50, hook_json),
                total(5, hook_json),
                total(0, hook_json),
            ],
        )
        .await;
        let review = |i| review_json(i, "APPROVED");
        mount_pages(
            &server,
            "/api/v1/repos/o/r/pulls/12/reviews",
            vec![total(50, review), total(5, review), total(0, review)],
        )
        .await;
        let c = client(server.uri());

        let (mut page, mut seen, mut flags) = (1, 0, vec![]);
        loop {
            let p = c.list_hooks(&repo(), page, 50).await.unwrap();
            seen += p.items.len();
            flags.push(p.has_next);
            if !p.has_next {
                break;
            }
            page += 1;
        }
        assert_eq!((seen, flags), (55, vec![true, true, false]));

        let (mut page, mut seen, mut flags) = (1, 0, vec![]);
        loop {
            let p = c.list_pull_reviews(&repo(), 12, page, 50).await.unwrap();
            seen += p.items.len();
            flags.push(p.has_next);
            if !p.has_next {
                break;
            }
            page += 1;
        }
        assert_eq!((seen, flags), (55, vec![true, true, false]));
    }

    /// 要求した limit をサーバーが切り詰めても、受け取った件数で判断するので取りこぼさない。
    #[tokio::test]
    async fn server_side_limit_clamp_does_not_drop_items() {
        let server = MockServer::start().await;
        let total = |n: usize| ok(items(n, issue_json)).insert_header("x-total-count", "120");
        mount_pages(
            &server,
            "/api/v1/repos/o/r/issues",
            vec![total(50), total(50), total(20), total(0)],
        )
        .await;
        let c = client(server.uri());
        let (mut page, mut seen) = (1, 0);
        loop {
            let p = c.list_issues(&repo(), page, 100).await.unwrap();
            seen += p.items.len();
            if page == 2 {
                assert!(p.has_next);
            }
            if !p.has_next {
                break;
            }
            page += 1;
        }
        assert_eq!(seen, 120);
    }

    async fn status_of(response: ResponseTemplate) -> ForgejoError {
        let server = MockServer::start().await;
        mock("GET", "/api/v1/user")
            .respond_with(response)
            .mount(&server)
            .await;
        client(server.uri()).current_user().await.unwrap_err()
    }

    #[tokio::test]
    async fn error_statuses_keep_their_code() {
        for code in [403, 404, 422, 500] {
            let err = status_of(ResponseTemplate::new(code).set_body_string("{}")).await;
            assert_eq!(err.status(), Some(code), "{err:?}");
            assert!(matches!(err, ForgejoError::Status { .. }));
        }
        // 対照: 200 は成功。
        let server = MockServer::start().await;
        mock("GET", "/api/v1/user")
            .respond_with(ok(user()))
            .mount(&server)
            .await;
        assert!(client(server.uri()).current_user().await.is_ok());
    }

    #[tokio::test]
    async fn issue_404_is_status_and_200_reads_the_issue() {
        let server = MockServer::start().await;
        mock("GET", "/api/v1/repos/o/r/issues/7")
            .respond_with(ResponseTemplate::new(404).set_body_string("{}"))
            .mount(&server)
            .await;
        mock("GET", "/api/v1/repos/o/r/issues/8")
            .respond_with(ok(issue_json(8)))
            .mount(&server)
            .await;
        let c = client(server.uri());
        let err = c.issue(&repo(), 7).await.unwrap_err();
        assert!(
            matches!(err, ForgejoError::Status { status: 404, .. }),
            "{err:?}"
        );
        assert_eq!(c.issue(&repo(), 8).await.unwrap().number, 8);
    }

    #[tokio::test]
    async fn collaborator_permission_reads_the_value_and_keeps_error_statuses() {
        let server = MockServer::start().await;
        let c = client(server.uri());
        for value in ["none", "read", "write", "admin", "owner"] {
            mock(
                "GET",
                &format!("/api/v1/repos/o/r/collaborators/{value}/permission"),
            )
            .respond_with(ok(
                json!({"permission": value, "role_name": value, "user": user()}),
            ))
            .expect(1)
            .mount(&server)
            .await;
            let got = c.collaborator_permission(&repo(), value).await.unwrap();
            assert_eq!(got.permission, value);
        }
        for code in [403, 404, 500] {
            mock(
                "GET",
                &format!("/api/v1/repos/o/r/collaborators/u{code}/permission"),
            )
            .respond_with(ResponseTemplate::new(code).set_body_string("{}"))
            .expect(1)
            .mount(&server)
            .await;
            let err = c
                .collaborator_permission(&repo(), &format!("u{code}"))
                .await
                .unwrap_err();
            assert_eq!(err.status(), Some(code), "{err:?}");
        }
    }

    #[tokio::test]
    async fn collaborator_name_stays_one_path_segment() {
        let server = MockServer::start().await;
        mock(
            "GET",
            "/api/v1/repos/o/r/collaborators/a%2Fb%3Fc/permission",
        )
        .respond_with(ok(json!({"permission": "read"})))
        .expect(1)
        .mount(&server)
        .await;
        let c = client(server.uri());
        c.collaborator_permission(&repo(), "a/b?c").await.unwrap();
        let err = c.collaborator_permission(&repo(), "..").await.unwrap_err();
        assert!(matches!(err, ForgejoError::InvalidPath), "{err:?}");
    }

    #[tokio::test]
    async fn error_body_is_capped_and_hidden_from_display() {
        let err = status_of(ResponseTemplate::new(403).set_body_string("x".repeat(2000))).await;
        let ForgejoError::Status { status, body } = &err else {
            panic!("{err:?}")
        };
        assert_eq!((*status, body.len()), (403, 512));

        // 512 バイト目が複数バイト文字の途中（1 + 3 × 170 = 511）。
        let err =
            status_of(ResponseTemplate::new(403).set_body_string(format!("a{}", "あ".repeat(700))))
                .await;
        let ForgejoError::Status { status, body } = &err else {
            panic!("{err:?}")
        };
        assert_eq!(*status, 403);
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
        let ForgejoError::Status { body, .. } = err else {
            unreachable!()
        };
        assert!(body.contains("secret-in-body"));
    }

    #[tokio::test]
    async fn broken_json_on_success_is_decode() {
        let err = status_of(ResponseTemplate::new(200).set_body_string("{\"id\": 1, ")).await;
        assert!(matches!(err, ForgejoError::Decode(_)), "{err:?}");
        assert_eq!(err.status(), None);
        assert!(!format!("{err} {err:?}").contains(TOKEN));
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
    async fn cut_body_on_error_status_is_still_status() {
        let base = raw_server("HTTP/1.1 403 Forbidden\r\nContent-Length: 100\r\n\r\npartial").await;
        let err = client(base).current_user().await.unwrap_err();
        let ForgejoError::Status { status, body } = &err else {
            panic!("{err:?}")
        };
        assert_eq!((*status, body.as_str()), (403, "partial"));
    }

    #[tokio::test]
    async fn cut_body_on_success_is_transport() {
        let base = raw_server(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"id\": 1",
        )
        .await;
        let err = client(base).current_user().await.unwrap_err();
        assert!(matches!(err, ForgejoError::Transport(_)), "{err:?}");
        assert_eq!(err.status(), None);
    }

    fn small_file() -> Value {
        json!({"type": "file", "encoding": "base64", "content": "aGk=", "size": 2})
    }

    #[tokio::test]
    async fn file_contents_limited_reads_body_within_limit() {
        let server = MockServer::start().await;
        let body = serde_json::to_vec(&small_file()).unwrap();
        mock("GET", "/api/v1/repos/o/r/contents/a.md")
            .and(query_param("ref", "main"))
            .respond_with(ok(small_file()))
            .expect(1)
            .mount(&server)
            .await;
        // 上限ちょうどは通る。
        let f = client(server.uri())
            .file_contents_limited(&repo(), "a.md", "main", body.len())
            .await
            .unwrap();
        assert_eq!(f.content.as_deref(), Some("aGk="));
        assert_eq!(f.size, 2);
    }

    #[tokio::test]
    async fn file_contents_limited_rejects_large_content_length() {
        let server = MockServer::start().await;
        let body = serde_json::to_vec(&small_file()).unwrap();
        mock("GET", "/api/v1/repos/o/r/contents/a.md")
            .respond_with(ok(small_file()))
            .mount(&server)
            .await;
        let err = client(server.uri())
            .file_contents_limited(&repo(), "a.md", "main", body.len() - 1)
            .await
            .unwrap_err();
        assert!(
            matches!(err, ForgejoError::TooLarge { limit } if limit == body.len() - 1),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn file_contents_limited_does_not_read_body_over_content_length() {
        // 本文は宣言より短く切れている。読みに行けば Transport になる。
        let base = raw_server(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100000\r\n\r\n{\"type\"",
        )
        .await;
        let err = client(base)
            .file_contents_limited(&repo(), "a.md", "main", 1000)
            .await
            .unwrap_err();
        assert!(
            matches!(err, ForgejoError::TooLarge { limit: 1000 }),
            "{err:?}"
        );
    }

    /// `Content-Length` の無い応答。本文は 15 + 9 = 24 バイトの 2 チャンク。
    const CHUNKED_FILE: &str = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\nf\r\n{\"type\":\"file\",\r\n9\r\n\"size\":0}\r\n0\r\n\r\n";

    #[tokio::test]
    async fn file_contents_limited_rejects_large_chunked_body() {
        // 1 チャンク目（15）は上限内で、累計（24）が超える。
        let base = raw_server(CHUNKED_FILE).await;
        let err = client(base)
            .file_contents_limited(&repo(), "a.md", "main", 20)
            .await
            .unwrap_err();
        assert!(
            matches!(err, ForgejoError::TooLarge { limit: 20 }),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn file_contents_limited_reads_chunked_body_within_limit() {
        // 上限ちょうどは通る。
        let base = raw_server(CHUNKED_FILE).await;
        let f = client(base)
            .file_contents_limited(&repo(), "a.md", "main", 24)
            .await
            .unwrap();
        assert_eq!((f.kind.as_str(), f.size), ("file", 0));
    }

    #[tokio::test]
    async fn connection_failure_is_transport() {
        // 使い終えたポート。誰も待ち受けていない。
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let err = client(format!("http://{addr}"))
            .current_user()
            .await
            .unwrap_err();
        assert!(matches!(err, ForgejoError::Transport(_)), "{err:?}");
        assert!(!format!("{err} {err:?}").contains(TOKEN));
    }
}
