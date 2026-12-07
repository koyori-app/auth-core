//! Forgejo（セルフホスト）の OAuth ログインプロバイダー。

use anyhow::Error;
use async_trait::async_trait;
use auth_core::provider::{OAuthProvider, ProviderEndpoints, ProviderUserInfo};
use auth_core::url_guard::normalize_instance_url;
use reqwest::Client;
use serde::Deserialize;

pub const SLUG: &str = "forgejo";

/// Forgejo インスタンスの OAuth ログインプロバイダー。
#[derive(Debug, Clone)]
pub struct ForgejoProvider {
    instance_url: String,
}

impl ForgejoProvider {
    /// インスタンス URL を検証してから保持する。
    ///
    /// URL は利用者の入力が来うるので、プライベート IP やクラウドメタデータへ向いていないことを
    /// [`normalize_instance_url`] で確認する（SSRF 対策）。
    /// リダイレクトの先は検証しないので、要求に使う `reqwest::Client` はリダイレクトを追わない
    /// 設定（`redirect::Policy::none()`）にすること。
    ///
    /// ホスト名の URL は同期の名前解決をし、Tokio の中では `block_in_place` を使う。
    /// そのため、ホスト名を渡すなら Tokio の外かマルチスレッドのランタイムで呼ぶこと
    /// （current_thread のランタイムではパニックする）。IPv4 のリテラルは名前解決をしないので
    /// どのランタイムでも呼べる。IPv6 のリテラル（`https://[2606:4700::1111]`）は
    /// ホスト名と同じ名前解決の経路に進むので、ホスト名と同じ制約に従う。
    pub fn new(instance_url: &str) -> Result<Self, Error> {
        Ok(Self {
            instance_url: normalize_instance_url(instance_url)?,
        })
    }

    pub fn instance_url(&self) -> &str {
        &self.instance_url
    }
}

#[derive(Debug, Deserialize)]
struct ForgejoUser {
    id: i64,
    login: String,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    avatar_url: Option<String>,
}

#[async_trait]
impl OAuthProvider for ForgejoProvider {
    fn slug(&self) -> &str {
        SLUG
    }

    async fn endpoints(&self, _http: &Client) -> Result<ProviderEndpoints, Error> {
        let base = &self.instance_url;
        Ok(ProviderEndpoints {
            authorize_url: format!("{base}/login/oauth/authorize"),
            token_url: format!("{base}/login/oauth/access_token"),
            userinfo_url: format!("{base}/api/v1/user"),
            scopes: vec![],
            use_oidc_id_token: false,
        })
    }

    async fn fetch_user_info(
        &self,
        http: &Client,
        endpoints: &ProviderEndpoints,
        access_token: &str,
    ) -> Result<ProviderUserInfo, Error> {
        let user: ForgejoUser = http
            .get(&endpoints.userinfo_url)
            .bearer_auth(access_token)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;

        Ok(ProviderUserInfo {
            provider_user_id: user.id.to_string(),
            email: user.email,
            // Forgejo の /user はメールの確認状態を返さない。使う側が未確認として扱う。
            email_verified: None,
            username: user.login,
            avatar_url: user.avatar_url,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const TOKEN: &str = "secret-access-token";

    #[tokio::test]
    async fn endpoints_follow_instance_url_and_ask_no_scopes() {
        for (raw, base) in [
            ("https://1.1.1.1", "https://1.1.1.1"),
            ("https://1.1.1.1/", "https://1.1.1.1"),
            ("https://1.1.1.1/git/", "https://1.1.1.1/git"),
        ] {
            let provider = ForgejoProvider::new(raw).unwrap();
            assert_eq!(provider.slug(), "forgejo");
            assert_eq!(provider.instance_url(), base);
            let e = provider.endpoints(&Client::new()).await.unwrap();
            assert_eq!(e.authorize_url, format!("{base}/login/oauth/authorize"));
            assert_eq!(e.token_url, format!("{base}/login/oauth/access_token"));
            assert_eq!(e.userinfo_url, format!("{base}/api/v1/user"));
            assert!(e.scopes.is_empty());
            assert!(!e.use_oidc_id_token);
        }
    }

    #[test]
    fn new_rejects_private_metadata_and_plain_http_external() {
        for raw in [
            "https://192.168.1.1",
            "https://10.0.0.5",
            "https://169.254.169.254",
            "https://0.0.0.0",
            "http://1.1.1.1",
            "ftp://1.1.1.1",
            "not a url",
        ] {
            assert!(ForgejoProvider::new(raw).is_err(), "{raw}");
        }
        assert!(ForgejoProvider::new("https://1.1.1.1").is_ok());
        assert!(ForgejoProvider::new("http://127.0.0.1:3000").is_ok());
    }

    #[tokio::test]
    async fn ipv4_literal_new_works_inside_current_thread_runtime() {
        assert!(ForgejoProvider::new("https://1.1.1.1").is_ok());
        assert!(ForgejoProvider::new("https://192.168.1.1").is_err());
    }

    async fn fetch(response: ResponseTemplate) -> Result<ProviderUserInfo, Error> {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/git/api/v1/user"))
            .and(header("authorization", format!("Bearer {TOKEN}")))
            .respond_with(response)
            .expect(1)
            .mount(&server)
            .await;
        let provider = ForgejoProvider::new(&format!("{}/git", server.uri())).unwrap();
        let http = Client::new();
        let endpoints = provider.endpoints(&http).await.unwrap();
        provider.fetch_user_info(&http, &endpoints, TOKEN).await
    }

    #[tokio::test]
    async fn fetch_user_info_maps_the_user() {
        let user = fetch(ResponseTemplate::new(200).set_body_json(json!({
            "id": 42,
            "login": "nelly",
            "full_name": "Nelly",
            "email": "nelly@example.com",
            "avatar_url": "https://code.example/avatars/1",
        })))
        .await
        .unwrap();
        assert_eq!(user.provider_user_id, "42");
        assert_eq!(user.username, "nelly");
        assert_eq!(user.email.as_deref(), Some("nelly@example.com"));
        assert_eq!(user.email_verified, None);
        assert_eq!(
            user.avatar_url.as_deref(),
            Some("https://code.example/avatars/1")
        );
    }

    #[tokio::test]
    async fn fetch_user_info_fails_on_401() {
        let err = fetch(ResponseTemplate::new(401).set_body_json(json!({"message": "x"})))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("401"), "{err}");
        assert!(!format!("{err:#} {err:?}").contains(TOKEN));
    }
}
