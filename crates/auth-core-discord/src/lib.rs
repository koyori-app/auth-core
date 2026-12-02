//! Discord の OAuth プロバイダー。

use anyhow::Error;
use async_trait::async_trait;
use auth_core::provider::{OAuthProvider, ProviderEndpoints, ProviderUserInfo};
use reqwest::Client;
use reqwest::header::ACCEPT;
use serde::Deserialize;

pub const SLUG: &str = "discord";

/// Discord の OAuth プロバイダー。
///
/// `identify` だけを要求するので、メールアドレスは取れない。
/// Discord の API は User-Agent を求めるため、渡す [`Client`] に設定しておくこと。
#[derive(Debug, Clone, Copy, Default)]
pub struct DiscordProvider;

#[derive(Debug, Deserialize)]
struct DiscordUser {
    /// snowflake。u64 の文字列で届く。
    id: String,
    username: String,
}

#[async_trait]
impl OAuthProvider for DiscordProvider {
    fn slug(&self) -> &str {
        SLUG
    }

    async fn endpoints(&self, _http: &Client) -> Result<ProviderEndpoints, Error> {
        Ok(ProviderEndpoints {
            authorize_url: "https://discord.com/oauth2/authorize".to_string(),
            token_url: "https://discord.com/api/oauth2/token".to_string(),
            userinfo_url: "https://discord.com/api/v10/users/@me".to_string(),
            scopes: vec!["identify"],
            use_oidc_id_token: false,
        })
    }

    async fn fetch_user_info(
        &self,
        http: &Client,
        endpoints: &ProviderEndpoints,
        access_token: &str,
    ) -> Result<ProviderUserInfo, Error> {
        let user: DiscordUser = http
            .get(&endpoints.userinfo_url)
            .bearer_auth(access_token)
            .header(ACCEPT, "application/json")
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;

        // 空の ID は別人どうしを同じアカウントとして扱わせる。
        anyhow::ensure!(!user.id.is_empty(), "discord user id is empty");
        anyhow::ensure!(!user.username.is_empty(), "discord username is empty");

        Ok(ProviderUserInfo {
            provider_user_id: user.id,
            email: None,
            email_verified: None,
            username: user.username,
            avatar_url: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    use std::time::Duration;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const TOKEN: &str = "secret-access-token";

    async fn fetch_from(base: &str, http: &Client) -> Result<ProviderUserInfo, Error> {
        let endpoints = ProviderEndpoints {
            userinfo_url: format!("{base}/users/@me"),
            ..DiscordProvider.endpoints(http).await.unwrap()
        };
        DiscordProvider
            .fetch_user_info(http, &endpoints, TOKEN)
            .await
    }

    async fn fetch(response: ResponseTemplate) -> Result<ProviderUserInfo, Error> {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/users/@me"))
            .and(header("authorization", format!("Bearer {TOKEN}")))
            .and(header("accept", "application/json"))
            .respond_with(response)
            .expect(1)
            .mount(&server)
            .await;
        let http = Client::builder()
            .timeout(Duration::from_millis(500))
            .build()
            .unwrap();
        fetch_from(&server.uri(), &http).await
    }

    async fn fetch_json(body: Value) -> Result<ProviderUserInfo, Error> {
        fetch(ResponseTemplate::new(200).set_body_json(body)).await
    }

    fn assert_no_token(err: Error) {
        assert!(!format!("{err:#} {err:?}").contains(TOKEN));
    }

    #[tokio::test]
    async fn endpoints_are_fixed_and_ask_only_for_identify() {
        let e = DiscordProvider.endpoints(&Client::new()).await.unwrap();
        assert_eq!(DiscordProvider.slug(), "discord");
        assert_eq!(e.authorize_url, "https://discord.com/oauth2/authorize");
        assert_eq!(e.token_url, "https://discord.com/api/oauth2/token");
        assert_eq!(e.userinfo_url, "https://discord.com/api/v10/users/@me");
        assert_eq!(e.scopes, ["identify"]);
        assert!(!e.use_oidc_id_token);
    }

    #[tokio::test]
    async fn keeps_the_snowflake_as_a_string_and_ignores_email() {
        // u64 の最大値。f64 や i64 を経由すると値が変わる。
        let user = fetch_json(json!({
            "id": "18446744073709551615",
            "username": "nelly",
            "email": "nelly@example.com",
            "verified": true,
            "avatar": null,
            "global_name": "Nelly",
        }))
        .await
        .unwrap();

        assert_eq!(user.provider_user_id, "18446744073709551615");
        assert_eq!(user.username, "nelly");
        assert_eq!(user.email, None);
        assert_eq!(user.email_verified, None);
        assert_eq!(user.avatar_url, None);
    }

    #[tokio::test]
    async fn renaming_does_not_change_the_id() {
        let before = fetch_json(json!({"id": "42", "username": "old"}))
            .await
            .unwrap();
        let after = fetch_json(json!({"id": "42", "username": "new"}))
            .await
            .unwrap();
        assert_eq!(before.provider_user_id, after.provider_user_id);
        assert_ne!(before.username, after.username);
    }

    #[tokio::test]
    async fn rejects_a_user_without_id_or_username() {
        for body in [
            json!({"id": "", "username": "nelly"}),
            json!({"username": "nelly"}),
            json!({"id": 42, "username": "nelly"}),
            json!({"id": "42", "username": ""}),
            json!({"id": "42"}),
        ] {
            assert_no_token(fetch_json(body.clone()).await.expect_err(&body.to_string()));
        }
    }

    #[tokio::test]
    async fn rejects_invalid_json_and_error_statuses() {
        assert_no_token(
            fetch(ResponseTemplate::new(200).set_body_string("<html>"))
                .await
                .unwrap_err(),
        );
        for status in [401, 429, 500] {
            let body = json!({"id": "42", "username": "nelly"});
            let err = fetch(ResponseTemplate::new(status).set_body_json(body))
                .await
                .unwrap_err();
            assert!(err.to_string().contains(&status.to_string()), "{err}");
            assert_no_token(err);
        }
    }

    #[tokio::test]
    async fn propagates_timeout_and_connection_failure() {
        let slow = ResponseTemplate::new(200)
            .set_body_json(json!({"id": "42", "username": "nelly"}))
            .set_delay(Duration::from_secs(5));
        assert_no_token(fetch(slow).await.unwrap_err());

        // 使い終えたポート。誰も待ち受けていない。
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        assert_no_token(
            fetch_from(&format!("http://{addr}"), &Client::new())
                .await
                .unwrap_err(),
        );
    }
}
