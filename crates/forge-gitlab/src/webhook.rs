//! GitLab の Webhook の署名の検証とペイロードの型。
//!
//! 署名は GitLab の文書（Webhooks の頁の「Verify the signature」と delivery headers の表、
//! project webhooks API の `signing_token`）に書かれた Standard Webhooks の形に従う。
//!
//! - 署名の token は `whsec_` の後に 32 バイトの鍵の base64 を続けた字。登録の要求で
//!   こちらから渡し、GitLab は応答に返さない。
//! - `webhook-signature` は `v1,{base64}` を空白で区切って並べた字。GitLab は今は一つだけ送るが、
//!   増えうる。どれか一つが合えば通す。
//! - 署名の対象は `{webhook-id}.{webhook-timestamp}.{body}`（`body` は受け取ったままの本文）。
//!   鍵は `whsec_` を剥いで base64 を解いたもの。HMAC-SHA256。
//! - `webhook-timestamp` は秒の Unix 時刻。
//!
//! 旧い秘密の字（`X-Gitlab-Token`）の比べは置かない。署名の無い受け取りは断ること。
//!
//! ペイロードの型は GitLab が送るまま持つ（`action` は文字列）。どの事象を処理するかは使う側が決める。

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use hmac::{Hmac, KeyInit, Mac};
use serde::Deserialize;
use sha2::Sha256;
use subtle::ConstantTimeEq;

pub const WEBHOOK_ID_HEADER: &str = "webhook-id";
pub const WEBHOOK_TIMESTAMP_HEADER: &str = "webhook-timestamp";
pub const WEBHOOK_SIGNATURE_HEADER: &str = "webhook-signature";
/// `Push Hook` / `Merge Request Hook` / `Note Hook` / `Issue Hook` など。
pub const EVENT_HEADER: &str = "X-Gitlab-Event";

/// `webhook-timestamp` の許し幅の既定（秒）。過去にも未来にも同じ幅を許す。
///
/// GitLab の文書は「新しいかを確かめよ」と書くだけで値を挙げない。5 分は
/// このクレートが選んだ値で、GitLab の文書の値ではない。
pub const DEFAULT_TOLERANCE_SECS: u64 = 300;

const TOKEN_PREFIX: &str = "whsec_";
const SIGNATURE_VERSION: &str = "v1,";

/// Webhook の署名の token（32 バイトの鍵）。表示と `Debug` に鍵を出さない。
#[derive(Clone)]
pub struct SigningToken([u8; 32]);

impl std::fmt::Debug for SigningToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SigningToken(<redacted>)")
    }
}

/// `whsec_{base64}` の形でない、または鍵が 32 バイトでない。
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("gitlab signing token must be whsec_ followed by a base64 32-byte key")]
pub struct InvalidSigningToken;

impl SigningToken {
    /// 鍵から作る。鍵は使う側が暗号論的な乱数で作ること。
    pub fn from_key(key: [u8; 32]) -> Self {
        Self(key)
    }

    /// `whsec_{base64}` を読む。
    pub fn parse(token: &str) -> Result<Self, InvalidSigningToken> {
        let encoded = token
            .strip_prefix(TOKEN_PREFIX)
            .ok_or(InvalidSigningToken)?;
        let key = STANDARD.decode(encoded).map_err(|_| InvalidSigningToken)?;
        let key: [u8; 32] = key.try_into().map_err(|_| InvalidSigningToken)?;
        Ok(Self(key))
    }

    /// 登録の要求に渡す `whsec_{base64}` の字。秘密なのでログに出さないこと。
    pub fn to_whsec(&self) -> String {
        format!("{TOKEN_PREFIX}{}", STANDARD.encode(self.0))
    }

    fn sign(&self, id: &str, timestamp: &str, body: &[u8]) -> [u8; 32] {
        let mut mac =
            <Hmac<Sha256> as KeyInit>::new_from_slice(&self.0).expect("HMAC accepts 32-byte keys");
        mac.update(id.as_bytes());
        mac.update(b".");
        mac.update(timestamp.as_bytes());
        mac.update(b".");
        mac.update(body);
        mac.finalize().into_bytes().into()
    }
}

/// 署名の検証の失敗。
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SignatureError {
    /// `webhook-timestamp` が秒の整数でない。
    #[error("webhook-timestamp is not an integer")]
    InvalidTimestamp,
    /// `webhook-timestamp` が許し幅より古い。
    #[error("webhook-timestamp is too old")]
    TooOld,
    /// `webhook-timestamp` が許し幅より未来。
    #[error("webhook-timestamp is too far in the future")]
    TooNew,
    /// どの署名も合わない（署名が無い・形が違う場合を含む）。
    #[error("no webhook signature matched")]
    Mismatch,
}

/// 受け取った Webhook の署名を確かめる。
///
/// `id`・`timestamp`・`signatures` は `webhook-id`・`webhook-timestamp`・
/// `webhook-signature` のヘッダーの値をそのまま渡す。`body` は受け取ったままの本文
/// （JSON として読む前のバイト列）。`now` は今の秒の Unix 時刻、`tolerance_secs` は
/// 過去と未来に許す幅（[`DEFAULT_TOLERANCE_SECS`]）。
///
/// 時刻を先に確かめ、次に `signatures` を空白で区切ったうち `v1,` の付くものを
/// base64 として解き、計算した HMAC と定数時間で比べる。どれか一つが合えば `Ok`。
pub fn verify_signature(
    token: &SigningToken,
    id: &str,
    timestamp: &str,
    signatures: &str,
    body: &[u8],
    now: i64,
    tolerance_secs: u64,
) -> Result<(), SignatureError> {
    if timestamp.is_empty() || !timestamp.bytes().all(|b| b.is_ascii_digit()) {
        return Err(SignatureError::InvalidTimestamp);
    }
    let sent: i64 = timestamp
        .parse()
        .map_err(|_| SignatureError::InvalidTimestamp)?;
    let tolerance = i64::try_from(tolerance_secs).unwrap_or(i64::MAX);
    if sent < now.saturating_sub(tolerance) {
        return Err(SignatureError::TooOld);
    }
    if sent > now.saturating_add(tolerance) {
        return Err(SignatureError::TooNew);
    }

    let expected = token.sign(id, timestamp, body);
    let mut matched = subtle::Choice::from(0);
    for candidate in signatures.split(' ') {
        let Some(encoded) = candidate.strip_prefix(SIGNATURE_VERSION) else {
            continue;
        };
        let Ok(decoded) = STANDARD.decode(encoded) else {
            continue;
        };
        if decoded.len() == expected.len() {
            matched |= expected.ct_eq(&decoded[..]);
        }
    }
    if bool::from(matched) {
        Ok(())
    } else {
        Err(SignatureError::Mismatch)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct PayloadUser {
    pub id: i64,
    pub username: String,
    #[serde(default)]
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct PayloadProject {
    pub id: i64,
    /// 入れ子の group を含む全体のパス。
    pub path_with_namespace: String,
    pub web_url: String,
}

/// `Push Hook`。
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct PushPayload {
    pub object_kind: String,
    #[serde(rename = "ref")]
    pub ref_name: String,
    pub before: String,
    pub after: String,
    #[serde(default)]
    pub checkout_sha: Option<String>,
    pub user_username: String,
    pub project: PayloadProject,
    /// 新しい方から最大 20 件（`total_commits_count` と比べる）。
    #[serde(default)]
    pub commits: Vec<PayloadCommit>,
    #[serde(default)]
    pub total_commits_count: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct PayloadCommit {
    pub id: String,
    pub message: String,
    pub url: String,
}

/// `Merge Request Hook`。
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct MergeRequestPayload {
    pub object_kind: String,
    pub user: PayloadUser,
    pub project: PayloadProject,
    pub object_attributes: MergeRequestAttributes,
    /// 変わった項目の前後。中身は事象によって違うので、そのまま持つ。
    #[serde(default)]
    pub changes: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct MergeRequestAttributes {
    pub id: i64,
    pub iid: i64,
    pub title: String,
    pub state: String,
    /// `open` / `close` / `reopen` / `update` / `approval` / `approved` / `unapproval` /
    /// `unapproved` / `merge` など。
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub draft: bool,
    pub source_branch: String,
    pub target_branch: String,
    pub url: String,
    #[serde(default)]
    pub last_commit: Option<PayloadCommit>,
    /// GitLab が自ら起こした事象か（push で承認が外れたときなど）。そうした事象にだけ付く。
    #[serde(default)]
    pub system: Option<bool>,
    #[serde(default)]
    pub system_action: Option<String>,
}

/// `Note Hook`。
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct NotePayload {
    pub object_kind: String,
    /// 機密の Issue への note は `confidential_note`。
    #[serde(default)]
    pub event_type: Option<String>,
    pub user: PayloadUser,
    pub project: PayloadProject,
    pub object_attributes: NoteAttributes,
    #[serde(default)]
    pub merge_request: Option<NoteTarget>,
    #[serde(default)]
    pub issue: Option<NoteTarget>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct NoteAttributes {
    pub id: i64,
    pub note: String,
    /// `MergeRequest` / `Issue` / `Commit` / `Snippet`
    pub noteable_type: String,
    #[serde(default)]
    pub system: bool,
    /// `create` / `update`
    #[serde(default)]
    pub action: Option<String>,
    pub url: String,
}

/// note の付いた MR か Issue の、照合に使う番号だけ。
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct NoteTarget {
    pub id: i64,
    pub iid: i64,
}

/// `Issue Hook`。
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct IssuePayload {
    pub object_kind: String,
    pub user: PayloadUser,
    pub project: PayloadProject,
    pub object_attributes: IssueAttributes,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct IssueAttributes {
    pub id: i64,
    pub iid: i64,
    pub title: String,
    #[serde(default)]
    pub description: Option<String>,
    pub state: String,
    /// `open` / `close` / `reopen` / `update`
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub confidential: bool,
    /// work item の種別。Issue は `Issue`（`Task`・`Incident` なども同じ事象で届く）。
    #[serde(rename = "type", default)]
    pub kind: Option<String>,
    pub url: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::de::DeserializeOwned;

    const KEY: [u8; 32] = [7u8; 32];
    const ID: &str = "msg_2KWPBgLlAfxdpx2AI54pPJ85f4W";
    const NOW: i64 = 1_765_000_000;
    const BODY: &[u8] = br#"{"object_kind":"push"}"#;

    fn token() -> SigningToken {
        SigningToken::from_key(KEY)
    }

    /// 文書の手順（`{id}.{timestamp}.{body}` の HMAC-SHA256 を base64 にして `v1,` を付ける）を
    /// クレートの実装とは別に組んだ署名。
    fn reference_signature(key: &[u8], id: &str, timestamp: &str, body: &[u8]) -> String {
        let mut message = format!("{id}.{timestamp}.").into_bytes();
        message.extend_from_slice(body);
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key).unwrap();
        mac.update(&message);
        format!("v1,{}", STANDARD.encode(mac.finalize().into_bytes()))
    }

    fn signed(timestamp: i64) -> (String, String) {
        let ts = timestamp.to_string();
        let sig = reference_signature(&KEY, ID, &ts, BODY);
        (ts, sig)
    }

    fn verify(ts: &str, sigs: &str, body: &[u8]) -> Result<(), SignatureError> {
        verify_signature(&token(), ID, ts, sigs, body, NOW, DEFAULT_TOLERANCE_SECS)
    }

    #[test]
    fn accepts_the_matching_signature() {
        let (ts, sig) = signed(NOW);
        assert_eq!(verify(&ts, &sig, BODY), Ok(()));
    }

    /// 別の実装（Python の `hmac` と `base64`）で文書の手順どおりに作った署名と、
    /// その鍵の `whsec_` の字。この crate の HMAC の組み方に依らない値で確かめる。
    #[test]
    fn matches_a_vector_from_an_independent_implementation() {
        let token =
            SigningToken::parse("whsec_BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=").unwrap();
        assert_eq!(token.0, KEY);
        let result = verify_signature(
            &token,
            ID,
            "1765000000",
            "v1,1t2i5Z+5gaQ4EWHykVD8dClvWH0EJ/0L/NFtZggP5nY=",
            BODY,
            NOW,
            DEFAULT_TOLERANCE_SECS,
        );
        assert_eq!(result, Ok(()));
    }

    #[test]
    fn rejects_a_wrong_signature() {
        let (ts, sig) = signed(NOW);
        let other_key = reference_signature(&[8u8; 32], ID, &ts, BODY);
        assert_eq!(verify(&ts, &other_key, BODY), Err(SignatureError::Mismatch));
        // 署名の対象の id が違う。
        let other_id = reference_signature(&KEY, "msg_other", &ts, BODY);
        assert_eq!(verify(&ts, &other_id, BODY), Err(SignatureError::Mismatch));
        // 版の字が違う。
        let v2 = sig.replacen("v1,", "v2,", 1);
        assert_eq!(verify(&ts, &v2, BODY), Err(SignatureError::Mismatch));
        // base64 の最後の字を変える。
        let mut flipped = sig.clone();
        let last = flipped.pop().unwrap();
        flipped.push(if last == 'A' { 'B' } else { 'A' });
        assert_eq!(verify(&ts, &flipped, BODY), Err(SignatureError::Mismatch));
        for broken in ["", " ", "v1,", "v1,!!!", &sig[3..], "v1,AAAA"] {
            assert_eq!(
                verify(&ts, broken, BODY),
                Err(SignatureError::Mismatch),
                "{broken:?}"
            );
        }
    }

    #[test]
    fn rejects_a_body_one_byte_off() {
        let (ts, sig) = signed(NOW);
        let mut body = BODY.to_vec();
        body[2] ^= 1;
        assert_eq!(verify(&ts, &sig, &body), Err(SignatureError::Mismatch));
        // 末尾に 1 バイト足す。
        let mut longer = BODY.to_vec();
        longer.push(b' ');
        assert_eq!(verify(&ts, &sig, &longer), Err(SignatureError::Mismatch));
    }

    #[test]
    fn rejects_old_and_future_timestamps_at_the_tolerance_edge() {
        let tol = DEFAULT_TOLERANCE_SECS as i64;
        for (sent, expected) in [
            (NOW - tol, Ok(())),
            (NOW - tol - 1, Err(SignatureError::TooOld)),
            (NOW + tol, Ok(())),
            (NOW + tol + 1, Err(SignatureError::TooNew)),
        ] {
            let (ts, sig) = signed(sent);
            assert_eq!(verify(&ts, &sig, BODY), expected, "{sent}");
        }
    }

    #[test]
    fn timestamp_is_checked_before_the_signature() {
        // 署名が誤っていても、古い時刻は TooOld として先に断る。
        let (_, sig) = signed(NOW);
        let old = (NOW - 10_000).to_string();
        assert_eq!(verify(&old, &sig, BODY), Err(SignatureError::TooOld));
    }

    #[test]
    fn rejects_non_integer_timestamps() {
        let (_, sig) = signed(NOW);
        for ts in [
            "",
            "-1",
            "+1765000000",
            "1765000000.0",
            " 1765000000",
            "1e9",
            "99999999999999999999",
        ] {
            assert_eq!(
                verify(ts, &sig, BODY),
                Err(SignatureError::InvalidTimestamp),
                "{ts:?}"
            );
        }
    }

    #[test]
    fn accepts_when_any_of_several_signatures_matches() {
        let (ts, good) = signed(NOW);
        let bad = reference_signature(&[9u8; 32], ID, &ts, BODY);
        for header in [
            format!("{bad} {good}"),
            format!("{good} {bad}"),
            format!("v2,abc {bad} {good}"),
        ] {
            assert_eq!(verify(&ts, &header, BODY), Ok(()), "{header}");
        }
        assert_eq!(
            verify(&ts, &format!("{bad} {bad}"), BODY),
            Err(SignatureError::Mismatch)
        );
    }

    #[test]
    fn signing_token_round_trips_and_rejects_other_shapes() {
        let t = token();
        let whsec = t.to_whsec();
        assert!(whsec.starts_with("whsec_"));
        assert_eq!(SigningToken::parse(&whsec).unwrap().0, KEY);
        let body = STANDARD.encode(KEY);
        for bad in [
            body.clone(),                                    // 接頭辞が無い
            format!("WHSEC_{body}"),                         // 接頭辞の大小が違う
            format!("whsec_{}", STANDARD.encode([1u8; 31])), // 31 バイト
            format!("whsec_{}", STANDARD.encode([1u8; 33])), // 33 バイト
            "whsec_!!!".into(),
            "whsec_".into(),
        ] {
            assert_eq!(
                SigningToken::parse(&bad).unwrap_err(),
                InvalidSigningToken,
                "{bad}"
            );
        }
    }

    #[test]
    fn debug_hides_the_signing_key() {
        let t = token();
        let shown = format!("{t:?}");
        assert!(!shown.contains(&STANDARD.encode(KEY)), "{shown}");
        assert!(shown.contains("<redacted>"), "{shown}");
    }

    // testdata は実機の配信記録ではなく、GitLab の文書（Webhook events の頁）の見本の形から
    // 作った見本。値は架空。
    fn load<T: DeserializeOwned>(name: &str) -> T {
        let path = format!("{}/testdata/{name}", env!("CARGO_MANIFEST_DIR"));
        let raw = std::fs::read_to_string(&path).unwrap();
        serde_json::from_str(&raw).unwrap_or_else(|e| panic!("{name}: {e}"))
    }

    #[test]
    fn push_payload_reads() {
        let p: PushPayload = load("push.json");
        assert_eq!(p.object_kind, "push");
        assert_eq!(p.ref_name, "refs/heads/main");
        assert_eq!(p.after, "2222222222222222222222222222222222222222");
        assert_eq!(p.total_commits_count, 1);
        assert_eq!(p.commits[0].id, "2222222222222222222222222222222222222222");
        assert_eq!(p.project.id, 15);
        assert_eq!(p.project.path_with_namespace, "group/sub/app");
    }

    #[test]
    fn merge_request_payloads_read() {
        let opened: MergeRequestPayload = load("merge_request_open.json");
        let a = &opened.object_attributes;
        assert_eq!((a.iid, a.action.as_deref()), (3, Some("open")));
        assert!(a.draft);
        assert_eq!(a.system, None);
        assert_eq!(
            a.last_commit.as_ref().unwrap().id,
            "3333333333333333333333333333333333333333"
        );

        let reset: MergeRequestPayload = load("merge_request_unapproved_system.json");
        let a = &reset.object_attributes;
        assert_eq!(a.action.as_deref(), Some("unapproved"));
        assert_eq!(a.system, Some(true));
        assert_eq!(a.system_action.as_deref(), Some("approvals_reset_on_push"));
        assert!(!a.draft);
    }

    #[test]
    fn note_and_issue_payloads_read() {
        let note: NotePayload = load("note_merge_request.json");
        assert_eq!(note.object_attributes.noteable_type, "MergeRequest");
        assert_eq!(note.merge_request.as_ref().unwrap().iid, 3);
        assert_eq!(note.issue, None);

        let issue: IssuePayload = load("issue_open.json");
        let a = &issue.object_attributes;
        assert_eq!((a.iid, a.state.as_str()), (4, "opened"));
        assert_eq!(a.kind.as_deref(), Some("Issue"));
        assert!(!a.confidential);
        assert_eq!(a.description, None);
    }

    #[test]
    fn payload_without_project_id_is_an_error() {
        let mut v: serde_json::Value = load("push.json");
        v["project"].as_object_mut().unwrap().remove("id");
        assert!(serde_json::from_value::<PushPayload>(v).is_err());
    }
}
