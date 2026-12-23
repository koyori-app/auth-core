//! Forgejo の Webhook の署名の検証とペイロードの型。
//!
//! 型は Forgejo が送るまま持つ（`action` は文字列）。どの action を処理するかは使う側が決める。

use chrono::{DateTime, Utc};
use hmac::{Hmac, KeyInit, Mac};
use serde::Deserialize;
use sha2::Sha256;
use subtle::ConstantTimeEq;

use crate::types::{Issue, PullRequest, User};

/// 本文の HMAC-SHA256（小文字の 16 進 64 桁）。
pub const SIGNATURE_HEADER: &str = "X-Forgejo-Signature";
pub const EVENT_HEADER: &str = "X-Forgejo-Event";
pub const DELIVERY_HEADER: &str = "X-Forgejo-Delivery";

/// `signature_hex` が `body` の HMAC-SHA256 と一致するかを定数時間で比べる。
///
/// Forgejo が送る形（小文字の 16 進 64 桁）以外は `false`。
pub fn verify_signature(secret: &[u8], signature_hex: &str, body: &[u8]) -> bool {
    let Some(expected) = decode_hex(signature_hex) else {
        return false;
    };
    let mut mac =
        <Hmac<Sha256> as KeyInit>::new_from_slice(secret).expect("HMAC accepts keys of any length");
    mac.update(body);
    mac.finalize().into_bytes().ct_eq(&expected).into()
}

fn decode_hex(s: &str) -> Option<[u8; 32]> {
    let s = s.as_bytes();
    if s.len() != 64 {
        return None;
    }
    let nibble = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let mut out = [0u8; 32];
    for (i, pair) in s.as_chunks::<2>().0.iter().enumerate() {
        out[i] = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    Some(out)
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct RepositoryPayload {
    pub id: i64,
    pub name: String,
    pub owner: User,
    pub html_url: String,
}

/// `push` イベント。
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct PushPayload {
    #[serde(rename = "ref")]
    pub ref_name: String,
    pub before: String,
    pub after: String,
    /// Forgejo が上限で切り詰めることがある（`total_commits` と比べる）。
    #[serde(default)]
    pub commits: Vec<PayloadCommit>,
    #[serde(default)]
    pub total_commits: i64,
    pub repository: RepositoryPayload,
    pub pusher: User,
    pub sender: User,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct PayloadCommit {
    pub id: String,
    pub message: String,
    pub url: String,
    pub author: PayloadUser,
    pub committer: PayloadUser,
    pub timestamp: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct PayloadUser {
    pub name: String,
    /// 対応するアカウントが無ければ空。
    #[serde(default)]
    pub username: String,
}

/// `pull_request` 系のイベント。
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct PullRequestPayload {
    /// `opened` / `synchronized` / `edited` / `closed` / `reopened` など
    pub action: String,
    pub number: i64,
    pub pull_request: PullRequest,
    pub repository: RepositoryPayload,
    pub sender: User,
}

/// `create` / `delete` イベント。
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct RefPayload {
    /// ブランチ名・タグ名（`refs/heads/` は付かない）
    #[serde(rename = "ref")]
    pub ref_name: String,
    /// `branch` / `tag`
    pub ref_type: String,
    pub repository: RepositoryPayload,
    pub sender: User,
}

/// `issues` イベント。
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct IssuePayload {
    pub action: String,
    pub issue: Issue,
    pub repository: RepositoryPayload,
    pub sender: User,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::de::DeserializeOwned;

    // RFC 4231 の試験ケース 2。
    const SECRET: &[u8] = b"Jefe";
    const BODY: &[u8] = b"what do ya want for nothing?";
    const SIGNATURE: &str = "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843";

    #[test]
    fn verify_signature_accepts_the_matching_signature() {
        assert!(verify_signature(SECRET, SIGNATURE, BODY));
    }

    #[test]
    fn verify_signature_rejects_everything_else() {
        let mut one_off = SIGNATURE.to_string();
        one_off.replace_range(63.., "4");
        let mut other_body = BODY.to_vec();
        other_body[0] ^= 1;
        assert!(!verify_signature(SECRET, &one_off, BODY));
        assert!(!verify_signature(b"jefe", SIGNATURE, BODY));
        assert!(!verify_signature(SECRET, SIGNATURE, &other_body));
        assert!(!verify_signature(SECRET, &SIGNATURE.to_uppercase(), BODY));
        assert!(!verify_signature(
            SECRET,
            &SIGNATURE.replace('5', "g"),
            BODY
        ));
        assert!(!verify_signature(SECRET, &SIGNATURE[..63], BODY));
        assert!(!verify_signature(SECRET, &format!("{SIGNATURE}0"), BODY));
        assert!(!verify_signature(SECRET, "", BODY));
        // 複数バイト文字で 64 バイトになる入力でもパニックしない。
        assert!(!verify_signature(
            SECRET,
            &format!("{}あ", "a".repeat(61)),
            BODY
        ));
        assert!(!verify_signature(
            SECRET,
            &format!("{}é", &SIGNATURE[..62]),
            BODY
        ));
    }

    // testdata は実機の配信記録ではなく、Forgejo の構造体（modules/structs の hook.go・
    // pull.go・issue.go・repo.go）の JSON の形から作った見本。値は架空。
    fn load<T: DeserializeOwned>(name: &str) -> T {
        let path = format!("{}/testdata/{name}", env!("CARGO_MANIFEST_DIR"));
        let raw = std::fs::read_to_string(&path).unwrap();
        serde_json::from_str(&raw).unwrap_or_else(|e| panic!("{name}: {e}"))
    }

    #[test]
    fn push_payload_reads() {
        let p: PushPayload = load("push.json");
        assert_eq!(p.ref_name, "refs/heads/main");
        assert_eq!(p.after, "3333333333333333333333333333333333333333");
        assert_eq!(p.total_commits, 1);
        assert_eq!(p.commits[0].author.username, "nelly");
        assert_eq!(p.repository.id, 17);
        assert_eq!(p.repository.owner.login, "koyori");
        assert_eq!(
            p.repository.html_url,
            "https://code.example/git/koyori/task"
        );
        assert_eq!(p.pusher.login, "nelly");
    }

    #[test]
    fn pull_request_payloads_read() {
        let opened: PullRequestPayload = load("pull_request_opened.json");
        assert_eq!(opened.action, "opened");
        assert_eq!(opened.number, 12);
        assert_eq!(opened.pull_request.head.ref_name, "feat/a");
        assert_eq!(opened.pull_request.head.repo.as_ref().unwrap().name, "task");
        assert!(!opened.pull_request.draft);

        let sync: PullRequestPayload = load("pull_request_synchronized.json");
        assert_eq!(sync.action, "synchronized");
        assert_eq!(sync.pull_request.head.repo, None);

        // draft の項目が無い。
        let edited: PullRequestPayload = load("pull_request_edited.json");
        assert_eq!(edited.action, "edited");
        assert!(!edited.pull_request.draft);
    }

    #[test]
    fn ref_and_issue_payloads_read() {
        let create: RefPayload = load("create.json");
        assert_eq!(
            (create.ref_name.as_str(), create.ref_type.as_str()),
            ("feat/a", "branch")
        );
        let delete: RefPayload = load("delete.json");
        assert_eq!(delete.ref_type, "branch");
        let issue: IssuePayload = load("issues.json");
        assert_eq!(issue.action, "opened");
        assert_eq!(issue.issue.number, 4);
        assert_eq!(issue.issue.body, "");
    }

    #[test]
    fn payload_without_repository_id_is_an_error() {
        let mut v: serde_json::Value = load("create.json");
        v["repository"].as_object_mut().unwrap().remove("id");
        assert!(serde_json::from_value::<RefPayload>(v).is_err());
    }
}
