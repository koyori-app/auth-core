//! GitLab の REST API（v4）の薄いクライアントと、API・Webhook の型。
//!
//! 置くのは、REST API の 1 呼び出し = 1 関数のクライアント、API と Webhook の型、
//! Webhook の署名（Standard Webhooks の形）の検証だけ。テナントやプロジェクトの状態、
//! 許可するインスタンスの一覧、再試行するかどうか、何ページまで読むか、
//! 利用側の型への正規化は使う側が持つ。
//!
//! 型は GitLab が返す値をそのまま持ち（`state` や `action` は文字列）、解釈しない。
//!
//! 機能は GitLab の Free の tier で使える API だけに絞る。承認のルールなど
//! Premium 以上の API は置かない。
//!
//! [`GitlabClient::new`] は渡された URL を検証しない。使う側は、検証済みの URL
//! （運用者が許可したインスタンス）だけを渡すこと（SSRF 対策は使う側の責任）。
//! 追った先は検証しないので、`reqwest::Client` はリダイレクトを追わない設定
//! （`redirect::Policy::none()`）で渡すこと。ページ送りは応答の URL を辿らず、
//! ページ番号（[`Page::next_page`]）で次の要求を組む。

mod client;
mod error;
mod types;
pub mod webhook;

pub use client::{GitlabAuth, GitlabClient, ProjectRef};
pub use error::GitlabError;
pub use types::*;
