//! Forgejo の REST API の薄いクライアントと、API・Webhook の型。
//!
//! 置くのは、REST API の 1 呼び出し = 1 関数のクライアント、API と Webhook の型、
//! Webhook の署名の検証だけ。テナントやプロジェクトの状態、許可するインスタンスの一覧、
//! 再試行と恒久エラーの判定、何ページまで読むか、利用側の型への正規化は使う側が持つ。
//!
//! 型は Forgejo が返す値をそのまま持ち（`action` や `state` は文字列）、解釈しない。
//!
//! [`ForgejoClient::new`] は渡された URL を検証しない。使う側は、検証済みの URL
//! （運用者が許可したインスタンス）だけを渡すこと（SSRF 対策は使う側の責任）。
//! 追った先は検証しないので、`reqwest::Client` はリダイレクトを追わない設定
//! （`redirect::Policy::none()`）で渡すこと。

mod client;
mod error;
mod types;
pub mod webhook;

pub use client::{ForgejoAuth, ForgejoClient};
pub use error::ForgejoError;
pub use types::*;
