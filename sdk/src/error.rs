use reqwest::StatusCode;
use thiserror::Error;

use crate::types::Acknowledgment;
pub use crate::ws_client::WsError;

#[derive(Error, Debug)]
pub enum SdkError {
    /// The server answered with a non-200 HTTP status. `code` is the stable
    /// machine code from the problem-details body when one was present;
    /// `retry_after` is the `Retry-After` header in seconds on 429/503.
    #[error("HTTP {status}: {detail}")]
    Api {
        status: StatusCode,
        code: Option<String>,
        detail: String,
        retry_after: Option<u64>,
    },

    /// The request was accepted over HTTP but the exchange rejected it, e.g.
    /// insufficient margin or bad price alignment.
    #[error("request rejected: {0:?}")]
    Rejected(Acknowledgment),

    #[error("http transport error: {0}")]
    Transport(#[from] reqwest::Error),

    #[error("websocket error: {0}")]
    Ws(#[from] Box<tokio_tungstenite::tungstenite::Error>),

    #[error("public feed error: {0}")]
    Feed(#[from] crate::ws_client::WsError),

    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("conversion error: {0}")]
    Conversion(String),

    #[error("configuration error: {0}")]
    Config(String),

    #[error("authentication failed: {0}")]
    Auth(String),

    #[error("protocol error: {0}")]
    Protocol(String),

    #[error("signing failed: {0}")]
    Signing(String),
}

impl From<tokio_tungstenite::tungstenite::Error> for SdkError {
    fn from(e: tokio_tungstenite::tungstenite::Error) -> Self {
        SdkError::Ws(Box::new(e))
    }
}

pub type Result<T> = std::result::Result<T, SdkError>;
