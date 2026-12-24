//! Server functions: what the page asks the server, which asks the proxy.

// REASON: in the browser build `#[server]` writes each function's body, a request with no await of its own.
#![allow(clippy::unused_async_trait_impl)]

use leptos::prelude::*;

use crate::model::{BodyKind, BodyView, Snapshot};

/// Every flow the proxy holds.
///
/// # Errors
/// The proxy does not answer.
#[server(endpoint = "flows")]
pub async fn get_flows() -> Result<Snapshot, ServerFnError> {
    crate::server::blocking(crate::server::snapshot).await
}

/// What the proxy holds of flow `id`'s `body_kind` body, ready to show.
///
/// # Errors
/// The proxy does not answer, or no longer holds the flow.
#[server(endpoint = "body")]
pub async fn get_body(id: u64, body_kind: BodyKind) -> Result<BodyView, ServerFnError> {
    crate::server::blocking(move || crate::server::body_view(id, body_kind)).await
}
