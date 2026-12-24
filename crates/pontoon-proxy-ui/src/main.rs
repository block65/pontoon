//! The server: the page, its server functions, the stream of changes, and
//! body downloads, on the host's loopback.

#[cfg(feature = "ssr")]
mod serve {
    use std::convert::Infallible;
    use std::net::{IpAddr, SocketAddr};

    use axum::Router;
    use axum::extract::{Path, Request};
    use axum::http::header::{CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_TYPE, HOST};
    use axum::http::{HeaderValue, StatusCode, Uri};
    use axum::middleware::Next;
    use axum::response::sse::{Event, KeepAlive, Sse};
    use axum::response::{IntoResponse, Response};
    use axum::routing::get;
    use leptos::prelude::*;
    use leptos_axum::{LeptosRoutes, generate_route_list};
    use pontoon_proxy_ui::app::{App, shell};
    use pontoon_proxy_ui::model::BodyKind;
    use pontoon_proxy_ui::server;
    use tokio_stream::wrappers::BroadcastStream;
    use tokio_stream::wrappers::errors::BroadcastStreamRecvError;
    use tokio_stream::{Stream, StreamExt as _};

    /// Where the proxy serves its flows unless `PONTOON_PROXY_FLOWS` says otherwise.
    const DEFAULT_PROXY: &str = "127.0.0.1:3130";

    /// Whether the request names this server by address or as `localhost`. A
    /// page elsewhere that points its own name at this address (DNS rebinding)
    /// sends that name, and is refused what the same-origin policy would then
    /// give it.
    async fn named_by_address(request: Request, next: Next) -> Response {
        let named = request
            .headers()
            .get(HOST)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<axum::http::uri::Authority>().ok())
            .is_some_and(|authority| {
                let host = authority.host();
                host.eq_ignore_ascii_case("localhost")
                    || host
                        .trim_start_matches('[')
                        .trim_end_matches(']')
                        .parse::<IpAddr>()
                        .is_ok()
            });
        if named {
            next.run(request).await
        } else {
            (
                StatusCode::FORBIDDEN,
                "open this page by IP address or as localhost",
            )
                .into_response()
        }
    }

    /// The wasm, js and css keep their addresses across rebuilds: the browser
    /// asks before using a cached copy against a newer page.
    async fn revalidate_pkg(uri: Uri, mut response: Response) -> Response {
        if uri.path().starts_with("/pkg/") {
            response
                .headers_mut()
                .insert(CACHE_CONTROL, HeaderValue::from_static("no-cache"));
        }
        response
    }

    /// Every change, as server-sent events, to one page.
    async fn events() -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, StatusCode> {
        let changes = server::changes().map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let stream = BroadcastStream::new(changes).map(|change| {
            Ok(Event::default().data(match change {
                Ok(json) => json,
                // This page fell behind: it loads the flows again.
                Err(BroadcastStreamRecvError::Lagged(_)) => server::reset(),
            }))
        });
        Ok(Sse::new(stream).keep_alive(KeepAlive::default()))
    }

    /// One body as the proxy holds it: bytes a consumer or an upstream chose,
    /// saved, never shown as a page.
    async fn body(Path((id, body_kind)): Path<(u64, String)>) -> Response {
        let Some(body_kind) = BodyKind::from_name(&body_kind) else {
            return StatusCode::NOT_FOUND.into_response();
        };
        match server::blocking(move || server::body(id, body_kind)).await {
            Ok(bytes) => (
                [
                    (CONTENT_TYPE, "application/octet-stream".to_owned()),
                    (
                        CONTENT_DISPOSITION,
                        format!(
                            "attachment; filename=\"flow-{id}-{}.bin\"",
                            body_kind.name()
                        ),
                    ),
                    (CACHE_CONTROL, "no-store".to_owned()),
                ],
                bytes,
            )
                .into_response(),
            Err(error) => (StatusCode::NOT_FOUND, error.to_string()).into_response(),
        }
    }

    pub async fn run() -> anyhow::Result<()> {
        use anyhow::Context as _;
        tracing_subscriber::fmt()
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| "info".into()),
            )
            .init();
        let proxy: SocketAddr = std::env::var("PONTOON_PROXY_FLOWS")
            .unwrap_or_else(|_| DEFAULT_PROXY.to_owned())
            .parse()
            .context("PONTOON_PROXY_FLOWS must be an IP:port")?;
        server::start(proxy);

        let options = get_configuration(None)
            .context("no leptos configuration")?
            .leptos_options;
        let address = options.site_addr;
        let routes = generate_route_list(App);
        let app = Router::new()
            .route("/events", get(events))
            .route("/body/{id}/{body_kind}", get(body))
            .leptos_routes(&options, routes, {
                let options = options.clone();
                move || shell(options.clone())
            })
            .fallback(leptos_axum::file_and_error_handler(shell))
            .layer(axum::middleware::map_response(revalidate_pkg))
            .layer(axum::middleware::from_fn(named_by_address))
            .with_state(options);
        let listener = tokio::net::TcpListener::bind(address)
            .await
            .with_context(|| format!("cannot bind {address}"))?;
        tracing::info!("pontoon proxy UI on http://{address}, reading flows from {proxy}");
        axum::serve(listener, app.into_make_service()).await?;
        Ok(())
    }
}

#[cfg(feature = "ssr")]
#[tokio::main]
async fn main() -> anyhow::Result<()> {
    serve::run().await
}

#[cfg(not(feature = "ssr"))]
fn main() {}
