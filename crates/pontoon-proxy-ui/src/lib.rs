//! A web page of the requests through a pontoon proxy. The server is a client
//! of the proxy's flow protocol (the `pontoon-proxy-proto` crate) and holds
//! nothing itself; the page is told of each change as the proxy tells the server.

pub mod api;
pub mod app;
pub mod model;
#[cfg(feature = "ssr")]
pub mod server;

/// Take over the server-rendered page in the browser.
#[cfg(feature = "hydrate")]
#[wasm_bindgen::prelude::wasm_bindgen]
pub fn hydrate() {
    console_error_panic_hook::set_once();
    leptos::mount::hydrate_body(app::App);
}
