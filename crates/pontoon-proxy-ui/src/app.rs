//! The page: the list of flows, live, and one flow in full beside it.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use leptos::prelude::*;
use leptos::task::spawn_local;
use leptos_meta::{MetaTags, Stylesheet, Title, provide_meta_context};

use crate::api::{get_body, get_flows};
use crate::model::{BodyInfo, BodyKind, BodyView, Change, FlowView};

/// How often a body that is still arriving is fetched again.
const BODY_REFRESH: Duration = Duration::from_millis(250);

/// The document the server renders around [`App`].
#[must_use]
pub fn shell(options: LeptosOptions) -> impl IntoView {
    view! {
        <!DOCTYPE html>
        <html lang="en">
            <head>
                <meta charset="utf-8" />
                <meta name="viewport" content="width=device-width, initial-scale=1" />
                <AutoReload options=options.clone() />
                <HydrationScripts options />
                <MetaTags />
            </head>
            <body>
                <App />
            </body>
        </html>
    }
}

/// The page's connection to the server's stream of changes.
// REASON: the stream of changes is followed in the browser build only.
#[cfg_attr(not(feature = "hydrate"), allow(dead_code))]
#[derive(Clone, Copy, PartialEq, Eq)]
enum Link {
    Connecting,
    Live,
    Reconnecting,
}

impl Link {
    const fn label(self) -> &'static str {
        match self {
            Self::Connecting => "connecting",
            Self::Live => "live",
            Self::Reconnecting => "reconnecting",
        }
    }
}

/// How a body is shown.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Pretty,
    Raw,
    Hex,
}

/// The page's state. Each flow has a signal of its own, so a change to one
/// redraws that flow's row and nothing else.
// REASON: flows are loaded and applied in the browser build only.
#[cfg_attr(not(feature = "hydrate"), allow(dead_code))]
#[derive(Clone, Copy)]
struct Ui {
    flows: RwSignal<BTreeMap<u64, ArcRwSignal<FlowView>>>,
    /// The run of the proxy the flows are from.
    instance: RwSignal<Option<u64>>,
    capture_bodies: RwSignal<bool>,
    link: RwSignal<Link>,
    /// Why the flows could not be loaded, when they could not.
    problem: RwSignal<Option<String>>,
    selected: RwSignal<Option<u64>>,
    tab: RwSignal<BodyKind>,
    mode: RwSignal<Mode>,
    filter: RwSignal<String>,
    consumer: RwSignal<String>,
    follow: RwSignal<bool>,
    /// Flows up to this one are hidden by Clear.
    cleared: RwSignal<u64>,
    /// The flow the address named when the page opened, until it is shown.
    named: StoredValue<Option<u64>>,
}

// REASON: flows are loaded and applied in the browser build only.
#[cfg_attr(not(feature = "hydrate"), allow(dead_code))]
impl Ui {
    fn new() -> Self {
        Self {
            flows: RwSignal::new(BTreeMap::new()),
            instance: RwSignal::new(None),
            capture_bodies: RwSignal::new(true),
            link: RwSignal::new(Link::Connecting),
            problem: RwSignal::new(None),
            selected: RwSignal::new(None),
            tab: RwSignal::new(BodyKind::Request),
            mode: RwSignal::new(Mode::Pretty),
            filter: RwSignal::new(String::new()),
            consumer: RwSignal::new(String::new()),
            follow: RwSignal::new(true),
            cleared: RwSignal::new(0),
            named: StoredValue::new(None),
        }
    }

    /// Whether the filters show `flow`.
    fn visible(self, flow: &FlowView) -> bool {
        if flow.id <= self.cleared.get() {
            return false;
        }
        let consumer = self.consumer.get();
        if !consumer.is_empty() && flow.consumer.as_deref() != Some(consumer.as_str()) {
            return false;
        }
        let filter = self.filter.get().to_lowercase();
        if filter.trim().is_empty() {
            return true;
        }
        let text = format!(
            "{} {} {} {} {} {}",
            flow.consumer.as_deref().unwrap_or(""),
            flow.method,
            flow.url(),
            flow.status
                .map_or_else(String::new, |status| status.to_string()),
            flow.denied.as_deref().unwrap_or(""),
            flow.error.as_deref().unwrap_or(""),
        )
        .to_lowercase();
        filter.split_whitespace().all(|word| text.contains(word))
    }

    /// Take `flow` when it is newer than the copy held.
    fn take(self, flow: FlowView) {
        let held = self
            .flows
            .with_untracked(|flows| flows.get(&flow.id).cloned());
        match held {
            Some(held) => {
                if held.with_untracked(|held| held.revision < flow.revision) {
                    held.set(flow);
                }
            }
            None => self.flows.update(|flows| {
                flows.insert(flow.id, ArcRwSignal::new(flow));
            }),
        }
    }

    /// Forget the flows before `first`, which the proxy no longer holds.
    fn trim(self, first: u64) {
        if self
            .flows
            .with_untracked(|flows| flows.keys().next().is_some_and(|id| *id < first))
        {
            self.flows.update(|flows| *flows = flows.split_off(&first));
        }
        if self.selected.get_untracked().is_some_and(|id| id < first) {
            self.select(None);
        }
    }

    fn apply(self, change: Change) {
        match change {
            Change::Flow { flow } => self.take(*flow),
            Change::Progress {
                id,
                body_kind,
                size,
                held,
            } => {
                let flow = self.flows.with_untracked(|flows| flows.get(&id).cloned());
                if let Some(flow) = flow {
                    flow.update(|flow| {
                        let body = match body_kind {
                            BodyKind::Request => &mut flow.request,
                            BodyKind::Response => &mut flow.response,
                        };
                        body.size = size;
                        body.held = held;
                    });
                }
            }
            Change::Trimmed { first } => self.trim(first),
            Change::Reset => self.load(),
        }
    }

    /// Load every flow the proxy holds.
    fn load(self) {
        spawn_local(async move {
            match get_flows().await {
                Ok(snapshot) => {
                    self.problem.set(None);
                    // Another run of the proxy numbers its flows from one again.
                    if self.instance.get_untracked() != Some(snapshot.instance) {
                        self.flows.set(BTreeMap::new());
                        self.cleared.set(0);
                        self.selected.set(None);
                        self.instance.set(Some(snapshot.instance));
                    }
                    self.capture_bodies.set(snapshot.capture_bodies);
                    if let Some(first) = snapshot.flows.first() {
                        self.trim(first.id);
                    }
                    for flow in snapshot.flows {
                        self.take(flow);
                    }
                    if let Some(id) = self.named.get_value() {
                        self.named.set_value(None);
                        if self.flows.with_untracked(|flows| flows.contains_key(&id)) {
                            self.selected.set(Some(id));
                        }
                    }
                }
                Err(error) => self.problem.set(Some(error.to_string())),
            }
        });
    }

    /// Show flow `id` beside the list, or none; the address names it, so a
    /// reload or a link shows it again.
    fn select(self, id: Option<u64>) {
        self.selected.set(id);
        self.address();
    }

    fn show(self, tab: BodyKind) {
        self.tab.set(tab);
        self.address();
    }

    // REASON: only the browser build has an address to set.
    #[cfg_attr(not(feature = "hydrate"), allow(clippy::unused_self))]
    fn address(self) {
        #[cfg(feature = "hydrate")]
        if let Some(window) = web_sys::window() {
            let hash = self
                .selected
                .get_untracked()
                .map_or_else(String::new, |id| {
                    format!("{id}/{}", self.tab.get_untracked().name())
                });
            let _ = window.location().set_hash(&hash);
        }
    }

    fn clear(self) {
        let last = self
            .flows
            .with_untracked(|flows| flows.keys().next_back().copied().unwrap_or(0));
        self.cleared.set(last);
        self.select(None);
    }
}

/// Follow the server's changes, loading the flows whenever the stream opens.
#[cfg(feature = "hydrate")]
fn connect(ui: Ui) {
    use wasm_bindgen::JsCast as _;
    use wasm_bindgen::closure::Closure;

    if let Some(window) = web_sys::window()
        && let Ok(hash) = window.location().hash()
    {
        let mut parts = hash.trim_start_matches('#').split('/');
        ui.named
            .set_value(parts.next().and_then(|id| id.parse().ok()));
        if let Some(tab) = parts.next().and_then(BodyKind::from_name) {
            ui.tab.set(tab);
        }
    }
    let Ok(source) = web_sys::EventSource::new("/events") else {
        ui.problem
            .set(Some("this browser cannot follow the changes".to_owned()));
        return;
    };
    let opened = Closure::<dyn FnMut()>::new(move || {
        ui.link.set(Link::Live);
        ui.load();
    });
    source.set_onopen(Some(opened.as_ref().unchecked_ref()));
    opened.forget();
    let failed = Closure::<dyn FnMut()>::new(move || ui.link.set(Link::Reconnecting));
    source.set_onerror(Some(failed.as_ref().unchecked_ref()));
    failed.forget();
    let told =
        Closure::<dyn FnMut(web_sys::MessageEvent)>::new(move |message: web_sys::MessageEvent| {
            if let Some(json) = message.data().as_string()
                && let Ok(change) = serde_json::from_str::<Change>(&json)
            {
                ui.apply(change);
            }
        });
    source.set_onmessage(Some(told.as_ref().unchecked_ref()));
    told.forget();
}

fn size(bytes: u64) -> String {
    // REASON: a size shown to one decimal place.
    #[allow(clippy::cast_precision_loss)]
    let exact = bytes as f64;
    match bytes {
        0 => "0".to_owned(),
        1..1024 => format!("{bytes} B"),
        1024..1_048_576 => format!("{:.1} kB", exact / 1024.0),
        _ => format!("{:.1} MB", exact / 1_048_576.0),
    }
}

fn took(ms: Option<u64>) -> String {
    match ms {
        None => String::new(),
        Some(ms @ 0..1000) => format!("{ms} ms"),
        // REASON: a duration shown to two decimal places.
        #[allow(clippy::cast_precision_loss)]
        Some(ms) => format!("{:.2} s", ms as f64 / 1000.0),
    }
}

/// The local time of day at `ms` since the Unix epoch; known in the browser only.
fn clock(ms: u64) -> String {
    #[cfg(feature = "hydrate")]
    {
        // REASON: a JavaScript date is a float of milliseconds.
        #[allow(clippy::cast_precision_loss)]
        let at = js_sys::Date::new(&wasm_bindgen::JsValue::from_f64(ms as f64));
        format!(
            "{:02}:{:02}:{:02}.{:03}",
            at.get_hours(),
            at.get_minutes(),
            at.get_seconds(),
            at.get_milliseconds()
        )
    }
    #[cfg(not(feature = "hydrate"))]
    {
        let _ = ms;
        String::new()
    }
}

fn status(flow: &FlowView) -> String {
    match (&flow.error, flow.status) {
        (Some(_), _) => "failed".to_owned(),
        (None, Some(status)) => status.to_string(),
        (None, None) => "…".to_owned(),
    }
}

fn tone(flow: &FlowView) -> &'static str {
    match (flow.denied.is_some() || flow.error.is_some(), flow.status) {
        (true, _) | (false, Some(500..)) => "bad",
        (false, Some(400..)) => "warn",
        (false, Some(_)) => "ok",
        (false, None) => "muted",
    }
}

/// The page.
// REASON: `#[component]` writes the function clippy sees, and drops the attribute.
#[allow(clippy::must_use_candidate)]
#[component]
pub fn App() -> impl IntoView {
    provide_meta_context();
    let ui = Ui::new();
    provide_context(ui);
    // In the browser only: the server renders the page empty.
    Effect::new(move |_| {
        #[cfg(feature = "hydrate")]
        connect(ui);
        #[cfg(not(feature = "hydrate"))]
        let _ = ui;
    });
    let consumers = Memo::new(move |_| {
        ui.flows.with(|flows| {
            flows
                .values()
                .filter_map(|flow| flow.with(|flow| flow.consumer.clone()))
                .collect::<BTreeSet<String>>()
                .into_iter()
                .collect::<Vec<String>>()
        })
    });
    let shown = Memo::new(move |_| {
        ui.flows.with(|flows| {
            flows
                .values()
                .filter(|flow| flow.with(|flow| ui.visible(flow)))
                .count()
        })
    });

    view! {
        <Stylesheet id="leptos" href="/pkg/pontoon-proxy-ui.css" />
        <Title text="pontoon proxy" />
        <header>
            <h1>"pontoon proxy"</h1>
            <span class="link" class:live=move || ui.link.get() == Link::Live title="Stream of changes">
                {move || ui.link.get().label()}
            </span>
            <input
                type="search"
                placeholder="Filter by consumer, host, path, method or status"
                aria-label="Filter flows"
                on:input=move |event| ui.filter.set(event_target_value(&event))
            />
            <select aria-label="Consumer" on:change=move |event| ui.consumer.set(event_target_value(&event))>
                <option value="">"All consumers"</option>
                <For each=move || consumers.get() key=Clone::clone let:name>
                    <option value=name.clone()>{name.clone()}</option>
                </For>
            </select>
            <label>
                <input
                    type="checkbox"
                    prop:checked=move || ui.follow.get()
                    on:change=move |event| ui.follow.set(event_target_checked(&event))
                />
                " Follow"
            </label>
            <button type="button" on:click=move |_| ui.clear()>"Clear"</button>
            <span class="muted">
                {move || format!("{} of {}", shown.get(), ui.flows.with(BTreeMap::len))}
            </span>
        </header>
        <p class="notice bad" class:hidden=move || ui.problem.get().is_none()>
            {move || ui.problem.get().map(|problem| format!("Cannot load the flows: {problem}"))}
        </p>
        <p class="notice" class:hidden=move || ui.capture_bodies.get()>
            "Headers only: bodies are not captured. Set PROXY_CAPTURE_BODIES=-1 on the proxy service to see them."
        </p>
        <main class:split=move || ui.selected.get().is_some()>
            <List shown />
            <Show when=move || ui.selected.get().is_some()>
                <Detail />
            </Show>
        </main>
    }
}

/// Every flow, oldest first.
#[component]
fn List(shown: Memo<usize>) -> impl IntoView {
    let ui = expect_context::<Ui>();
    let list = NodeRef::<leptos::html::Div>::new();
    // A new flow scrolls into view while following.
    Effect::new(move |_| {
        let count = ui.flows.with(BTreeMap::len);
        if count > 0 && ui.follow.get_untracked() {
            request_animation_frame(move || {
                if let Some(list) = list.get_untracked() {
                    list.set_scroll_top(list.scroll_height());
                }
            });
        }
    });
    view! {
        <div id="list" node_ref=list>
            <table>
                <thead>
                    <tr>
                        <th>"Time"</th>
                        <th>"Consumer"</th>
                        <th>"Method"</th>
                        <th>"Host"</th>
                        <th>"Path"</th>
                        <th class="num">"Status"</th>
                        <th class="num">"Sent"</th>
                        <th class="num">"Received"</th>
                        <th class="num">"Took"</th>
                    </tr>
                </thead>
                <tbody>
                    <For
                        each=move || {
                            ui.flows
                                .with(|flows| {
                                    flows.iter().map(|(id, flow)| (*id, flow.clone())).collect::<Vec<_>>()
                                })
                        }
                        key=|(id, _)| *id
                        children=move |(id, flow)| view! { <Row id flow /> }
                    />
                </tbody>
            </table>
            <p class="muted empty" class:hidden={move || shown.get() > 0}>
                "No requests to show. They appear here as consumers make them."
            </p>
        </div>
    }
}

/// One flow's row, redrawn when that flow changes.
#[component]
fn Row(id: u64, flow: ArcRwSignal<FlowView>) -> impl IntoView {
    let ui = expect_context::<Ui>();
    let cell = |show: fn(&FlowView) -> String| {
        let flow = flow.clone();
        move || flow.with(show)
    };
    let hidden = {
        let flow = flow.clone();
        move || !flow.with(|flow| ui.visible(flow))
    };
    let status_class = {
        let flow = flow.clone();
        move || flow.with(|flow| format!("num {}", tone(flow)))
    };
    view! {
        <tr
            tabindex="0"
            class:hidden=hidden
            class:selected=move || ui.selected.get() == Some(id)
            on:click=move |_| ui.select(Some(id))
            on:keydown=move |event| {
                if event.key() == "Enter" {
                    ui.select(Some(id));
                }
            }
        >
            <td>{cell(|flow| clock(flow.started_ms))}</td>
            <td>{cell(|flow| flow.consumer.clone().unwrap_or_else(|| "(unregistered)".to_owned()))}</td>
            <td>{cell(|flow| flow.method.clone())}</td>
            <td>{cell(|flow| flow.host.clone().unwrap_or_default())}</td>
            <td title=cell(|flow| flow.path.clone().or_else(|| flow.denied.clone()).unwrap_or_default())>
                {cell(|flow| flow.path.clone().or_else(|| flow.denied.clone()).unwrap_or_default())}
            </td>
            <td class=status_class>{cell(status)}</td>
            <td class="num">{cell(|flow| size(flow.request.size))}</td>
            <td class="num">{cell(|flow| size(flow.response.size))}</td>
            <td class="num">{cell(|flow| took(flow.total_ms()))}</td>
        </tr>
    }
}

/// What is known of `flow`, as a list of names and values.
fn facts(flow: &FlowView) -> impl IntoView + use<> {
    let fact = |name: &'static str, value: Option<String>, tone: &'static str| {
        value
            .filter(|value| !value.is_empty())
            .map(|value| (name, value, tone))
    };
    [
        fact("Status", Some(status(flow)), tone(flow)),
        fact("Denied", flow.denied.clone(), "bad"),
        fact("Error", flow.error.clone(), "bad"),
        fact(
            "Consumer",
            Some(
                flow.consumer
                    .clone()
                    .unwrap_or_else(|| "(unregistered)".to_owned()),
            ),
            "",
        ),
        fact("Attachment", flow.attachment.clone(), ""),
        fact(
            "Log",
            flow.log_flow_id
                .map(|id| format!("flow_id {id} in the proxy log")),
            "",
        ),
        fact("Started", Some(clock(flow.started_ms)), ""),
        fact("First byte", Some(took(flow.elapsed_ms)), ""),
        fact("Total", Some(took(flow.total_ms())), ""),
    ]
    .into_iter()
    .flatten()
    .map(|(name, value, tone)| view! { <dt>{name}</dt><dd class=tone>{value}</dd> })
    .collect_view()
}

/// The selected flow in full: its facts, and one of its bodies with that body's headers.
#[component]
fn Detail() -> impl IntoView {
    let ui = expect_context::<Ui>();
    let current = Memo::new(move |_| {
        ui.selected
            .get()
            .and_then(|id| ui.flows.with(|flows| flows.get(&id).cloned()))
            .map(|flow| flow.get())
    });
    let info = Memo::new(move |_| {
        let tab = ui.tab.get();
        current.with(|flow| flow.as_ref().map(|flow| flow.body(tab).clone()))
    });
    // The body shown, for the flow, body kind and length it was fetched at.
    let body = RwSignal::new(None::<Result<BodyView, String>>);
    let wanted = StoredValue::new(None::<(u64, BodyKind, u64)>);
    let fetching = StoredValue::new(false);
    Effect::new(move |_| {
        let tab = ui.tab.get();
        let key = current
            .with(|flow| {
                flow.as_ref()
                    .map(|flow| (flow.id, tab, flow.body(tab).held))
            })
            .filter(|(_, _, held)| *held > 0);
        let before = wanted.get_value();
        if key == before {
            return;
        }
        wanted.set_value(key);
        // Another flow or body kind: what is shown is no longer its body.
        if key.map(|(id, body_kind, _)| (id, body_kind))
            != before.map(|(id, body_kind, _)| (id, body_kind))
        {
            body.set(None);
        }
        if key.is_none() || fetching.get_value() {
            return;
        }
        // A body still arriving changes with every chunk: fetch it at most this often.
        fetching.set_value(true);
        set_timeout(
            move || {
                fetching.set_value(false);
                let Some((id, body_kind, _)) = wanted.get_value() else {
                    return;
                };
                spawn_local(async move {
                    let fetched = get_body(id, body_kind)
                        .await
                        .map_err(|error| error.to_string());
                    if wanted
                        .get_value()
                        .is_some_and(|(now, now_kind, _)| (now, now_kind) == (id, body_kind))
                    {
                        body.set(Some(fetched));
                    }
                });
            },
            BODY_REFRESH,
        );
    });
    let pressed = move |tab: BodyKind| move || (ui.tab.get() == tab).to_string();
    let mode_pressed = move |mode: Mode| move || (ui.mode.get() == mode).to_string();

    view! {
        <section id="detail" aria-label="Flow">
            <div class="summary">
                <button id="close" type="button" aria-label="Close" on:click=move |_| ui.select(None)>
                    "×"
                </button>
                <div class="url">
                    {move || {
                        current.with(|flow| flow.as_ref().map(|flow| format!("{} {}", flow.method, flow.url())))
                    }}
                </div>
                <dl>{move || current.with(|flow| flow.as_ref().map(facts))}</dl>
            </div>
            <nav>
                <button type="button" aria-pressed=pressed(BodyKind::Request) on:click=move |_| ui.show(BodyKind::Request)>
                    "Request"
                </button>
                <button type="button" aria-pressed=pressed(BodyKind::Response) on:click=move |_| ui.show(BodyKind::Response)>
                    "Response"
                </button>
            </nav>
            <div id="pane">
                <h2>"Headers"</h2>
                <table class="headers">
                    <tbody>
                        {move || {
                            let tab = ui.tab.get();
                            current
                                .with(|flow| {
                                    flow.as_ref()
                                        .map(|flow| {
                                            let headers = flow.headers(tab).to_vec();
                                            if headers.is_empty() {
                                                let why = if flow.denied.is_some() {
                                                    "Not shown for a refused request."
                                                } else if tab == BodyKind::Response {
                                                    "No response yet."
                                                } else {
                                                    "None."
                                                };
                                                return view! { <tr><td>{why}</td></tr> }.into_any();
                                            }
                                            headers
                                                .into_iter()
                                                .map(|(name, value)| view! { <tr><td>{name}</td><td>{value}</td></tr> })
                                                .collect_view()
                                                .into_any()
                                        })
                                })
                        }}
                    </tbody>
                </table>
                <h2>"Body " <span class="muted">{move || info.get().map(|info| body_facts(&info))}</span></h2>
                <p class="muted" class:hidden=move || info.get().is_some_and(|info| info.held > 0)>
                    {move || {
                        info.get()
                            .map(|info| {
                                if info.size == 0 {
                                    "Empty."
                                } else if ui.capture_bodies.get() {
                                    "Not held."
                                } else {
                                    "Bodies are not captured. Set PROXY_CAPTURE_BODIES=-1 on the proxy service to see them."
                                }
                            })
                    }}
                </p>
                <div class:hidden=move || info.get().is_none_or(|info| info.held == 0)>
                    <div class="views">
                        <button type="button" aria-pressed=mode_pressed(Mode::Pretty) on:click=move |_| ui.mode.set(Mode::Pretty)>
                            "Pretty"
                        </button>
                        <button type="button" aria-pressed=mode_pressed(Mode::Raw) on:click=move |_| ui.mode.set(Mode::Raw)>
                            "Raw"
                        </button>
                        <button type="button" aria-pressed=mode_pressed(Mode::Hex) on:click=move |_| ui.mode.set(Mode::Hex)>
                            "Hex"
                        </button>
                        <a
                            download
                            href=move || {
                                ui.selected
                                    .get()
                                    .map(|id| format!("/body/{id}/{}", ui.tab.get().name()))
                            }
                        >
                            "Download"
                        </a>
                    </div>
                    <p class="muted">
                        {move || {
                            let held = info
                                .get()
                                .filter(|info| info.held < info.size)
                                .map(|info| {
                                    format!("Only the first {} of {} is held. ", size(info.held), size(info.size))
                                });
                            let note = body.with(|body| match body {
                                Some(Ok(view)) => view.note.clone(),
                                Some(Err(error)) => Some(error.clone()),
                                None => Some("Loading…".to_owned()),
                            });
                            format!("{}{}", held.unwrap_or_default(), note.unwrap_or_default())
                        }}
                    </p>
                    <pre>
                        {move || {
                            let mode = ui.mode.get();
                            body.with(|body| match body {
                                Some(Ok(view)) => {
                                    match (mode, &view.pretty, &view.text) {
                                        (Mode::Pretty, Some(pretty), _) => pretty.clone(),
                                        (Mode::Pretty | Mode::Raw, _, Some(text)) => text.clone(),
                                        _ => view.hex.clone(),
                                    }
                                }
                                _ => String::new(),
                            })
                        }}
                    </pre>
                </div>
            </div>
        </section>
    }
}

fn body_facts(info: &BodyInfo) -> String {
    match info.outcome.as_deref() {
        Some("complete") => size(info.size),
        Some(other) => format!("{}, {other}", size(info.size)),
        None if info.size > 0 => format!("{}, in progress", size(info.size)),
        None => size(info.size),
    }
}
