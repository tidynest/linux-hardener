//! Hosts page: the merged inventory. Bulk read-only scan across selected hosts
//! plus the single-host connect session, both surfaced through one expandable
//! row per host. Replaces the old Remote and Fleet pages.

use crate::components::form_helpers::input_value;
use crate::components::{HostConnState, HostForm, HostRow, LoadError, Modal};
use crate::state::AppState;
use crate::tauri_bindings::{
    invoke_connect_remote, invoke_delete_remote_host, invoke_disconnect_remote, invoke_fleet_scan,
    invoke_list_remote_hosts, invoke_remote_scan, listen_event,
};
use crate::types::{ComplianceProfile, FleetHostScan, FleetHostStatus, SeverityTallies};
use crate::utils::{adhoc_canonical, adhoc_target_error, framework_score_cells, shown_user};
use hardener_types::remote::{
    FLEET_PROGRESS_EVENT, FleetProgress, RemoteConnectionInfo, RemoteConnectionStatus,
    RemoteHostProfile,
};
use leptos::html;
use leptos::prelude::*;
use std::collections::{HashMap, HashSet};

/// The severity columns of the table, in order: the name in the head and the
/// class that paints a plate.
pub const SEVERITY_COLUMNS: [(&str, &str); 4] = [
    ("Critical", "severity_critical"),
    ("High", "severity_high"),
    ("Medium", "severity_medium"),
    ("Low", "severity_low"),
];

/// A host's counts in the order of `SEVERITY_COLUMNS`.
pub fn severity_counts(t: &SeverityTallies) -> [u32; 4] {
    [t.critical, t.high, t.medium, t.low]
}

#[component]
pub fn HostsPage() -> impl IntoView {
    let app = expect_context::<AppState>();

    let adhoc = RwSignal::new(Vec::<String>::new());
    let selected = RwSignal::new(HashSet::<String>::new());
    let scans = RwSignal::new(HashMap::<String, FleetHostScan>::new());
    let scanning = RwSignal::new(false);
    let expected = RwSignal::new(Vec::<String>::new());
    let progress = RwSignal::new(HashMap::<String, bool>::new());
    let error = RwSignal::new(None::<String>);
    let expanded = RwSignal::new(None::<String>);
    let connecting_host = RwSignal::new(None::<String>);
    let modal_open = RwSignal::new(false);
    let dialog_ref = NodeRef::<html::Div>::new();
    let editing = RwSignal::new(None::<RemoteHostProfile>);
    let saving_host = RwSignal::new(false);
    let adhoc_draft = RwSignal::new(String::new());
    let adhoc_error = RwSignal::new(None::<String>);
    let adhoc_open = RwSignal::new(false);
    // The first read of the saved hosts: `None` until it has answered.
    let loaded = RwSignal::new(None::<Result<(), String>>);
    let load_hosts = move || {
        loaded.set(None);
        leptos::task::spawn_local(async move {
            let read = invoke_list_remote_hosts().await;
            loaded.set(Some(read.map(|list| app.remote_hosts.set(list))));
        });
    };
    load_hosts();

    // --- selection helpers ---
    let saved_names = move || {
        app.remote_hosts
            .get()
            .into_iter()
            .map(|h| h.name)
            .collect::<HashSet<_>>()
    };
    let toggle_select = move |key: String| {
        selected.update(|s| {
            if !s.remove(&key) {
                s.insert(key);
            }
        });
    };
    let select_all = move |_| {
        let mut all: HashSet<String> = saved_names();
        all.extend(adhoc.get());
        let full = selected.get().len() == all.len() && !all.is_empty();
        selected.set(if full { HashSet::new() } else { all });
    };
    // A failed host opens like any other: The panel holds Connect, Edit and
    // Delete, which are what a host that cannot be reached needs.
    let toggle_expand = move |key: String| {
        let currently_open = expanded.get().as_deref() == Some(key.as_str());
        expanded.update(|c| *c = if currently_open { None } else { Some(key) });
    };

    // --- ad-hoc add/remove ---
    let add_adhoc = move || {
        let raw = adhoc_draft.get().trim().to_string();
        match adhoc_target_error(&raw, &adhoc.get(), &app.remote_hosts.get()) {
            Some(e) => adhoc_error.set(Some(e)),
            None => {
                adhoc.update(|v| v.push(adhoc_canonical(&raw)));
                adhoc_draft.set(String::new());
                adhoc_error.set(None);
            }
        }
    };
    let remove_adhoc = move |target: String| {
        adhoc.update(|v| v.retain(|t| t != &target));
        selected.update(|s| {
            s.remove(&target);
        });
        scans.update(|m| {
            m.remove(&target);
        });
    };

    // --- bulk scan ---
    let scan_selected = move |_| {
        let sel = selected.get();
        let saved = saved_names();
        let adhoc_now: HashSet<String> = adhoc.get().into_iter().collect();
        let names: Vec<String> = sel.iter().filter(|k| saved.contains(*k)).cloned().collect();
        let targets: Vec<String> = sel
            .iter()
            .filter(|k| adhoc_now.contains(*k))
            .cloned()
            .collect();
        if names.is_empty() && targets.is_empty() {
            return;
        }
        let mut all = names.clone();
        all.extend(targets.iter().cloned());
        expected.set(all);
        progress.set(HashMap::new());
        scanning.set(true);
        error.set(None);
        leptos::task::spawn_local(async move {
            let _sub = listen_event::<FleetProgress, _>(FLEET_PROGRESS_EVENT, move |p| {
                progress.update(|m| {
                    m.insert(p.host, p.failed);
                });
            })
            .await
            .ok();
            match invoke_fleet_scan(names, targets, None).await {
                Ok(results) => scans.update(|m| {
                    for r in results {
                        m.insert(r.host_name.clone(), r);
                    }
                }),
                Err(e) => error.set(Some(e)),
            }
            scanning.set(false);
        });
    };

    // --- connection wiring (single session) ---
    let connect = move |name: String| {
        connecting_host.set(Some(name.clone()));
        app.is_connecting.set(true);
        leptos::task::spawn_local(async move {
            match invoke_connect_remote(name.clone()).await {
                Ok(RemoteConnectionStatus::Connected { host, user }) => {
                    app.remote_connection.set(Some(RemoteConnectionInfo {
                        profile_name: name,
                        host,
                        user,
                    }));
                }
                Ok(RemoteConnectionStatus::Failed { error: e }) => {
                    error.set(Some(format!("Connection failed: {e}")))
                }
                Err(e) => error.set(Some(format!("Connection error: {e}"))),
            }
            app.is_connecting.set(false);
            connecting_host.set(None);
        });
    };
    let disconnect = move |_name: String| {
        leptos::task::spawn_local(async move {
            if let Err(e) = invoke_disconnect_remote().await {
                error.set(Some(format!("Disconnect failed: {e}")));
                return;
            }
            app.remote_connection.set(None);
        });
    };
    let session_scan = move |name: String| {
        app.is_remote_scanning.set(true);
        leptos::task::spawn_local(async move {
            match invoke_remote_scan(None).await {
                Ok(results) => {
                    // `profile` is `Generic` because a session scan resolves
                    // none: `run_remote_scan` returns findings alone and
                    // derives no posture, so `compliance` is empty and there
                    // is no scored row for a scheme to label. The default is
                    // the honest answer here rather than a guess, and it
                    // renders no badge.
                    let synthesised = FleetHostScan {
                        host_name: name.clone(),
                        status: FleetHostStatus::Ok,
                        tallies: SeverityTallies::from_results(&results),
                        scan_results: results,
                        compliance: Vec::new(),
                        profile: ComplianceProfile::default(),
                    };
                    scans.update(|m| {
                        m.insert(name, synthesised);
                    });
                }
                Err(e) => error.set(Some(format!("Remote scan failed: {e}"))),
            }
            app.is_remote_scanning.set(false);
        });
    };

    // --- delete / edit ---
    let delete_host = move |name: String| {
        leptos::task::spawn_local(async move {
            match invoke_delete_remote_host(name.clone()).await {
                Ok(()) => {
                    if app
                        .remote_connection
                        .get()
                        .is_some_and(|c| c.profile_name == name)
                    {
                        app.remote_connection.set(None);
                    }
                    if let Ok(list) = invoke_list_remote_hosts().await {
                        app.remote_hosts.set(list);
                    }
                    scans.update(|m| {
                        m.remove(&name);
                    });
                    selected.update(|s| {
                        s.remove(&name);
                    });
                }
                Err(e) => error.set(Some(format!("Failed to delete host: {e}"))),
            }
        });
    };
    let open_add = move |_| {
        editing.set(None);
        modal_open.set(true);
    };
    let open_edit = move |profile: RemoteHostProfile| {
        editing.set(Some(profile));
        modal_open.set(true);
    };
    // No reload here: `HostForm` reloads after a save, and a reload after Cancel
    // or Escape would rebuild the rows and remove the Edit button that `Modal`
    // has just given focus back to.
    let on_modal_close = move |_: ()| {
        modal_open.set(false);
        editing.set(None);
    };

    // --- per-host connection state ---
    let conn_state_for = move |name: String| -> HostConnState {
        if connecting_host.get().as_deref() == Some(name.as_str()) {
            return HostConnState::Connecting;
        }
        match app.remote_connection.get() {
            Some(c) if c.profile_name == name => HostConnState::Connected(c.user),
            _ => HostConnState::Disconnected,
        }
    };

    // --- table columns ---
    // Only the hosts on the page count. A renamed host leaves its last scan in
    // the map under the old name.
    let shown_scans = move || {
        let shown: HashSet<String> = saved_names().into_iter().chain(adhoc.get()).collect();
        let mut all = scans.get();
        all.retain(|key, _| shown.contains(key));
        all
    };
    // The sums over the hosts that answered. `None` below two of them: A sum
    // over one host repeats its row, and a zero over none would read as a
    // clean fleet.
    let totals = Memo::new(move |_| {
        let counts: Vec<_> = shown_scans()
            .values()
            .filter(|s| matches!(s.status, FleetHostStatus::Ok))
            .map(|s| severity_counts(&s.tallies))
            .collect();
        (counts.len() > 1)
            .then(|| std::array::from_fn::<u32, 4, _>(|i| counts.iter().map(|c| c[i]).sum()))
    });
    // One score column per framework that any host was scored on.
    let frameworks = Memo::new(move |_| {
        let all: Vec<_> = shown_scans()
            .into_values()
            .flat_map(|s| s.compliance)
            .collect();
        framework_score_cells(&all)
            .into_iter()
            .map(|(name, _, _)| name)
            .collect::<Vec<_>>()
    });
    // Hosts a running scan has not answered for yet, in a bulk scan or in the
    // connected session's own scan.
    let pending_for = move |key: &str| {
        let bulk = scanning.get()
            && expected.with(|e| e.iter().any(|h| h == key))
            && !progress.with(|p| p.contains_key(key));
        let session = app.is_remote_scanning.get()
            && app
                .remote_connection
                .with(|c| c.as_ref().is_some_and(|c| c.profile_name == key));
        bulk || session
    };

    view! {
        <div class="hosts-page">
            <header class="page-head">
                <div>
                    <h1>"Hosts"</h1>
                    <p>"Scan and manage the machines you reach over SSH."</p>
                </div>
                <div class="hosts-actions">
                    <button class="link-button" on:click=move |_| adhoc_open.update(|o| *o = !*o)>
                        {move || if adhoc_open.get() { "Hide ad-hoc target" } else { "Add ad-hoc target" }}
                    </button>
                    <button class="btn btn-secondary btn-large" on:click=open_add>"Add Host"</button>
                    <button
                        class="btn btn-primary btn-large"
                        on:click=scan_selected
                        disabled=move || scanning.get() || selected.get().is_empty()
                    >
                        {move || if scanning.get() {
                            "Scanning\u{2026}".to_string()
                        } else {
                            format!("Scan Selected ({})", selected.get().len())
                        }}
                    </button>
                </div>
            </header>

            <Show when=move || error.get().is_some()>
                <div class="error-banner" role="alert">{move || error.get().unwrap_or_default()}</div>
            </Show>

            <Show when=move || adhoc_open.get()>
                <div class="hosts-adhoc-input">
                    <input
                        type="text"
                        placeholder="user@host[:port]"
                        aria-label="Ad-hoc SSH target"
                        prop:value=adhoc_draft
                        on:input=move |ev| adhoc_draft.set(input_value(&ev))
                        on:keydown=move |ev| if ev.key() == "Enter" { ev.prevent_default(); add_adhoc(); }
                    />
                    <button class="btn btn-secondary" on:click=move |_| add_adhoc()
                        disabled=move || adhoc_draft.get().trim().is_empty()>"Add"</button>
                    <Show when=move || adhoc_error.get().is_some()>
                        <p class="field-error" role="alert">{move || adhoc_error.get().unwrap_or_default()}</p>
                    </Show>
                </div>
            </Show>

            <Show when=move || scanning.get()>
                <div class="hosts-progress">
                    <p aria-live="polite">
                        {move || format!("{} of {} finished", progress.get().len(), expected.get().len())}
                    </p>
                    <div class="hosts-progress-bar" aria-hidden="true">
                        <div
                            class="hosts-progress-fill"
                            style:width=move || {
                                let total = expected.get().len().max(1);
                                format!("{}%", progress.get().len() * 100 / total)
                            }
                        ></div>
                    </div>
                </div>
            </Show>

            // Above the table, which can still hold ad-hoc targets or the hosts
            // an earlier visit read.
            {move || loaded.get().and_then(Result::err).map(|reason| view! {
                <LoadError
                    title="Could not load the hosts"
                    reason=reason
                    on_retry=move |()| load_hosts()
                />
            })}

            // --- inventory ---
            {move || {
                let hosts = app.remote_hosts.get();
                let adhoc_list = adhoc.get();
                if hosts.is_empty() && adhoc_list.is_empty() {
                    // An empty list means nothing before the saved one is read.
                    match loaded.get() {
                        None => return view! {
                            <p class="hosts-loading">"Loading hosts\u{2026}"</p>
                        }.into_any(),
                        // The message above says it.
                        Some(Err(_)) => return ().into_any(),
                        Some(Ok(())) => {}
                    }
                    return view! {
                        <div class="hosts-empty empty-state">
                            <p class="empty-state-title">"No hosts yet"</p>
                            <ol class="hosts-empty-steps">
                                <li>"Add a host with its SSH details."</li>
                                <li>"Connect or scan it."</li>
                                <li>"Review its posture and roll out hardening."</li>
                            </ol>
                            <button class="btn btn-primary" on:click=open_add>"Add Host"</button>
                        </div>
                    }.into_any();
                }
                let total = hosts.len() + adhoc_list.len();
                view! {
                    <div
                        class="hosts-list"
                        class:hosts-list-few=total <= 4
                        class:hosts-list-summed=move || totals.get().is_some()
                        class:hosts-list-unscored=move || frameworks.get().is_empty()
                        style=("--frameworks", move || frameworks.get().len().to_string())
                    >
                        <div class="hosts-list-head">
                            <div class="hosts-head-id">
                                <span class="hosts-count">
                                    <b>{total}</b>
                                    {if total == 1 { " host" } else { " hosts" }}
                                </span>
                                <button class="link-button" on:click=select_all>"Select all"</button>
                            </div>
                            <div class="hosts-head-posture">
                                {move || {
                                    let sums = totals.get();
                                    SEVERITY_COLUMNS.into_iter().enumerate().map(|(i, (name, class))| {
                                        let sum = sums.map(|s| s[i]);
                                        let fill = if sum.is_some_and(|n| n > 0) { class } else { "" };
                                        view! {
                                            <span class=format!("hosts-head-cell {fill}")>
                                                {sum.map(|n| view! { <b>{n}</b>" " })}
                                                {name}
                                            </span>
                                        }
                                    }).collect_view()
                                }}
                                <span class="host-scores">
                                    {move || frameworks.get().into_iter()
                                        .map(|name| view! { <span class="host-score">{name}</span> })
                                        .collect_view()}
                                </span>
                            </div>
                        </div>
                        {hosts.into_iter().map(|h| {
                            let key = h.name.clone();
                            let detail = format!(
                                "{}@{}:{}",
                                shown_user(&h), h.hostname, h.port
                            );
                            row_view(
                                key.clone(), h.name.clone(), detail, Some(h.clone()),
                                scans, selected, expanded, progress, scanning.into(), frameworks, conn_state_for, pending_for,
                                toggle_select, toggle_expand, connect, disconnect, session_scan,
                                open_edit, delete_host, remove_adhoc,
                            )
                        }).collect_view()}
                        {adhoc_list.into_iter().map(|t| {
                            row_view(
                                t.clone(), t.clone(), "Ad-hoc".to_string(), None,
                                scans, selected, expanded, progress, scanning.into(), frameworks, conn_state_for, pending_for,
                                toggle_select, toggle_expand, connect, disconnect, session_scan,
                                open_edit, delete_host, remove_adhoc,
                            )
                        }).collect_view()}
                    </div>
                }.into_any()
            }}

            // --- add/edit modal ---
            <Show when=move || modal_open.get()>
                <Modal
                    on_dismiss=Callback::new(move |_| on_modal_close(()))
                    dismissible=Signal::derive(move || !saving_host.get())
                    aria_label="Host details"
                    dialog_ref=dialog_ref
                >
                    <HostForm
                        existing=editing.get()
                        on_close=on_modal_close
                        dialog_ref=dialog_ref
                        is_saving=saving_host
                    />
                </Modal>
            </Show>
        </div>
    }
}

/// Builds one `HostRow` with per-key derived signals, keeping the saved-host
/// and ad-hoc row loops DRY (both wire the same props). The handler closures
/// arrive by value and are `Copy` (they capture only `Copy` signals); the
/// `Send + Sync` bounds are what `Callback::new` and `Signal::derive` demand,
/// satisfied because those captured signals are themselves `Send + Sync`.
#[allow(clippy::too_many_arguments)]
fn row_view(
    key: String,
    label: String,
    detail: String,
    profile: Option<RemoteHostProfile>,
    scans: RwSignal<HashMap<String, FleetHostScan>>,
    selected: RwSignal<HashSet<String>>,
    expanded: RwSignal<Option<String>>,
    progress: RwSignal<HashMap<String, bool>>,
    scanning: Signal<bool>,
    frameworks: Memo<Vec<&'static str>>,
    conn_state_for: impl Fn(String) -> HostConnState + Copy + Send + Sync + 'static,
    pending_for: impl Fn(&str) -> bool + Copy + Send + Sync + 'static,
    toggle_select: impl Fn(String) + Copy + Send + Sync + 'static,
    toggle_expand: impl Fn(String) + Copy + Send + Sync + 'static,
    connect: impl Fn(String) + Copy + Send + Sync + 'static,
    disconnect: impl Fn(String) + Copy + Send + Sync + 'static,
    session_scan: impl Fn(String) + Copy + Send + Sync + 'static,
    open_edit: impl Fn(RemoteHostProfile) + Copy + Send + Sync + 'static,
    delete_host: impl Fn(String) + Copy + Send + Sync + 'static,
    remove_adhoc: impl Fn(String) + Copy + Send + Sync + 'static,
) -> impl IntoView {
    let k = key.clone();
    let scan = Signal::derive(move || scans.get().get(&k).cloned());
    let k = key.clone();
    let sel = Signal::derive(move || selected.get().contains(&k));
    let k = key.clone();
    let exp = Signal::derive(move || expanded.get().as_deref() == Some(k.as_str()));
    let k = key.clone();
    let prog = Signal::derive(move || progress.get().get(&k).copied());
    let k = key.clone();
    let conn = Signal::derive(move || conn_state_for(k.clone()));
    let k = key.clone();
    let pending = Signal::derive(move || pending_for(&k));

    let profile_edit = profile.clone();
    view! {
        <HostRow
            key=key.clone()
            label=label
            detail=detail
            profile=profile.clone()
            scan=scan
            selected=sel
            expanded=exp
            progress=prog
            scanning=scanning
            pending=pending
            frameworks=frameworks
            conn=conn
            on_toggle_select={let k = key.clone(); Callback::new(move |_| toggle_select(k.clone()))}
            on_toggle_expand={let k = key.clone(); Callback::new(move |_| toggle_expand(k.clone()))}
            on_connect={let k = key.clone(); Callback::new(move |_| connect(k.clone()))}
            on_disconnect={let k = key.clone(); Callback::new(move |_| disconnect(k.clone()))}
            on_scan={let k = key.clone(); Callback::new(move |_| session_scan(k.clone()))}
            on_edit={let p = profile_edit.clone(); Callback::new(move |_| if let Some(p) = p.clone() { open_edit(p); })}
            on_delete={let k = key.clone(); Callback::new(move |_| delete_host(k.clone()))}
            on_remove_adhoc={let k = key.clone(); Callback::new(move |_| remove_adhoc(k.clone()))}
        />
    }
}
