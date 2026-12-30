//! Keyboard-first local console; investigation reads and explicit protection mode controls.

mod activity;
mod defense;
mod evidence;
mod file_activity;
mod follow_up;
mod indicators;
mod model;
mod overview;
mod quarantine;
mod render;
mod terminal;

use std::path::Path;
use std::process::Command;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
    mpsc::{self, RecvTimeoutError, TryRecvError, TrySendError},
};
use std::time::{Duration, Instant};

use crate::client;
use crossterm::event::{self, Event, KeyEventKind};
use darkaegis_common::config::DEFAULT_SOCKET_PATH;

use model::{App, Data, ReadQuery};

const REFRESH: Duration = Duration::from_secs(2);
const INPUT_POLL: Duration = Duration::from_millis(100);
struct Job {
    revision: u64,
    query: ReadQuery,
}
struct Reply {
    revision: u64,
    result: Result<Data, String>,
}
enum IsolationReply {
    Inspect(
        darkaegis_protocol::NetworkIsolationAction,
        Result<darkaegis_protocol::NetworkIsolationResponse, String>,
    ),
    Apply(Result<darkaegis_protocol::NetworkIsolationResponse, String>),
}

pub(crate) fn run(socket: &Path) -> Result<(), String> {
    terminal::require_terminal()?;
    let socket = socket.to_owned();
    let reader_socket = socket.clone();
    let (jobs, work) = mpsc::sync_channel::<Job>(1);
    let (results, replies) = mpsc::sync_channel::<Reply>(1);
    let (isolation_results, isolation_replies) = mpsc::channel::<IsolationReply>();
    let current_revision = Arc::new(AtomicU64::new(0));
    let reader_revision = Arc::clone(&current_revision);
    // Only this worker performs synchronous IPC. Quitting does not join a
    // possibly blocked read; the CLI process exits after restoring its tty.
    let _reader = std::thread::Builder::new()
        .name("dactl-console-read".to_owned())
        .spawn(move || {
            while let Ok(job) = work.recv() {
                let result = model::query_cancellable(&reader_socket, &job.query, &|| {
                    reader_revision.load(Ordering::Relaxed) != job.revision
                });
                if results
                    .send(Reply {
                        revision: job.revision,
                        result,
                    })
                    .is_err()
                {
                    break;
                }
            }
        })
        .map_err(|error| format!("cannot start console reader: {error}"))?;
    let (mut guard, mut screen) = terminal::Guard::enter()?;
    // The terminal library's reader may loop on EOF/EIO after a PTY hangup.
    // Keep it off the main loop so disconnects and shutdown signals can always
    // end the process. Like the IPC worker, it is deliberately not joined.
    let (input, input_events) = mpsc::sync_channel(32);
    let input_stop = Arc::clone(&guard.stop);
    let _input = std::thread::Builder::new()
        .name("dactl-console-input".to_owned())
        .spawn(move || {
            while !input_stop.load(Ordering::Acquire) {
                let event = event::read();
                let failed = event.is_err();
                if input.send(event).is_err() || failed {
                    break;
                }
            }
        })
        .map_err(|error| format!("cannot start console input: {error}"))?;
    let mut app = App::new();
    app.follow_up.socket = socket.clone();
    app.service_restart_available = socket == Path::new(DEFAULT_SOCKET_PATH);
    let initial_area = screen
        .size()
        .map_err(|error| format!("cannot read console viewport: {error}"))?;
    app.set_alert_limit(render::alert_page_capacity(terminal::area(
        initial_area.width,
        initial_area.height,
    )?));
    let mut files = quarantine::Panel::default();
    let mut busy = false;
    let mut next_refresh = Some(Instant::now());
    let mut earliest_query = Instant::now();
    let mut dirty = true;
    let mut last_draw = Instant::now();
    let mut last_response: Option<Instant> = None;
    let colors = std::env::var_os("NO_COLOR").is_none()
        && std::env::var_os("CLICOLOR").is_none_or(|value| value != "0");
    // Private-use Nerd Font glyphs cannot be detected reliably from TERM.
    // Keep labels intact and require an explicit font opt-in.
    let icons = std::env::var("DACTL_CONSOLE_ICONS").is_ok_and(|value| value == "nerd");
    while !guard.stop.load(Ordering::Acquire) {
        if !terminal::connected()? {
            break;
        }
        if files.poll() {
            dirty = true;
        }
        if let Ok(reply) = isolation_replies.try_recv() {
            match reply {
                IsolationReply::Inspect(action, result) => app.isolation_inspected(action, result),
                IsolationReply::Apply(result) => app.isolation_completed(result),
            }
            dirty = true;
            next_refresh = Some(Instant::now());
        }
        match replies.try_recv() {
            Ok(reply) => {
                busy = false;
                if reply.revision == app.revision {
                    let succeeded = reply.result.is_ok();
                    app.receive(reply.result);
                    if succeeded {
                        last_response = Some(Instant::now());
                    }
                    next_refresh = app.auto_refresh().then(|| {
                        Instant::now()
                            + if app.view == model::View::Defense {
                                Duration::from_secs(15)
                            } else {
                                REFRESH
                            }
                    });
                } else {
                    next_refresh = Some(Instant::now());
                }
                dirty = true;
            }
            Err(TryRecvError::Disconnected) => {
                app.error = Some("Console reader stopped; quit and reconnect.".to_owned());
                busy = false;
            }
            Err(TryRecvError::Empty) => {}
        }
        if !busy
            && next_refresh.is_some_and(|when| Instant::now() >= when)
            && Instant::now() >= earliest_query
        {
            current_revision.store(app.revision, Ordering::Relaxed);
            match jobs.try_send(Job {
                revision: app.revision,
                query: app.query(),
            }) {
                Ok(()) => {
                    busy = true;
                    dirty = true;
                    earliest_query = Instant::now() + Duration::from_millis(200);
                }
                Err(TrySendError::Full(_)) => {}
                Err(TrySendError::Disconnected(_)) => {
                    app.error = Some("Console reader unavailable.".to_owned());
                    next_refresh = Some(Instant::now() + REFRESH);
                    dirty = true;
                }
            }
        }
        if dirty || last_draw.elapsed() >= Duration::from_secs(1) {
            let mut scroll_limit = None;
            screen
                .draw(|frame| {
                    if files.open {
                        files.draw(frame);
                        return;
                    }
                    scroll_limit = render::draw_with_limit(
                        frame,
                        &app,
                        colors,
                        icons,
                        busy,
                        last_response.map(|time| time.elapsed().as_secs()),
                    )
                })
                .map_err(|error| format!("console drawing failed: {error}"))?;
            app.set_scroll_limit(scroll_limit.unwrap_or(512));
            dirty = false;
            last_draw = Instant::now();
        }
        let event = match input_events.recv_timeout(INPUT_POLL) {
            Ok(result) => Some(result.map_err(|error| format!("console input failed: {error}"))?),
            Err(RecvTimeoutError::Timeout) => None,
            Err(RecvTimeoutError::Disconnected) => {
                return Err("console input reader stopped".to_owned());
            }
        };
        if let Some(event) = event {
            match event {
                Event::Key(key)
                    if matches!(key.kind, KeyEventKind::Press | KeyEventKind::Repeat) =>
                {
                    if files.open {
                        if key
                            .modifiers
                            .contains(crossterm::event::KeyModifiers::CONTROL)
                            && key.code == crossterm::event::KeyCode::Char('c')
                        {
                            break;
                        }
                        if key.kind == KeyEventKind::Press
                            || matches!(
                                key.code,
                                crossterm::event::KeyCode::Backspace
                                    | crossterm::event::KeyCode::Up
                                    | crossterm::event::KeyCode::Down
                            )
                        {
                            files.key(key, &socket);
                        }
                        dirty = true;
                        continue;
                    }
                    if app.view == model::View::Defense
                        && !app.help
                        && !app.isolation_controls
                        && !app.behavior_controls
                        && key.code == crossterm::event::KeyCode::Char('f')
                    {
                        files.show(&socket);
                        dirty = true;
                        continue;
                    }
                    let previous = app.revision;
                    if app.key(key) {
                        break;
                    }
                    if let Some((mode, version, generation)) = app.take_protection_action() {
                        app.protection_action_result(client::set_protection_mode(
                            &socket, mode, version, generation,
                        ));
                        next_refresh = Some(Instant::now());
                    }
                    if let Some((mode, version, generation, sha)) = app.take_behavior_action() {
                        app.behavior_action_result(client::set_behavior_profile_mode(
                            &socket,
                            app.workload_profile.as_deref(),
                            mode,
                            version,
                            generation,
                            &sha,
                        ));
                        next_refresh = Some(Instant::now());
                    }
                    if let Some(action) = app.take_isolation_inspect() {
                        let tx = isolation_results.clone();
                        let path = socket.clone();
                        app.isolation_busy = true;
                        app.note = Some("Inspecting native network rules…".into());
                        std::thread::spawn(move || {
                            let _ = tx.send(IsolationReply::Inspect(
                                action,
                                client::network_isolation(
                                    &path,
                                    darkaegis_protocol::Request::NetworkIsolationInspect,
                                ),
                            ));
                        });
                    }
                    if let Some((preview, action, seconds, reason)) = app.take_isolation_apply() {
                        let tx = isolation_results.clone();
                        let path = socket.clone();
                        app.isolation_busy = true;
                        app.note =
                            Some("Network request submitted; awaiting a verified receipt…".into());
                        std::thread::spawn(move || {
                            let _ =
                                tx.send(IsolationReply::Apply(crate::network_isolation::action(
                                    &path, preview, action, seconds, reason,
                                )));
                        });
                    }
                    if let Some(target) = app.take_response_inspect() {
                        let target = darkaegis_protocol::ProcessResponseTarget {
                            boot_session_id: target.boot_session_id,
                            generation_domain: target.generation_domain,
                            pid: target.pid,
                            start_time_monotonic_ns: target.start_time_monotonic_ns,
                        };
                        let result = crate::process_response::inspect(&socket, target);
                        app.response_inspected(result);
                    }
                    if let Some((preview, reason, action)) = app.take_response_terminate() {
                        app.response_completed(crate::process_response::terminate_action(
                            &socket, preview, reason, action,
                        ));
                        next_refresh = Some(Instant::now());
                    }
                    if app.take_service_restart_action() {
                        let result = Command::new("/usr/bin/systemctl")
                            .args([
                                "--no-block",
                                "--no-ask-password",
                                "restart",
                                "darkaegis-agent.service",
                            ])
                            .status()
                            .map_err(|error| format!("cannot invoke systemctl: {error}"))
                            .and_then(|status| {
                                if status.success() {
                                    Ok(())
                                } else {
                                    Err(format!("systemctl returned {status}"))
                                }
                            });
                        app.service_restart_result(result);
                        next_refresh = Some(Instant::now());
                    }
                    if app.revision != previous {
                        current_revision.store(app.revision, Ordering::Relaxed);
                        last_response = None;
                        next_refresh = Some(Instant::now());
                    }
                    dirty = true;
                }
                Event::Resize(width, height) => {
                    let area = terminal::area(width, height)?;
                    screen
                        .resize(area)
                        .map_err(|error| format!("console resize failed: {error}"))?;
                    let previous = app.revision;
                    app.set_alert_limit(render::alert_page_capacity(area));
                    if app.revision != previous {
                        last_response = None;
                        next_refresh = Some(Instant::now());
                    }
                    dirty = true;
                }
                _ => {}
            }
        }
    }
    guard.finish()
}
