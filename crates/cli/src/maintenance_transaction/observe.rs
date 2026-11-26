//! Bounded reads of existing canonical sources. No PID-only retrospective joins.
use super::*;
use darkaegis_events::{Event, ProcessGenerationDomain, ProcessPlatformMetadata};

pub(super) fn stamp(s: &StatusResponse) -> MaintenanceSourceStamp {
    let p = &s.persistence_evidence;
    let h = &s.event_history;
    MaintenanceSourceStamp {
        agent_pid: s.pid,
        healthy: s.pid > 0
            && h.enabled
            && h.active
            && h.last_error.is_none()
            && s.process_identity.exact_enabled
            && s.process_identity.healthy
            && p.configured
            && p.active
            && !p.waiting_for_scope
            && !p.failure_latched
            && p.last_error.is_none()
            && p.pending_bindings == 0,
        journal_dropped: h.dropped_events,
        journal_evicted: h.evicted_events,
        unclean_sessions: h.unclean_shutdowns,
        process_dropped: s.process_events_dropped,
        mutation_generation: p.source_generation,
        mutation_failures: p.source_failures,
        mutation_ring_dropped: p.ring_drops,
        mutation_queue_dropped: p.queue_events_dropped,
        mutation_unbound: p.unbound_events,
        namespace_refusals: p.namespace_refusals,
        mutation_changed: p.changed_actor_or_location,
    }
}
fn node(
    nodes: &[darkaegis_behavior::ProcessTreeNode],
    pid: u32,
) -> Option<&darkaegis_behavior::ProcessTreeNode> {
    for n in nodes {
        if n.pid == pid {
            return Some(n);
        }
        if let Some(n) = node(&n.children, pid) {
            return Some(n);
        }
    }
    None
}
pub(super) fn actor(socket: &Path, pid: u32) -> Result<AlertProcessFilter, String> {
    for _ in 0..20 {
        let page = crate::client::query_process_tree(socket, Some(pid))?;
        if let Some(n) = node(&page.graph.roots, pid) {
            if n.generation_domain == ProcessGenerationDomain::LinuxTaskBirthMonotonicNsV1 {
                if let Some(start) = n.start_time_monotonic_ns.filter(|v| *v > 0) {
                    return Ok(AlertProcessFilter {
                        boot_session_id: page.boot_session_id,
                        generation_domain: n.generation_domain,
                        pid,
                        start_time_monotonic_ns: start,
                    });
                }
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err("exact_held_worker_identity_unavailable; updater was not released".into())
}
fn same(p: darkaegis_events::ProcessIdentity, r: &MaintenanceTransaction) -> bool {
    p.pid == r.actor.pid
        && p.start_time_monotonic_ns == Some(r.actor.start_time_monotonic_ns)
        && p.generation_domain == r.actor.generation_domain
}
pub(super) fn finish(socket: &Path, r: &mut MaintenanceTransaction) {
    std::thread::sleep(Duration::from_millis(250));
    // A short bounded drain is not a kernel delivery fence. Late originals stay
    // separate; terminal membership never grows silently after review.
    for _ in 0..8 {
        match crate::client::query_status(socket) {
            Ok(s) => {
                let settled = s.event_history.pending_events == 0
                    && s.persistence_evidence.pending_bindings == 0;
                r.after = stamp(&s);
                if settled {
                    break;
                }
            }
            Err(_) => break,
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    r.source_unavailable = false;
    let mut cursor = None;
    for page_number in 0..8 {
        let page = match crate::client::query_event_history(socket, Some(r.actor.clone()), cursor) {
            Ok(v) => v,
            Err(_) => {
                r.source_unavailable = true;
                break;
            }
        };
        for row in page.events {
            if row.event.validate().is_err() {
                r.source_unavailable = true;
                continue;
            }
            match row.event {
                Event::ProcessExec(e)
                    if same(e.process, r)
                        && e.host.boot_session_id == r.actor.boot_session_id
                        && e.timestamp
                            .source_monotonic_ns
                            .is_some_and(|n| n > r.approved_monotonic_ns) =>
                {
                    if r.execution.is_some() {
                        r.additional_exec_observed = true;
                        continue;
                    }
                    let Some(ProcessPlatformMetadata::Linux(metadata)) = e.platform else {
                        r.source_unavailable = true;
                        continue;
                    };
                    let Some(proof) = metadata.kernel_exec_proof else {
                        r.source_unavailable = true;
                        continue;
                    };
                    let (Some(image), Some(cgroup_id), Some(clock)) = (
                        proof.main_executable_file,
                        metadata.cgroup_id,
                        e.timestamp.source_monotonic_ns,
                    ) else {
                        r.source_unavailable = true;
                        continue;
                    };
                    r.execution = Some(MaintenanceExecution {
                        event_id: e.event_id,
                        process: e.process,
                        source_monotonic_ns: clock,
                        epoch: proof.self_exec_id,
                        cgroup_id,
                        image: MutationObjectIdentity {
                            device_major: image.device_major,
                            device_minor: image.device_minor,
                            inode: image.inode,
                        },
                        user: e.user,
                    });
                }
                Event::ProcessExit(e)
                    if same(e.process, r) && e.host.boot_session_id == r.actor.boot_session_id =>
                {
                    if let Some(clock) = e.timestamp.source_monotonic_ns {
                        if clock > r.approved_monotonic_ns {
                            if r.exit.is_some() {
                                r.source_unavailable = true;
                            }
                            r.exit = Some(MaintenanceExit {
                                event_id: e.event_id,
                                process: e.process,
                                source_monotonic_ns: clock,
                            });
                        }
                    }
                }
                Event::FileMutation(e)
                    if same(e.process, r)
                        && e.host.boot_session_id == r.actor.boot_session_id
                        && e.entry_monotonic_ns > r.approved_monotonic_ns =>
                {
                    if r.observations.len() < MAX_MAINTENANCE_OPERATIONS {
                        r.observations.push(e);
                    } else {
                        r.scan_limited = true;
                    }
                }
                _ => {}
            }
        }
        cursor = page.next_before;
        if cursor.is_none() {
            break;
        }
        if page_number == 7 {
            r.scan_limited = true;
        }
    }
    let mut before = None;
    for page_number in 0..4 {
        let page = match crate::client::stored_alerts(
            socket,
            before,
            4,
            None,
            None,
            Some(r.actor.clone()),
            None,
        ) {
            Ok(v) => v,
            Err(_) => {
                r.source_unavailable = true;
                break;
            }
        };
        for summary in page.alerts {
            if summary.timestamp_unix_ms < r.approved_unix_ms {
                continue;
            }
            match crate::client::show_alert(socket, &summary.alert_id) {
                Ok(detail) => {
                    if let Some(finding) = MaintenanceFinding::from_alert(&detail.alert) {
                        if r.findings.len() < MAX_MAINTENANCE_FINDINGS {
                            r.findings.push(finding);
                        } else {
                            r.scan_limited = true;
                        }
                    }
                }
                Err(_) => r.source_unavailable = true,
            }
        }
        before = page.next_before;
        if before.is_none() {
            break;
        }
        if page_number == 3 {
            r.scan_limited = true;
        }
    }
    // Final sample catches observer restarts/loss during the reads themselves.
    match crate::client::query_status(socket) {
        Ok(s) => r.after = stamp(&s),
        Err(_) => r.source_unavailable = true,
    }
    for (target, check) in r.targets.iter().zip(&mut r.checks) {
        let FilePath::UnixBytes { value, .. } = &target.path else {
            check.unavailable = Some("target_path_unavailable".into());
            continue;
        };
        use std::os::unix::ffi::OsStrExt;
        match package::current_file(
            Path::new(std::ffi::OsStr::from_bytes(value)),
            32 * 1024 * 1024,
        ) {
            Ok((sha, obj)) => {
                check.sha256 = Some(sha);
                check.object = Some(PackageFileObject {
                    device: obj.device,
                    inode: obj.inode,
                    bytes: obj.bytes,
                    mode: obj.mode,
                    uid: obj.uid,
                    gid: obj.gid,
                    mtime_ns: obj.mtime_ns,
                    ctime_ns: obj.ctime_ns,
                });
                check.unavailable = None;
            }
            Err(e) => check.unavailable = Some(e.to_string()),
        }
    }
}
