#![allow(clippy::unwrap_used)]
use super::*;
use serde_json::json;

fn sample() -> Snapshot {
    let mut s = Snapshot::new("finding", "case-2", "uid 500", 7, Disclosure::default());
    let mut item = Record::new(
        "journal",
        "process_exec",
        "exec:sample:1:5",
        "local",
        Some(101),
    );
    item.put("generation", "10000000000000001");
    s.add(item).unwrap();
    s.gap("Evidence ends with a restart.");
    s
}
#[test]
fn independent_ciphertexts_verified_against_external_receipts() {
    let s = sample();
    let preview = s.fingerprint().unwrap();
    let a = seal(s.clone(), &preview, 550).unwrap();
    let b = seal(s.clone(), &preview, 550).unwrap();
    assert_ne!(a.id, b.id);
    assert_ne!(a.file, b.file);
    assert!(!a.file.windows(7).any(|w| w == b"journal"));
    let p = open(&a.file, a.key_file.as_bytes(), Some(&a.sha256)).unwrap();
    assert_eq!(p.evidence, s);
    assert_eq!(p.expires_unix_ms, Some(550 + 7 * 86_400_000));
    assert!(open(&a.file, b.key_file.as_bytes(), None).is_err());
    assert!(open(&a.file, a.key_file.as_bytes(), Some(&b.sha256)).is_err());
    assert!(open(&a.file, a.key_file.repeat(2).as_bytes(), None).is_err());
    assert!(open(&a.file, b"DAEK1\n", None).is_err());
}
#[test]
fn changed_bytes_never_yield_partial_evidence() {
    let s = sample();
    let a = seal(s.clone(), &s.fingerprint().unwrap(), 100).unwrap();
    for n in [0, 7, 8, 19, 20, 40, a.file.len() - 1] {
        let mut blob = a.file.clone();
        blob[n] ^= 1;
        let changed = a.key_file.replace(&a.sha256, &sha256(&blob));
        assert!(open(&blob, changed.as_bytes(), None).is_err());
        assert!(open(&a.file[..n], a.key_file.as_bytes(), None).is_err());
    }
    let mut both = a.file.clone();
    both.extend(&a.file);
    assert!(open(&both, a.key_file.as_bytes(), None).is_err());
}
#[test]
fn confirmation_covers_selection_redactions_gaps_and_retention() {
    let s = sample();
    for mut changed in [s.clone(), s.clone(), s.clone(), s.clone()]
        .into_iter()
        .enumerate()
    {
        match changed.0 {
            0 => changed.1.gaps.clear(),
            1 => changed.1.disclosure.notes = true,
            2 => changed.1.retention_days = 90,
            _ => changed.1.records[0].id = "exec:other".into(),
        }
        assert!(seal(changed.1, &s.fingerprint().unwrap(), 15).is_err());
    }
    let mut big = s;
    big.records[0].put("large", "x".repeat(MAX_PACKAGE));
    assert!(big.fingerprint().is_err());
    big.records.clear();
    assert!(big.fingerprint().is_err());
}
#[test]
fn field_allowlists_never_include_arguments_or_unknown_objects() {
    let v = json!({"future":"must-stay-local","severity":{"hidden":"must-stay-local"},
        "path":{"encoding":"unix_bytes","value":"2f70726976617465"},
        "executable":{"command":"private","arguments":["must-stay-local"]},"source":{"address":"192.0.2.42","port":443},
        "reason":"case-text","names":[{"kind":"user","name":"private"}],"user":{"user_id":"1000"},
        "timestamp":{"observed_unix_ns":1700000000000000001u64},
        "process":{"pid":12,"start_time_monotonic_ns":"91234567891234567"},
        "target_identity":{"effective_user_id":"0"},"request":{"origin":"local","reason":"case-text"},
        "outcome":"exit_unconfirmed","exit_confirmed":false,"policy_sha256":"must-stay-local"});
    for details in [true, false] {
        for notes in [true, false] {
            let mut r = Record::new("local", "test", "ref", "local", None);
            let d = Disclosure { details, notes };
            event(&mut r, &v, d);
            finding(&mut r, &v, d);
            response(&mut r, &v, d);
            assert_eq!(
                r.fields["timestamp.observed_unix_ns"],
                "1700000000000000001"
            );
            assert_eq!(
                r.fields["process.start_time_monotonic_ns"],
                "91234567891234567"
            );
            assert_eq!(r.fields["exit_confirmed"], "false");
            let text = serde_json::to_string(&r).unwrap();
            assert_eq!(text.contains("case-text"), notes);
            assert_eq!(text.contains("private"), details);
            assert_eq!(text.contains("192.0.2.42"), details);
            assert!(text.contains("1000"));
            assert!(!text.contains("must-stay-local"));
        }
    }
}

#[test]
fn script_and_write_details_are_selected_independently_of_credentials() {
    let example = json!({"execution":{"state":"exact","event_id":"exec:sample"},"mutation":{"operation":"write","bytes_written":19},
        "entry_credentials":{"uid":1000,"gid":10},"completion_credentials":{"uid":0,"gid":0},
        "file":{"device_major":8,"device_minor":1,"inode":5},"evidence":{"kind":"input_read",
            "operand":{"encoding":"unix_bytes","value":"2f64656d6f"},"contents":"private-canary","input_file":{"inode":123}},
        "executable":{"path":{"encoding":"unix_bytes","value":"2f80"},"arguments":["private-canary"]}});
    for details in [true, false] {
        let mut r = Record::new("local", "test", "sample", "local", None);
        event(
            &mut r,
            &example,
            Disclosure {
                details,
                notes: false,
            },
        );
        for (name, expected) in [
            ("entry_credentials.uid", "1000"),
            ("completion_credentials.gid", "0"),
            ("mutation.operation", "write"),
            ("mutation.bytes_written", "19"),
            ("execution.event_id", "exec:sample"),
            ("file.inode", "5"),
            ("evidence.kind", "input_read"),
            ("evidence.input_file.inode", "123"),
        ] {
            assert_eq!(r.fields[name], expected);
        }
        let plain = serde_json::to_string(&r).unwrap();
        assert!(!plain.contains("private-canary"));
        assert_eq!(plain.contains("/demo"), details);
        assert_eq!(plain.contains("2f80"), details);
    }
}
