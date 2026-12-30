//! Disposable fixtures. No system account, configured directory or service is touched.
use super::*;
use std::{
    io::Write,
    os::unix::fs::{PermissionsExt, symlink},
    path::PathBuf,
};
struct Lab(PathBuf);
impl Drop for Lab {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
impl Lab {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!("da-vault-{}", random().unwrap()));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        fs::write(root.join("sample"), b"harmless fixture content").unwrap();
        Self(root)
    }
    fn request(&self, action: Action) -> Result<Report> {
        serve(
            &self.0.join("vault"),
            Policy {
                directories: vec![self.0.display().to_string()],
            },
            Command { operation: action },
        )
    }
    fn call(&self, action: Action) -> Report {
        self.request(action).unwrap()
    }
    fn path(&self) -> String {
        self.0.join("sample").display().to_string()
    }
    fn inspect(&self) -> String {
        self.call(Action::Inspect { path: self.path() })
            .ticket
            .unwrap()
    }
    fn hold(&self) -> Item {
        let r = self.call(Action::Hold {
            ticket: self.inspect(),
            reason: "test intervention".into(),
        });
        assert_eq!(r.outcome, "held");
        assert!(!Path::new(&self.path()).exists());
        r.items[0].clone()
    }
    fn check(&self, i: &Item) -> Report {
        self.call(Action::Check { id: i.id.clone() })
    }
}
fn restore(ticket: String) -> Action {
    Action::Restore {
        ticket,
        reason: "reviewed false positive".to_owned(),
    }
}
#[test]
fn reversible_and_survives_reopen_and_existing_writer() {
    let l = Lab::new();
    fs::set_permissions(l.path(), fs::Permissions::from_mode(0o751)).unwrap();
    let mut old = fs::OpenOptions::new().append(true).open(l.path()).unwrap();
    let held = l.hold();
    old.write_all(b"later bytes").unwrap();
    let review = l.check(&held);
    assert_eq!(review.outcome, "verified");
    assert!(
        !serde_json::to_string(&review)
            .unwrap()
            .contains("harmless fixture content")
    );
    let ticket = review.ticket.unwrap();
    let restored = l.call(restore(ticket.clone()));
    assert_eq!(restored.outcome, "restored");
    assert_eq!(fs::read(l.path()).unwrap(), b"harmless fixture content");
    assert_eq!(
        fs::metadata(l.path()).unwrap().permissions().mode() & 0o777,
        0o751
    );
    assert!(l.request(restore(ticket)).is_err());
    let verify = l.check(&held);
    let ticket = verify.ticket.unwrap();
    let op = Action::SignOff {
        ticket,
        checks: Box::new(std::array::from_fn(|_| "verified test case".into())),
    };
    let final_state = l.call(op);
    assert!(final_state.items[0].signed_off);
    assert_eq!(final_state.history.len(), 5);
    fs::write(l.path(), b"changed").unwrap();
    assert!(l.check(&held).ticket.is_none());
}
#[test]
fn refuse_stale_or_conflicting_target_without_unlink() {
    let l = Lab::new();
    let ticket = l.inspect();
    fs::write(l.path(), b"different").unwrap();
    let r = l.call(Action::Hold {
        ticket,
        reason: "wrong item".into(),
    });
    assert_eq!(r.items[0].state, "refused");
    assert_eq!(fs::read(l.path()).unwrap(), b"different");
    let item = l.hold();
    let ticket = l.check(&item).ticket.unwrap();
    fs::write(l.path(), b"replacement").unwrap();
    let result = l.call(restore(ticket));
    assert_eq!(result.items[0].state, "held");
    assert!(result.outcome.contains("occupied"));
    assert_eq!(fs::read(l.path()).unwrap(), b"replacement");
    fs::remove_file(l.path()).unwrap();
    assert!(l.check(&item).ticket.is_some());
    let db = connect(&l.0.join("vault")).unwrap();
    db.execute(
        "UPDATE items SET bytes=zeroblob(length(bytes)) WHERE id=?",
        [item.id.clone()],
    )
    .unwrap();
    let failed = l.check(&item);
    assert!(failed.outcome.contains("digest mismatch"));
    assert!(failed.ticket.is_none());
}
#[test]
fn deny_links_privileged_modes_unapproved_and_over_limit() {
    let l = Lab::new();
    for base in [
        "/",
        "/usr/bin",
        "/etc",
        "/srv/../etc",
        "/var/lib/darkaegis",
        "/proc",
        "/tmp/child",
        "/home",
    ] {
        assert!(!files::scope_ok(base))
    }
    assert!(files::scope_ok("/srv/uploads"));
    let inspect = || l.request(Action::Inspect { path: l.path() });
    let link = l.0.join("link");
    fs::hard_link(l.path(), &link).unwrap();
    assert!(inspect().is_err());
    fs::remove_file(&link).unwrap();
    symlink(l.path(), &link).unwrap();
    assert!(
        l.request(Action::Inspect {
            path: link.display().to_string()
        },)
            .is_err()
    );
    fs::set_permissions(l.path(), fs::Permissions::from_mode(0o4755)).unwrap();
    assert!(inspect().is_err());
    fs::set_permissions(l.path(), fs::Permissions::from_mode(0o644)).unwrap();
    File::create(l.path())
        .unwrap()
        .set_len(files::MAX_BYTES + 1)
        .unwrap();
    assert!(inspect().is_err());
}

#[test]
fn expired_ticket_leaves_vault_intact() {
    let l = Lab::new();
    let item = l.hold();
    let ticket = l.check(&item).ticket.unwrap();
    let db = connect(&l.0.join("vault")).unwrap();
    db.execute("UPDATE tickets SET expires=0", []).unwrap();
    assert!(l.request(restore(ticket)).is_err());
    assert_eq!(l.check(&item).outcome, "verified");
    assert!(!Path::new(&l.path()).exists());
}
