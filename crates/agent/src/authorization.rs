//! Authorization policy for the local Unix control interface.

/// Immutable authorization policy captured when the control socket is created.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ControlAuthorization {
    owner_uid: u32,
}

impl ControlAuthorization {
    /// Restricts access to root and the account that owns the daemon socket.
    pub(crate) const fn owner_only(owner_uid: u32) -> Self {
        Self { owner_uid }
    }

    /// Evaluates credentials supplied by the kernel, never caller-provided data.
    pub(crate) const fn permits(self, peer_uid: u32) -> bool {
        peer_uid == 0 || peer_uid == self.owner_uid
    }

    /// Returns the owner used for startup diagnostics and policy tests.
    pub(crate) const fn owner_uid(self) -> u32 {
        self.owner_uid
    }
}

#[cfg(test)]
mod tests {
    use super::ControlAuthorization;

    #[test]
    fn permits_root_and_the_daemon_owner() {
        let policy = ControlAuthorization::owner_only(1_000);

        assert!(policy.permits(0));
        assert!(policy.permits(1_000));
    }

    #[test]
    fn rejects_other_accounts() {
        let policy = ControlAuthorization::owner_only(1_000);

        assert!(!policy.permits(1_001));
        assert!(!policy.permits(u32::MAX));
    }
}
