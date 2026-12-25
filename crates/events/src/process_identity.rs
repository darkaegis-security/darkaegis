//! Versioned process-generation domains. Historical identities are never
//! silently promoted to exact kernel birth, even when numeric values coincide.
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Source ID families that encode the boot, source clock and PID in that order.
pub const BOOT_SCOPED_SOURCE_FAMILIES: &[&str] = &[
    "exec",
    "fork",
    "exit",
    "network",
    "network_flow",
    "file",
    "file_access",
    "memory",
    "fault",
    "privilege",
    "process_access",
    "image",
    "interpreter",
    "identity",
    "mutation",
    "file_permission",
];

/// Extract the boot scope carried by a canonical Linux source identifier.
/// Diagnostics and arbitrary historical identifiers have no inferred boot.
/// This is a retained-record scope, not proof of a live task's identity.
pub fn source_event_boot_session_id(event_id: &str) -> Option<&str> {
    let mut parts = event_id.split(':');
    if !BOOT_SCOPED_SOURCE_FAMILIES.contains(&parts.next()?) {
        return None;
    }
    let boot = parts.next()?;
    if !valid_boot_session_id(boot) {
        return None;
    }
    parts.next()?.parse::<u64>().ok()?;
    parts.next()?.parse::<u32>().ok().filter(|pid| *pid != 0)?;
    Some(boot)
}

/// Bounded, unambiguous token used by the existing canonical Linux IDs.
pub fn valid_boot_session_id(boot: &str) -> bool {
    !boot.is_empty()
        && boot.len() <= 128
        && boot
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// The source contract giving a process generation its meaning.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessGenerationDomain {
    /// Historical fork/procfs-derived generation with no exact-birth guarantee.
    #[default]
    Legacy,
    /// Exact host-kernel monotonic thread-group birth, scoped by host and boot.
    LinuxTaskBirthMonotonicNsV1,
}
impl ProcessGenerationDomain {
    /// Stable wire and query label. Omitted domains in historical bodies are legacy.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Legacy => "legacy",
            Self::LinuxTaskBirthMonotonicNsV1 => "linux_task_birth_monotonic_ns_v1",
        }
    }
    /// Whether the legacy wire shape must be retained without an extra field.
    pub const fn is_legacy(&self) -> bool {
        matches!(self, Self::Legacy)
    }
}
impl std::str::FromStr for ProcessGenerationDomain {
    type Err = &'static str;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "legacy" => Ok(Self::Legacy),
            "linux_task_birth_monotonic_ns_v1" => Ok(Self::LinuxTaskBirthMonotonicNsV1),
            _ => Err("unknown process generation domain"),
        }
    }
}

/// Process reference; equality includes the generation's source contract.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct ProcessIdentity {
    /// Operating-system process identifier.
    pub pid: u32,
    /// Exact or historical generation value interpreted only with its domain.
    pub start_time_monotonic_ns: Option<u64>,
    /// Explicit source contract; absence in retained historical JSON means legacy.
    pub generation_domain: ProcessGenerationDomain,
}

/// Process summary associated with a security finding.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AlertProcessIdentity {
    /// Host process identifier at finding creation.
    pub pid: u32,
    /// Generation interpreted only with its domain.
    pub start_time_monotonic_ns: Option<u64>,
    /// Rule-supplied path or task label, never a complete command line.
    pub executable: Option<String>,
    /// Explicit source contract, preserved independently of executable labels.
    pub generation_domain: ProcessGenerationDomain,
}

#[derive(Deserialize, Serialize)]
#[serde(untagged)]
enum Generation {
    Number(u64),
    Decimal(String),
}
fn encode(value: Option<u64>, domain: ProcessGenerationDomain) -> Option<Generation> {
    value.map(|n| {
        if domain.is_legacy() {
            Generation::Number(n)
        } else {
            Generation::Decimal(n.to_string())
        }
    })
}
fn decode<E: serde::de::Error>(
    value: Option<Generation>,
    domain: ProcessGenerationDomain,
) -> Result<Option<u64>, E> {
    match value {
        None => Ok(None),
        Some(Generation::Number(n)) if domain.is_legacy() => Ok(Some(n)),
        Some(Generation::Decimal(text)) if !domain.is_legacy() => {
            let value = text.parse::<u64>().map_err(E::custom)?;
            if value.to_string() != text {
                return Err(E::custom("generation must be canonical unsigned decimal"));
            }
            Ok(Some(value))
        }
        _ => Err(E::custom(
            "exact birth requires a decimal string; legacy generations require an integer",
        )),
    }
}

/// Lossless generation transport for new IPC tree summaries. Retained numeric
/// summaries can still be read; process event bodies use domain-specific serde.
pub mod optional_decimal_generation {
    use super::*;
    /// Encode a present generation as canonical unsigned decimal text.
    pub fn serialize<S: Serializer>(value: &Option<u64>, s: S) -> Result<S::Ok, S::Error> {
        value.map(|n| n.to_string()).serialize(s)
    }
    /// Read new text or an existing numeric summary without rounding.
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> {
        match Option::<Generation>::deserialize(d)? {
            None => Ok(None),
            Some(Generation::Number(n)) => Ok(Some(n)),
            Some(Generation::Decimal(s)) => decode(
                Some(Generation::Decimal(s)),
                ProcessGenerationDomain::LinuxTaskBirthMonotonicNsV1,
            ),
        }
    }
}

macro_rules! identity_serde {
    ($name:ident $(,$field:ident:$ty:ty)*) => {
        impl Serialize for $name {
            fn serialize<S:Serializer>(&self,serializer:S)->Result<S::Ok,S::Error> {
                #[derive(Serialize)]
                struct Wire {pid:u32,start_time_monotonic_ns:Option<Generation>,$($field:$ty,)*
                    #[serde(skip_serializing_if="ProcessGenerationDomain::is_legacy")]
                    generation_domain:ProcessGenerationDomain}
                Wire{pid:self.pid,start_time_monotonic_ns:encode(self.start_time_monotonic_ns,self.generation_domain),
                    $($field:self.$field.clone(),)*generation_domain:self.generation_domain}.serialize(serializer)
            }
        }
        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D:Deserializer<'de>>(deserializer:D)->Result<Self,D::Error> {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Wire {pid:u32,start_time_monotonic_ns:Option<Generation>,$($field:$ty,)*
                    #[serde(default)]generation_domain:ProcessGenerationDomain}
                let value=Wire::deserialize(deserializer)?;
                Ok(Self{pid:value.pid,start_time_monotonic_ns:decode(value.start_time_monotonic_ns,value.generation_domain)?,
                    $($field:value.$field,)*generation_domain:value.generation_domain})
            }
        }
    }
}
identity_serde!(ProcessIdentity);
identity_serde!(AlertProcessIdentity,executable:Option<String>);

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn boot_scope_is_retained_only_for_canonical_source_identifiers() {
        assert_eq!(
            source_event_boot_session_id("exec:boot-a:12:42:42"),
            Some("boot-a")
        );
        assert_eq!(
            source_event_boot_session_id("fork:boot-b:12:42"),
            Some("boot-b")
        );
        for id in [
            "da-self-test-123",
            "arbitrary:boot-a:12:42",
            "exec::12:42",
            "exec:boot-a:not-time:42",
            "exec:boot-a:12:0",
            "exec:boot-a:12",
        ] {
            assert_eq!(source_event_boot_session_id(id), None, "{id}");
        }
    }
    #[test]
    fn legacy_roundtrip_and_exact_domain_never_alias() {
        let old = r#"{"pid":42,"start_time_monotonic_ns":9007199254740993}"#;
        let legacy: ProcessIdentity = serde_json::from_str(old).expect("legacy");
        assert_eq!(serde_json::to_string(&legacy).expect("serialize"), old);
        let exact = ProcessIdentity {
            generation_domain: ProcessGenerationDomain::LinuxTaskBirthMonotonicNsV1,
            ..legacy
        };
        assert_ne!(exact, legacy);
        let body = serde_json::to_value(exact).expect("exact");
        assert_eq!(body["start_time_monotonic_ns"], "9007199254740993");
        assert_eq!(
            serde_json::from_value::<ProcessIdentity>(body).expect("roundtrip"),
            exact
        );
        assert!(serde_json::from_str::<ProcessIdentity>(r#"{"pid":42,"start_time_monotonic_ns":42,"generation_domain":"linux_task_birth_monotonic_ns_v1"}"#).is_err());
        assert!(
            serde_json::from_str::<ProcessIdentity>(r#"{"pid":42,"start_time_monotonic_ns":"42"}"#)
                .is_err()
        );
    }
}
