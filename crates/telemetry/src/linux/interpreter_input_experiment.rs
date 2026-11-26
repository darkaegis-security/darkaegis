//! Explicit-interpreter input joins shared by the probe and scoped observer.
//!
//! Confirms a qualified file operand was opened and successfully read by the
//! same exact interpreter execution and file handle. This never establishes
//! statement execution, content versions, maliciousness or response authority.

use std::collections::HashMap;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::Arc;

use aya::maps::{Array, MapData, RingBuf};
use aya::programs::FExit;
use aya::{Btf, Ebpf};

use darkaegis_common::runtime_image::HeldRuntimeImage;
use tokio::io::unix::AsyncFd;

/// Pinned regular file identity. No basename grants interpreter status.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InputFile {
    /// Kernel superblock device major.
    pub major: u32,
    /// Kernel superblock device minor.
    pub minor: u32,
    /// Kernel inode.
    pub inode: u64,
    /// Source-time inode mode.
    pub mode: u32,
}
impl InputFile {
    fn valid(self) -> bool {
        self.inode != 0 && self.mode & 0o170000 == 0o100000 && self.mode & !0xffff == 0
    }
}

/// Exact actor for one execution, not a PID-only identity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InputActor {
    /// Group leader ID; nonleader threads are not qualified here.
    pub pid: u32,
    /// Exact task birth in kernel monotonic nanoseconds.
    pub birth_ns: u64,
    /// Successful exec counter from the same task.
    pub epoch: u64,
    /// Installed interpreter object sampled at this operation.
    pub image: InputFile,
}

/// Distinct operation semantics from one ordered kernel ring.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum InputOperation {
    /// Post-success arguments; none means privacy opt-in was disabled.
    Exec {
        /// Lossless argv, including argv[0], only after explicit opt-in.
        arguments: Option<Vec<Vec<u8>>>,
        /// The fixed source cap omitted argument bytes.
        truncated: bool,
    },
    /// Kernel-copied original open name and actual resolved file object.
    Open {
        /// Opaque source-attachment open-file token.
        handle: u64,
        /// Kernel-copied name used for this resolved open.
        path: Vec<u8>,
        /// Actual file object returned by the kernel open.
        file: InputFile,
        /// The complete open name could not fit the source cap.
        truncated: bool,
    },
    /// Positive vfs_read result on the same held open-file description.
    Read {
        /// The same token assigned at resolved open.
        handle: u64,
        /// Operation-time file object from the held description.
        file: InputFile,
    },
}

/// One metadata record. Handle IDs are scoped to this source attachment.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InputRecord {
    /// Operation time from the actual hook, not delivery time.
    pub timestamp_ns: u64,
    /// Exact operation-time actor and installed image.
    pub actor: InputActor,
    /// Typed operation.
    pub operation: InputOperation,
}

/// Decode the fixed 608-byte wire, with lossless argument/path bytes.
pub fn decode_input_record(bytes: &[u8]) -> Result<InputRecord, &'static str> {
    if bytes.len() != 608 {
        return Err("interpreter_input_wire_size");
    }
    let n64 = |i| u64::from_ne_bytes(bytes[i..i + 8].try_into().expect("fixed wire bounds"));
    let n32 = |i| u32::from_ne_bytes(bytes[i..i + 4].try_into().expect("fixed wire bounds"));
    let actor = InputActor {
        pid: n32(32),
        birth_ns: n64(8),
        epoch: n64(16),
        image: InputFile {
            inode: n64(24),
            major: n32(40),
            minor: n32(44),
            mode: n32(48),
        },
    };
    let timestamp_ns = n64(0);
    let length = n32(84) as usize;
    let flags = n32(88);
    if actor.pid == 0
        || n32(36) != actor.pid
        || actor.birth_ns == 0
        || actor.epoch == 0
        || timestamp_ns <= actor.birth_ns
        || !actor.image.valid()
        || length > 512
        || n32(92) != 0
        || bytes[96 + length..].iter().any(|b| *b != 0)
    {
        return Err("interpreter_input_wire_identity_or_bounds");
    }
    let handle = n64(56);
    let file = InputFile {
        inode: n64(64),
        major: n32(72),
        minor: n32(76),
        mode: n32(80),
    };
    let raw = &bytes[96..96 + length];
    let operation = match n32(52) {
        1 => {
            if handle != 0
                || file
                    != (InputFile {
                        inode: 0,
                        major: 0,
                        minor: 0,
                        mode: 0,
                    })
            {
                return Err("interpreter_input_wire_exec");
            }
            let arguments = match flags {
                2 if length == 0 => None,
                0 | 1 if length > 0 => {
                    if flags == 0 && raw.last() != Some(&0) {
                        return Err("interpreter_input_wire_argv");
                    }
                    let complete = if flags == 1 {
                        raw.iter()
                            .rposition(|b| *b == 0)
                            .map_or(&[][..], |n| &raw[..n])
                    } else {
                        &raw[..length - 1]
                    };
                    Some(if complete.is_empty() && flags == 1 {
                        vec![]
                    } else {
                        complete.split(|b| *b == 0).map(<[u8]>::to_vec).collect()
                    })
                }
                _ => return Err("interpreter_input_wire_argv"),
            };
            InputOperation::Exec {
                arguments,
                truncated: flags == 1,
            }
        }
        2 if handle != 0
            && file.valid()
            && flags <= 1
            && length > 1
            && raw.last() == Some(&0)
            && !raw[..length - 1].contains(&0) =>
        {
            InputOperation::Open {
                handle,
                path: raw[..length - 1].to_vec(),
                file,
                truncated: flags == 1,
            }
        }
        3 if handle != 0 && file.valid() && flags == 0 && length == 0 => {
            InputOperation::Read { handle, file }
        }
        _ => return Err("interpreter_input_wire_operation"),
    };
    Ok(InputRecord {
        timestamp_ns,
        actor,
        operation,
    })
}

/// Cumulative source counters. Repeated reads are deliberately coalesced.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct InputHealth {
    /// Kernel field/argument/map read or update failures.
    pub failures: u64,
    /// Lost ring records.
    pub ring_drops: u64,
    /// Positive regular-file reads without a valid tracked open.
    pub unbound_reads: u64,
    /// Extra positive reads of a handle already reported once.
    pub coalesced_reads: u64,
    /// Operations by unsupported nonleader threads.
    pub nonleader_gaps: u64,
}
impl InputHealth {
    /// Whether all source/coverage counters are clean; coalescing is not loss.
    pub fn is_clean(self) -> bool {
        self.failures == 0
            && self.ring_drops == 0
            && self.unbound_reads == 0
            && self.nonleader_gaps == 0
    }
}

/// Explicitly selected runtime grammar, never inferred from executable names.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RuntimeProfile {
    /// Qualified shell direct-file form, with optional `--` only.
    ShellDirectFile,
    /// Qualified CPython direct-file form, with optional `--` only.
    CPythonDirectFile,
}

/// Held trusted interpreter descriptor, exact object and expected digest.
pub struct InterpreterPin {
    held: HeldRuntimeImage,
    image: InputFile,
    digest: [u8; 32],
    profile: RuntimeProfile,
}

impl InterpreterPin {
    /// Exact image identity of the held trusted runtime descriptor.
    pub fn image_identity(&self) -> InputFile {
        self.image
    }
    /// Current configured path/object binding, without rehashing every tick.
    pub fn selection_current(&self) -> bool {
        self.held.selection_current()
    }
    /// Explicit grammar selected for this verified image.
    pub fn profile(&self) -> RuntimeProfile {
        self.profile
    }
    /// Admit a caller-selected runtime using an independently supplied expected
    /// digest. Protected regular files only; symlinks resolve before holding the
    /// final descriptor. This is not a basename-based allowlist.
    pub fn open_verified(
        path: &Path,
        expected: [u8; 32],
        profile: RuntimeProfile,
    ) -> Result<Self, String> {
        Self::open_report(path, expected, profile).0
    }
    /// Diagnostic digest comes from the same held object as verification.
    /// A failed match never returns a trusted pin.
    pub fn open_report(
        path: &Path,
        expected: [u8; 32],
        profile: RuntimeProfile,
    ) -> (Result<Self, String>, Option<String>) {
        let held = match HeldRuntimeImage::open(path, rustix::process::geteuid().as_raw()) {
            Ok(held) => held,
            Err(error) => return (Err(error.to_string()), None),
        };
        let observed = Some(held.sha256());
        if held.digest() != expected {
            return (Err("runtime_digest_mismatch".into()), observed);
        }
        let metadata = match held.metadata() {
            Ok(m) => m,
            Err(error) => return (Err(error.to_string()), None),
        };
        let pinned = Self {
            image: InputFile {
                major: libc::major(metadata.dev()),
                minor: libc::minor(metadata.dev()),
                inode: metadata.ino(),
                mode: metadata.mode(),
            },
            held,
            digest: expected,
            profile,
        };
        match pinned.revalidate() {
            Ok(()) => (Ok(pinned), observed),
            Err(error) => (Err(error), None),
        }
    }
    fn revalidate(&self) -> Result<(), String> {
        self.held.revalidate().map_err(|e| e.to_string())
    }
}

/// What a bounded parser can establish about this invocation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum InputSelection {
    /// Exact lossless file operand; no path normalization or later stat lookup.
    File(Vec<u8>),
    /// Argument capture has not been opted in.
    ArgumentsDisabled,
    /// An incomplete argument snapshot is insufficient.
    ArgumentsTruncated,
    /// Installed image does not match a trusted runtime pin.
    UnverifiedInterpreter,
    /// Command, module, syntax-only or other options require separate grammar.
    UnsupportedOptions,
    /// Stdin, interactive or missing/empty operand.
    NoFileOperand,
}

fn select_file(arguments: Option<&[Vec<u8>]>, truncated: bool) -> InputSelection {
    let Some(arguments) = arguments else {
        return InputSelection::ArgumentsDisabled;
    };
    if truncated {
        return InputSelection::ArgumentsTruncated;
    }
    let mut position = 1;
    if arguments.get(position).is_some_and(|s| s == b"--") {
        position += 1;
    }
    let Some(path) = arguments.get(position) else {
        return InputSelection::NoFileOperand;
    };
    if path.is_empty() || path == b"-" {
        return InputSelection::NoFileOperand;
    }
    if position == 1 && path.first() == Some(&b'-') {
        return InputSelection::UnsupportedOptions;
    }
    InputSelection::File(path.clone())
}

/// Confirmed invocation/file-handle/read relation; no statement execution claim.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InterpreterInputRead {
    /// Same exact execution throughout the relation.
    pub actor: InputActor,
    /// Explicitly selected trusted runtime grammar.
    pub profile: RuntimeProfile,
    /// Digest of the held and revalidated runtime image.
    pub interpreter_sha256: [u8; 32],
    /// File operand exactly as supplied/opened, including relative/symlink form.
    pub operand: Vec<u8>,
    /// Actual resolved regular file object, without a content-version claim.
    pub file: InputFile,
    /// Opaque open token, scoped to this source attachment.
    pub handle: u64,
    /// Source-time successful exec, resolved open and successful read.
    pub source_times_ns: [u64; 3],
}
struct Opened {
    file: InputFile,
    time: u64,
    reported: bool,
}
struct Execution {
    actor: InputActor,
    exec_time: u64,
    pin: Option<usize>,
    selection: InputSelection,
    opened: HashMap<u64, Opened>,
}

/// Conservative bounded experimental join, requiring explicit argument consent.
pub struct InterpreterInputJoin {
    pins: Vec<Arc<InterpreterPin>>,
    arguments_permitted: bool,
    capacity: usize,
    scope: Option<(u32, u64)>,
    execution: Option<Execution>,
    last_time: u64,
    last_handle: u64,
    poisoned: bool,
}
impl InterpreterInputJoin {
    /// Construct at most eight explicit runtime pins and 1–256 matching opens.
    pub fn new(
        pins: Vec<InterpreterPin>,
        arguments_permitted: bool,
        capacity: usize,
    ) -> Result<Self, &'static str> {
        Self::new_shared(
            pins.into_iter().map(Arc::new).collect(),
            arguments_permitted,
            capacity,
        )
    }
    /// Share held immutable runtime pins across independently bounded actors.
    pub fn new_shared(
        pins: Vec<Arc<InterpreterPin>>,
        arguments_permitted: bool,
        capacity: usize,
    ) -> Result<Self, &'static str> {
        if pins.len() > 8 || !(1..=256).contains(&capacity) {
            return Err("interpreter_input_capacity");
        }
        if pins
            .iter()
            .enumerate()
            .any(|(i, p)| pins[..i].iter().any(|old| old.image == p.image))
        {
            return Err("interpreter_input_ambiguous_profile");
        }
        Ok(Self {
            pins,
            arguments_permitted,
            capacity,
            scope: None,
            execution: None,
            last_time: 0,
            last_handle: 0,
            poisoned: false,
        })
    }
    /// Current selection/coverage limit, for operator explanations and receipts.
    pub fn selection(&self) -> Option<&InputSelection> {
        self.execution.as_ref().map(|e| &e.selection)
    }
    /// Consume exact source records; gaps poison the attachment permanently.
    pub fn observe(
        &mut self,
        record: InputRecord,
        health: InputHealth,
    ) -> Result<Option<InterpreterInputRead>, String> {
        if self.poisoned {
            return Err("interpreter_input_source_poisoned".to_owned());
        }
        let result = if !health.is_clean() {
            Err("interpreter_input_source_gap".to_owned())
        } else {
            self.join(record)
        };
        if result.is_err() {
            self.poisoned = true;
            self.execution = None;
        }
        result
    }
    fn join(&mut self, record: InputRecord) -> Result<Option<InterpreterInputRead>, String> {
        let actor = record.actor;
        if actor.pid == 0
            || actor.birth_ns == 0
            || actor.epoch == 0
            || !actor.image.valid()
            || record.timestamp_ns <= actor.birth_ns
            || record.timestamp_ns <= self.last_time
            || self.scope.is_some_and(|s| s != (actor.pid, actor.birth_ns))
        {
            return Err("interpreter_input_identity_or_order".to_owned());
        }
        self.last_time = record.timestamp_ns;
        self.scope = Some((actor.pid, actor.birth_ns));
        if let InputOperation::Exec {
            arguments,
            truncated,
        } = record.operation
        {
            if arguments.is_some() && !self.arguments_permitted {
                return Err("interpreter_input_argument_consent".to_owned());
            }
            if self
                .execution
                .as_ref()
                .is_some_and(|e| actor.epoch <= e.actor.epoch)
            {
                return Err("interpreter_input_exec_replay".to_owned());
            }
            let pin = self.pins.iter().position(|pin| pin.image == actor.image);
            let selection = if pin.is_some() {
                select_file(arguments.as_deref(), truncated)
            } else {
                InputSelection::UnverifiedInterpreter
            };
            self.execution = Some(Execution {
                actor,
                exec_time: record.timestamp_ns,
                pin,
                selection,
                opened: HashMap::new(),
            });
            return Ok(None);
        }
        let Some(e) = self.execution.as_mut() else {
            return Ok(None);
        };
        if actor != e.actor {
            return Err("interpreter_input_missing_exec_or_image_change".to_owned());
        }
        match record.operation {
            InputOperation::Open {
                handle,
                path,
                file,
                truncated,
            } => {
                if handle <= self.last_handle || !file.valid() {
                    return Err("interpreter_input_open_identity".to_owned());
                }
                self.last_handle = handle;
                if !truncated
                    && matches!(&e.selection,InputSelection::File(operand) if *operand==path)
                {
                    if e.opened.len() >= self.capacity {
                        return Err("interpreter_input_open_capacity".to_owned());
                    }
                    e.opened.insert(
                        handle,
                        Opened {
                            file,
                            time: record.timestamp_ns,
                            reported: false,
                        },
                    );
                }
            }
            InputOperation::Read { handle, file } => {
                let Some(open) = e.opened.get_mut(&handle) else {
                    return Ok(None);
                };
                if file != open.file || open.reported || record.timestamp_ns <= open.time {
                    return Err("interpreter_input_read_handle_mismatch".to_owned());
                }
                let pin = &self.pins[e.pin.ok_or("interpreter_input_pin_missing")?];
                pin.revalidate()?;
                let InputSelection::File(operand) = &e.selection else {
                    return Err("interpreter_input_operand_missing".to_owned());
                };
                open.reported = true;
                return Ok(Some(InterpreterInputRead {
                    actor,
                    profile: pin.profile,
                    interpreter_sha256: pin.digest,
                    operand: operand.clone(),
                    file,
                    handle,
                    source_times_ns: [e.exec_time, open.time, record.timestamp_ns],
                }));
            }
            InputOperation::Exec { .. } => unreachable!("handled above"),
        }
        Ok(None)
    }
}

/// Temporary source with a single held owned TGID; never all-process capture.
pub struct LinuxInterpreterInputSource {
    watch: Array<MapData, u32>,
    opt_in: Array<MapData, u32>,
    events: AsyncFd<RingBuf<MapData>>,
    counters: Array<MapData, u64>,
    open_hook: &'static str,
    _object: Ebpf,
}
impl LinuxInterpreterInputSource {
    /// Capability-based attachment, initially disabled. Native x86-64 only has
    /// been qualified; missing BTF/hooks/trampolines explicitly refuse capture.
    pub fn attach(path: &Path) -> Result<Self, String> {
        if std::env::consts::ARCH != "x86_64" {
            return Err("interpreter_input_unavailable: unqualified architecture".to_owned());
        }
        Self::attach_inner(path).map_err(|e| format!("interpreter_input_unavailable: {e}"))
    }
    fn attach_inner(path: &Path) -> Result<Self, String> {
        let btf = Btf::from_sys_fs().map_err(|e| e.to_string())?;
        let mut object = Ebpf::load_file(path).map_err(|e| e.to_string())?;
        let p: &mut FExit = object
            .program_mut("da_input_open")
            .ok_or("missing interpreter input program")?
            .try_into()
            .map_err(|e: aya::programs::ProgramError| e.to_string())?;
        let open_hook = match p.load("do_file_open", &btf) {
            Ok(()) => "do_file_open",
            Err(aya::programs::ProgramError::Btf(aya::BtfError::UnknownBtfTypeName { .. })) => {
                p.load("do_filp_open", &btf)
                    .map_err(|e| format!("do_filp_open: {e:?}"))?;
                "do_filp_open"
            }
            Err(error) => return Err(format!("do_file_open: {error:?}")),
        };
        p.attach().map_err(|e| e.to_string())?;
        for (program, function) in [("da_input_read", "vfs_read")] {
            let p: &mut FExit = object
                .program_mut(program)
                .ok_or("missing interpreter input program")?
                .try_into()
                .map_err(|e: aya::programs::ProgramError| e.to_string())?;
            p.load(function, &btf)
                .map_err(|e| format!("{function}: {e:?}"))?;
            p.attach().map_err(|e| e.to_string())?;
        }
        super::attach_fentry(&mut object, "da_input_release", "__fput", &btf)?;
        super::attach_raw_tracepoint(&mut object, "da_input_exec", "sched_process_exec")?;
        let mut array = |name| {
            Array::<_, u32>::try_from(object.take_map(name).ok_or("missing input selector")?)
                .map_err(|e| e.to_string())
        };
        let watch = array("PRE_EXEC_IMAGE_WATCH_PID")?;
        let opt_in = array("INPUT_ARGUMENT_OPT_IN")?;
        let all = array("PRE_EXEC_IMAGE_WATCH_ALL")?;
        if all.get(&0, 0).map_err(|e| e.to_string())? != 0
            || watch.get(&0, 0).map_err(|e| e.to_string())? != 0
            || opt_in.get(&0, 0).map_err(|e| e.to_string())? != 0
        {
            return Err("capture must initially be disabled".to_owned());
        }
        let ring = RingBuf::try_from(
            object
                .take_map("PRE_EXEC_IMAGE_EVENTS")
                .ok_or("missing input ring")?,
        )
        .map_err(|e| e.to_string())?;
        let counters = Array::try_from(
            object
                .take_map("INPUT_HEALTH")
                .ok_or("missing input health")?,
        )
        .map_err(|e| e.to_string())?;
        if counters.len() != 5 {
            return Err("input health ABI mismatch".to_owned());
        }
        Ok(Self {
            watch,
            opt_in,
            events: AsyncFd::new(ring).map_err(|e| e.to_string())?,
            counters,
            open_hook,
            _object: object,
        })
    }
    /// Actual BTF-selected open target, included in compatibility receipts.
    pub fn open_hook(&self) -> &'static str {
        self.open_hook
    }
    /// Count live internal file keys, used to qualify final-release cleanup.
    pub fn tracked_handle_count(&self) -> Result<usize, String> {
        let map = aya::maps::HashMap::<_, u64, [u8; 56]>::try_from(
            self._object
                .map("INPUT_HANDLES")
                .ok_or("missing handle map")?,
        )
        .map_err(|e| e.to_string())?;
        let mut count = 0;
        for key in map.keys() {
            key.map_err(|e| e.to_string())?;
            count += 1;
        }
        Ok(count)
    }
    /// Select one held owned group leader and explicitly consent to its args.
    pub fn select_pid(&mut self, pid: u32, arguments_permitted: bool) -> Result<(), String> {
        if pid == 0 || self.watch.get(&0, 0).map_err(|e| e.to_string())? != 0 {
            return Err("one fresh owned PID required".to_owned());
        }
        self.opt_in
            .set(0, u32::from(arguments_permitted), 0)
            .map_err(|e| e.to_string())?;
        self.watch.set(0, pid, 0).map_err(|e| e.to_string())
    }
    /// Read all cumulative gap and coalescing counters.
    pub fn health(&self) -> Result<InputHealth, String> {
        let get = |i| self.counters.get(&i, 0).map_err(|e| e.to_string());
        Ok(InputHealth {
            failures: get(0)?,
            ring_drops: get(1)?,
            unbound_reads: get(2)?,
            coalesced_reads: get(3)?,
            nonleader_gaps: get(4)?,
        })
    }
    /// Read one validated record and current source health.
    pub async fn next_event(&mut self) -> Result<(InputRecord, InputHealth), String> {
        loop {
            let next = {
                let mut ready = self
                    .events
                    .readable_mut()
                    .await
                    .map_err(|e| e.to_string())?;
                if let Some(bytes) = ready.get_inner_mut().next() {
                    Some(decode_input_record(&bytes).map_err(str::to_owned)?)
                } else {
                    ready.clear_ready();
                    None
                }
            };
            if let Some(record) = next {
                return Ok((record, self.health()?));
            }
        }
    }
}
impl Drop for LinuxInterpreterInputSource {
    fn drop(&mut self) {
        let _ = self.watch.set(0, 0, 0);
        let _ = self.opt_in.set(0, 0, 0);
    }
}
