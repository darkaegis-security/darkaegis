/* SPDX-License-Identifier: GPL-2.0-only
 * Explicit opt-in task-birth metadata source. The proprietary Rust collector
 * remains responsible for emission. Synchronous raw-tracepoint tail calls pass
 * scalars only; kernel pointers never cross this boundary or reach user space.
 */
typedef unsigned int u32;
typedef unsigned long long u64;
#define SEC(name) __attribute__((section(name), used))
#define __uint(name, value) int (*name)[value]
#define __type(name, value) value *name
#define INLINE static __attribute__((always_inline))
#define BIRTH_STATE_MARKER 0x42495254
/* Linux arch/x86/entry/syscalls/syscall_64.tbl, native 64-bit ABI. */
#define DA_X86_64_NR_MEMFD_CREATE 319
#define DA_X86_TS_COMPAT 0x0002U
#define DA_X86_X32_SYSCALL_BIT 0x40000000ULL
/* Explicit collector consent supplied by the loader, including in tests. */
const volatile unsigned char BIRTH_MEMFD_ENABLED = 0;
struct pid { u64 ino; } __attribute__((preserve_access_index));
struct super_block { unsigned int s_dev; } __attribute__((preserve_access_index));
struct inode { unsigned long i_ino; struct super_block *i_sb; } __attribute__((preserve_access_index));
struct file { struct inode *f_inode; } __attribute__((preserve_access_index));
struct mm_struct { struct file *exe_file; } __attribute__((preserve_access_index));
struct signal_struct { unsigned int flags; int group_exit_code; } __attribute__((preserve_access_index));
struct thread_info { u32 status; } __attribute__((preserve_access_index));
struct task_struct {
    struct thread_info thread_info;
    struct task_struct *group_leader, *real_parent;
    struct pid *thread_pid;
    struct mm_struct *mm;
    struct signal_struct *signal;
    int pid, tgid, exit_code;
    u64 start_time, start_boottime, self_exec_id;
} __attribute__((preserve_access_index));
struct seq_file;
struct bpf_iter_meta { struct seq_file *seq; } __attribute__((preserve_access_index));
struct bpf_iter__task { struct bpf_iter_meta *meta; struct task_struct *task; };
struct bpf_raw_tracepoint_args { u64 args[0]; };
/* Qualified x86-64 raw syscall ABI. CO-RE refuses incompatible kernels; no
 * guessed register offsets and no userspace pointer or string is read. */
struct pt_regs { u64 di, r8, orig_ax; } __attribute__((preserve_access_index));
struct birth_syscall_context { u64 pid_tgid, arg0, arg4, result; u32 syscall, kind; };
struct process_state { u64 start_time_ns, parent_start_time_ns; u32 parent_pid, reserved; };
struct birth_context {
    u64 timestamp_ns, start_time_ns, parent_start_time_ns, self_exec_id, inode;
    u32 pid, tid, parent_pid, parent_tid, kind, flags, exit_code, device_major, device_minor, reserved;
};
struct pinned_birth { u64 timestamp_ns, birth_ns, boottime_ns; u32 pid, reserved; };
struct task_identity {
    u64 timestamp_ns, start_monotonic_ns, start_boottime_ns, parent_start_monotonic_ns, self_exec_id;
    u32 pid, tid, parent_pid, kind;
};
_Static_assert(sizeof(struct process_state) == 24, "process state ABI");
_Static_assert(sizeof(struct birth_context) == 80, "birth context ABI");
_Static_assert(sizeof(struct pinned_birth) == 32, "pinned birth ABI");
_Static_assert(sizeof(struct task_identity) == 56, "iterator ABI");
_Static_assert(sizeof(struct birth_syscall_context) == 40, "syscall metadata ABI");
struct { __uint(type, 9); __uint(max_entries, 65536); __type(key, u32); __type(value, struct process_state); } PROCESS_STATES SEC(".maps");
struct { __uint(type, 6); __uint(max_entries, 1); __type(key, u32); __type(value, struct birth_context); } BIRTH_CTX SEC(".maps");
struct { __uint(type, 3); __uint(max_entries, 5); __type(key, u32); __type(value, u32); } BIRTH_CALLS SEC(".maps");
struct { __uint(type, 6); __uint(max_entries, 1); __type(key, u32); __type(value, struct birth_syscall_context); } BIRTH_SYS_CTX SEC(".maps");
/* Bounded historical bindings are keyed by kernel pidfs inode, never by PID.
 * User space additionally enforces age and pidfs descriptor type. Eviction is
 * a visible unknown attribution, never a numeric-PID fallback. */
struct { __uint(type, 9); __uint(max_entries, 65536); __type(key, u64); __type(value, struct pinned_birth); } BIRTH_PIDFDS SEC(".maps");
/* read/map failure, tail-call miss, unsupported pidfs binding, emitted hooks,
 * compatibility-ABI candidate observations excluded from memfd bookkeeping */
struct { __uint(type, 2); __uint(max_entries, 5); __type(key, u32); __type(value, u64); } BIRTH_LOSS SEC(".maps");
/* On single-argument sched_process_exit kernels, taskstats_exit receives
 * do_exit's atomic last-thread result before the scheduler event. The task's
 * own birth and pid_tgid bind the handoff across CPU migration and TID reuse. */
struct exit_witness { u64 thread_birth; u32 group_dead, reserved; };
struct { __uint(type, 9); __uint(max_entries, 4096); __type(key, u64); __type(value, struct exit_witness); } EXIT_WITNESSES SEC(".maps");
static long (*const delete_elem)(void *, const void *) = (void *)3;
static void *(*const lookup)(void *, const void *) = (void *)1;
static long (*const update)(void *, const void *, const void *, u64) = (void *)2;
static u64 (*const clock_ns)(void) = (void *)5;
static long (*const tail_call)(void *, void *, u32) = (void *)12;
static u64 (*const current_pid_tgid)(void) = (void *)14;
static void *(*const current_task)(void) = (void *)35;
static long (*const read_kernel)(void *, u32, const void *) = (void *)113;
static long (*const seq_write)(struct seq_file *, const void *, u32) = (void *)127;
#define READ(dst, obj, field) read_kernel(&(dst), sizeof(dst), __builtin_preserve_access_index(&(obj)->field))
INLINE void loss(u32 index) { u64 *n = lookup(&BIRTH_LOSS, &index); if (n) __sync_fetch_and_add(n, 1); }
/* Linux x86 in_ia32_syscall()/in_x32_syscall(). CS alone is insufficient:
 * 64-bit code can issue int $0x80. TS_COMPAT is set before raw sys_enter and
 * remains set through raw sys_exit. Unsupported candidates never tail-call
 * the native handlers. A failed CO-RE read is visible loss, not native consent.
 */
INLINE int native_memfd_candidate(u64 nr) {
    u64 native_nr = nr & ~DA_X86_X32_SYSCALL_BIT;
    if (native_nr != DA_X86_64_NR_MEMFD_CREATE && native_nr != 3 &&
        native_nr != 59 && native_nr != 322) return 0;
    struct task_struct *task = current_task();
    u32 status = 0;
    if (!task || READ(status, task, thread_info.status)) { loss(0); return 0; }
    if ((status & DA_X86_TS_COMPAT) || (nr & DA_X86_X32_SYSCALL_BIT)) {
        loss(4);
        return 0;
    }
    return 1;
}
INLINE int identity(struct task_struct *task, struct task_identity *out, u64 *pidfs_ino) {
    struct task_struct *leader = 0, *parent = 0, *parent_leader = 0;
    struct pid *kernel_pid = 0;
    if (!task || READ(leader, task, group_leader) || !leader ||
        READ(out->pid, task, tgid) || READ(out->tid, task, pid) ||
        READ(out->start_monotonic_ns, leader, start_time) ||
        READ(out->start_boottime_ns, leader, start_boottime) ||
        READ(out->self_exec_id, task, self_exec_id) ||
        READ(parent, task, real_parent) || !parent ||
        READ(parent_leader, parent, group_leader) || !parent_leader ||
        READ(out->parent_pid, parent_leader, tgid) ||
        READ(out->parent_start_monotonic_ns, parent_leader, start_time) ||
        !out->pid || !out->tid || !out->start_monotonic_ns) return -1;
    out->timestamp_ns = clock_ns();
    /* Lack of pidfs metadata must not contaminate lifecycle identities. */
    if (READ(kernel_pid, leader, thread_pid) || !kernel_pid ||
        READ(*pidfs_ino, kernel_pid, ino) || !*pidfs_ino) loss(2);
    return 0;
}
INLINE int retain(const struct task_identity *id, u64 ino) {
    struct process_state state = {id->start_monotonic_ns, id->parent_start_monotonic_ns, id->parent_pid, BIRTH_STATE_MARKER};
    if (update(&PROCESS_STATES, &id->pid, &state, 0)) return -1;
    if (ino) {
        struct pinned_birth birth = {id->timestamp_ns, id->start_monotonic_ns, id->start_boottime_ns, id->pid, 0};
        if (update(&BIRTH_PIDFDS, &ino, &birth, 0)) return -1;
    }
    return 0;
}
SEC("iter/task")
int da_task_birth_read(struct bpf_iter__task *ctx) {
    if (!ctx->task) return 0;
    struct task_identity id = {};
    u64 ino = 0;
    if (identity(ctx->task, &id, &ino) || retain(&id, ino) || seq_write(ctx->meta->seq, &id, sizeof(id))) loss(0);
    return 0;
}
INLINE int dispatch(struct bpf_raw_tracepoint_args *ctx, const struct task_identity *id, u32 kind, u32 group_dead) {
    u32 zero = 0;
    struct birth_context *out = lookup(&BIRTH_CTX, &zero);
    if (!out) { loss(0); return 0; }
    *out = (struct birth_context){.timestamp_ns = id->timestamp_ns,
        .start_time_ns = id->start_monotonic_ns, .parent_start_time_ns = id->parent_start_monotonic_ns,
        .self_exec_id = id->self_exec_id, .pid = id->pid, .tid = id->tid,
        .parent_pid = id->parent_pid, .kind = kind};
    if (kind == 1) {
        struct task_identity creator = {};
        u64 ino = 0;
        if (identity((void *)ctx->args[0], &creator, &ino) || retain(&creator, ino)) { loss(0); return 0; }
        out->parent_pid = creator.pid;
        out->parent_tid = creator.tid;
        out->parent_start_time_ns = creator.start_monotonic_ns;
    } else if (kind == 2) {
        struct task_struct *task = (void *)ctx->args[0];
        struct mm_struct *mm = 0; struct file *exe = 0; struct inode *inode = 0; struct super_block *sb = 0;
        u32 dev = 0;
        if (READ(mm, task, mm) || !mm || READ(exe, mm, exe_file) || !exe ||
            READ(inode, exe, f_inode) || !inode || READ(out->inode, inode, i_ino) || !out->inode ||
            READ(sb, inode, i_sb) || !sb || READ(dev, sb, s_dev) || !id->self_exec_id) { loss(0); return 0; }
        out->device_major = dev >> 20;
        out->device_minor = dev & ((1U << 20) - 1);
    } else {
        struct task_struct *task = (void *)ctx->args[0];
        struct signal_struct *signal = 0;
        u32 flags = 0;
        out->flags = group_dead; /* kernel group_dead, not leader exit */
        if (READ(out->exit_code, task, exit_code) || READ(signal, task, signal) || !signal || READ(flags, signal, flags)) { loss(0); return 0; }
        if ((flags & 4) && READ(out->exit_code, signal, group_exit_code)) { loss(0); return 0; }
    }
    loss(3);
    tail_call(ctx, &BIRTH_CALLS, kind - 1);
    loss(1); /* Successful tail calls never return. No legacy emitter fallback. */
    return 0;
}
SEC("raw_tracepoint/sched_process_fork")
int da_task_birth_fork(struct bpf_raw_tracepoint_args *ctx) {
    struct task_identity id = {}; u64 ino = 0;
    if (identity((void *)ctx->args[1], &id, &ino) || retain(&id, ino)) { loss(0); return 0; }
    return dispatch(ctx, &id, 1, 0);
}
SEC("raw_tracepoint/sched_process_exec")
int da_task_birth_exec(struct bpf_raw_tracepoint_args *ctx) {
    struct task_identity id = {}; u64 ino = 0;
    if (identity((void *)ctx->args[0], &id, &ino) || retain(&id, ino)) { loss(0); return 0; }
    return dispatch(ctx, &id, 2, 0);
}
SEC("raw_tracepoint/sched_process_exit")
int da_task_birth_exit(struct bpf_raw_tracepoint_args *ctx) {
    struct task_identity id = {}; u64 ino = 0;
    if (identity((void *)ctx->args[0], &id, &ino) || retain(&id, ino)) { loss(0); return 0; }
    return dispatch(ctx, &id, 3, ctx->args[1] != 0);
}
SEC("fentry/taskstats_exit")
int da_exit_witness(u64 *ctx) {
    struct task_struct *task = (void *)ctx[0];
    const u64 key = current_pid_tgid();
    const u32 group_dead = (u32)ctx[1];
    struct exit_witness w = {.group_dead = group_dead};
    if (!task || group_dead > 1 || READ(w.thread_birth, task, start_time) ||
        !w.thread_birth || update(&EXIT_WITNESSES, &key, &w, 0)) loss(0);
    return 0;
}
SEC("raw_tracepoint/sched_process_exit")
int da_task_exit_legacy(struct bpf_raw_tracepoint_args *ctx) {
    struct task_struct *task = (void *)ctx->args[0];
    const u64 key = current_pid_tgid();
    struct exit_witness *stored = lookup(&EXIT_WITNESSES, &key);
    if (!stored) { loss(0); return 0; }
    struct exit_witness w = *stored;
    u64 thread_birth = 0, ino = 0;
    struct task_identity id = {};
    if (delete_elem(&EXIT_WITNESSES, &key) || !task ||
        READ(thread_birth, task, start_time) || thread_birth != w.thread_birth ||
        identity(task, &id, &ino) || retain(&id, ino)) { loss(0); return 0; }
    return dispatch(ctx, &id, 3, w.group_dead);
}
/* Processes alive at collector startup acquire exact state on their first
 * syscall. Descendants are seeded at fork. A miss reads only kernel metadata. */
SEC("raw_tracepoint/sys_enter")
int da_task_birth_seed(struct bpf_raw_tracepoint_args *ctx) {
    u32 pid = current_pid_tgid() >> 32;
    if (!pid) return 0;
    if (!lookup(&PROCESS_STATES, &pid)) {
        struct task_identity id = {}; u64 ino = 0;
        if (identity(current_task(), &id, &ino) || retain(&id, ino)) { loss(0); return 0; }
    }
    if (!BIRTH_MEMFD_ENABLED) return 0;
    u64 nr = ctx->args[1];
    if (!native_memfd_candidate(nr)) return 0;
    u32 zero = 0;
    struct birth_syscall_context *out = lookup(&BIRTH_SYS_CTX, &zero);
    if (!out) { loss(0); return 0; }
    *out = (struct birth_syscall_context){.pid_tgid = current_pid_tgid(), .syscall = nr, .kind = 1};
    struct pt_regs *regs = (void *)ctx->args[0];
    if ((nr == 3 || nr == 322) && READ(out->arg0, regs, di)) { loss(0); return 0; }
    if (nr == 322 && READ(out->arg4, regs, r8)) { loss(0); return 0; }
    tail_call(ctx, &BIRTH_CALLS, 3);
    loss(1);
    return 0;
}
SEC("raw_tracepoint/sys_exit")
int da_task_birth_sys_exit(struct bpf_raw_tracepoint_args *ctx) {
    if (!BIRTH_MEMFD_ENABLED) return 0;
    u64 nr = 0;
    struct pt_regs *regs = (void *)ctx->args[0];
    if (READ(nr, regs, orig_ax)) { loss(0); return 0; }
    if (!native_memfd_candidate(nr) || nr == 3) return 0;
    u32 zero = 0;
    struct birth_syscall_context *out = lookup(&BIRTH_SYS_CTX, &zero);
    if (!out) { loss(0); return 0; }
    *out = (struct birth_syscall_context){.pid_tgid = current_pid_tgid(), .syscall = nr,
        .kind = 2, .result = ctx->args[1]};
    tail_call(ctx, &BIRTH_CALLS, 4);
    loss(1);
    return 0;
}
char LICENSE[] SEC("license") = "GPL";
