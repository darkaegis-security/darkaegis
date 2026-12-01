/* CO-RE old-image identity source. The daemon loads the combined variant
 * only through a default-off, observe-only opt-in; it does not publish
 * canonical events or ML assessments from these records.
 * The entry record describes the calling task's current image, not the image
 * requested by execve/execveat. No path, arguments, or executable bytes leave
 * the kernel. Supported syscall numbers below are x86_64 only. */
#ifndef DA_PRE_EXEC_IMAGE_INCLUDED
#define DA_PRE_EXEC_IMAGE_INCLUDED
typedef unsigned int u32;
typedef unsigned short u16;
typedef unsigned long long u64;

#define SEC(name) __attribute__((section(name), used))
#define __uint(name, value) int (*name)[value]
#define __type(name, value) value *name
#define BPF_MAP_TYPE_ARRAY 2
#define BPF_MAP_TYPE_RINGBUF 27
#define BPF_HELPER_MAP_LOOKUP 1
#define BPF_HELPER_KTIME 5
#define BPF_HELPER_PID_TGID 14
#define BPF_HELPER_PROBE_READ_KERNEL 113
#define BPF_HELPER_RINGBUF_OUTPUT 130
#define BPF_HELPER_GET_CURRENT_TASK_BTF 158

struct super_block {
    u32 s_dev;
} __attribute__((preserve_access_index));
struct inode {
    struct super_block *i_sb;
    u64 i_ino;
    u16 i_mode;
} __attribute__((preserve_access_index));
struct file {
    struct inode *f_inode;
} __attribute__((preserve_access_index));
struct mm_struct {
    struct file *exe_file;
} __attribute__((preserve_access_index));
struct task_struct {
    struct mm_struct *mm;
    u64 self_exec_id;
    u64 start_time;
} __attribute__((preserve_access_index));
struct bpf_raw_tracepoint_args {
    u64 args[0];
};

/* Exactly the same record shape for entry and success. kind: 1=entry,
 * 2=successful exec, 3=failed syscall return in the combined target source.
 * For kind 3, reserved carries positive errno; otherwise it must be zero.
 * Device fields use Linux encoded dev_t splitting. In combined target mode,
 * this ring also carries 72-byte resolved-target records; 56-byte image
 * records remain unmodified. Decode by exact record size. */
struct pre_exec_image_event {
    u64 timestamp_ns;
    u64 task_start_ns;
    u64 self_exec_id;
    u64 inode;
    u32 pid;
    u32 tid;
    u32 device_major;
    u32 device_minor;
    u32 kind;
    u32 reserved;
};
_Static_assert(sizeof(struct pre_exec_image_event) == 56,
               "pre-exec image event ABI changed");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20);
} PRE_EXEC_IMAGE_EVENTS SEC(".maps");

/* A single watched TGID for the isolated PID probe. Zero disables this mode. */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, u32);
    __type(value, u32);
} PRE_EXEC_IMAGE_WATCH_PID SEC(".maps");

/* Explicit all-process switch for a separately opted-in continuous source.
 * The isolated PID probe leaves this at zero. The opt-in daemon attachment
 * sets it only after every hook and ring consumer is ready. */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, u32);
    __type(value, u32);
} PRE_EXEC_IMAGE_WATCH_ALL SEC(".maps");

/* Index 0: source/read failures; index 1: ring drops. */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 2);
    __type(key, u32);
    __type(value, u64);
} PRE_EXEC_IMAGE_LOSS SEC(".maps");

static void *(*const bpf_map_lookup_elem)(void *, const void *) =
    (void *)BPF_HELPER_MAP_LOOKUP;
static u64 (*const bpf_ktime_get_ns)(void) = (void *)BPF_HELPER_KTIME;
static u64 (*const bpf_get_current_pid_tgid)(void) =
    (void *)BPF_HELPER_PID_TGID;
static long (*const bpf_probe_read_kernel)(void *, u32, const void *) =
    (void *)BPF_HELPER_PROBE_READ_KERNEL;
static long (*const bpf_ringbuf_output)(void *, const void *, u64, u64) =
    (void *)BPF_HELPER_RINGBUF_OUTPUT;
static void *(*const bpf_get_current_task_btf)(void) =
    (void *)BPF_HELPER_GET_CURRENT_TASK_BTF;

#define CORE_READ(dst, source, field) \
    bpf_probe_read_kernel(&(dst), sizeof(dst), \
        __builtin_preserve_access_index(&(source)->field))

static __attribute__((always_inline)) void record_loss(u32 index) {
    u64 *counter = bpf_map_lookup_elem(&PRE_EXEC_IMAGE_LOSS, &index);
    if (counter)
        __sync_fetch_and_add(counter, 1);
}

static __attribute__((always_inline,unused)) int capture_all(void) {
    u32 zero = 0;
    u32 *enabled = bpf_map_lookup_elem(&PRE_EXEC_IMAGE_WATCH_ALL, &zero);
    return enabled && *enabled == 1;
}

static __attribute__((always_inline)) int watched(u32 pid) {
#ifdef DA_SCOPE_SELECTOR
    return da_scope_selected(pid);
#else
    u32 zero = 0;
    if (capture_all())
        return 1;
    u32 *watch_pid = bpf_map_lookup_elem(&PRE_EXEC_IMAGE_WATCH_PID, &zero);
    return watch_pid && *watch_pid != 0 && *watch_pid == pid;
#endif
}

static __attribute__((always_inline)) int emit_image(struct task_struct *task,
                                                     u32 kind, u32 error) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 pid = (u32)(pid_tgid >> 32);
    if (!watched(pid))
        return 0;
    struct mm_struct *mm = 0;
    struct file *exe = 0;
    struct inode *inode = 0;
    struct super_block *sb = 0;
    u64 start = 0, exec_id = 0, ino = 0;
    u32 dev = 0;
    if (!task || CORE_READ(start, task, start_time) || !start ||
        CORE_READ(exec_id, task, self_exec_id) || !exec_id ||
        CORE_READ(mm, task, mm) || !mm ||
        CORE_READ(exe, mm, exe_file) || !exe ||
        CORE_READ(inode, exe, f_inode) || !inode ||
        CORE_READ(sb, inode, i_sb) || !sb ||
        CORE_READ(ino, inode, i_ino) || !ino ||
        CORE_READ(dev, sb, s_dev)) {
        record_loss(0);
        return 0;
    }
    struct pre_exec_image_event event = {
        .timestamp_ns = bpf_ktime_get_ns(),
        .task_start_ns = start,
        .self_exec_id = exec_id,
        .inode = ino,
        .pid = pid,
        .tid = (u32)pid_tgid,
        .device_major = dev >> 20,
        .device_minor = dev & 0xfffff,
        .kind = kind,
        .reserved = error,
    };
    if (bpf_ringbuf_output(&PRE_EXEC_IMAGE_EVENTS, &event, sizeof(event), 0))
        record_loss(1);
    return 0;
}

SEC("raw_tracepoint/sys_enter")
int da_pre_exec_old_image(struct bpf_raw_tracepoint_args *ctx) {
    /* x86_64 execve=59, execveat=322. Raw sys_enter args[1] is syscall ID. */
    u64 syscall = ctx->args[1];
    if (syscall != 59 && syscall != 322)
        return 0;
    return emit_image(bpf_get_current_task_btf(), 1, 0);
}

SEC("raw_tracepoint/sched_process_exec")
int da_pre_exec_new_image(struct bpf_raw_tracepoint_args *ctx) {
    return emit_image((void *)(unsigned long)ctx->args[0], 2, 0);
}

#ifdef DA_PRE_EXEC_TARGET_SOURCE
struct pt_regs {
    u64 orig_ax;
} __attribute__((preserve_access_index));

SEC("raw_tracepoint/sys_exit")
int da_pre_exec_failed_return(struct bpf_raw_tracepoint_args *ctx) {
    long result = (long)ctx->args[1];
    if (result >= 0)
        return 0;
#ifdef DA_SCOPE_SELECTOR
    /* A failed non-exec syscall must not register a process for retirement.
     * emit_image registers the actor after we confirm the syscall number. */
    if (!da_scope_enabled())
        return 0;
#else
    u64 pid_tgid = bpf_get_current_pid_tgid();
    if (!watched((u32)(pid_tgid >> 32)))
        return 0;
#endif
    struct pt_regs *regs = (void *)(unsigned long)ctx->args[0];
    u64 syscall = 0;
    if (!regs || CORE_READ(syscall, regs, orig_ax)) {
        record_loss(0);
        return 0;
    }
    if (syscall != 59 && syscall != 322)
        return 0;
    if (result < -4095) {
        record_loss(0);
        return 0;
    }
    return emit_image(bpf_get_current_task_btf(), 3, (u32)(-result));
}
#endif

char LICENSE[] SEC("license") = "GPL";
#endif
