/* Optional GPL CO-RE exec observation using the main collector's fork map.
 * No executable bytes, paths, arguments, or file contents are collected.
 * This object is observe-only: the daemon must not publish it as a second
 * canonical exec or admit a digest until a complete correlation gate passes. */
typedef unsigned int u32;
typedef unsigned long long u64;

#define SEC(name) __attribute__((section(name), used))
#define __uint(name, value) int (*name)[value]
#define __type(name, value) value *name
#define BPF_MAP_TYPE_ARRAY 2
#define BPF_MAP_TYPE_LRU_HASH 9
#define BPF_MAP_TYPE_RINGBUF 27

struct super_block { u32 s_dev; } __attribute__((preserve_access_index));
struct inode {
    struct super_block *i_sb;
    u64 i_ino;
} __attribute__((preserve_access_index));
struct file { struct inode *f_inode; } __attribute__((preserve_access_index));
struct mm_struct { struct file *exe_file; } __attribute__((preserve_access_index));
struct task_struct {
    struct mm_struct *mm;
    struct task_struct *real_parent;
    u32 tgid;
    u64 self_exec_id;
    u64 start_time;
} __attribute__((preserve_access_index));
struct bpf_raw_tracepoint_args { u64 args[0]; };

/* Must match the existing Proprietary collector's map exactly. The userspace
 * loader verifies the pinned and reused map IDs before attaching this hook. */
struct process_state {
    u64 start_time_ns;
    u64 parent_start_time_ns;
    u32 parent_pid;
    u32 reserved;
};
_Static_assert(sizeof(struct process_state) == 24, "graph state ABI changed");
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, u32);
    __type(value, struct process_state);
} PROCESS_STATES SEC(".maps");

struct graph_exec_event {
    u64 timestamp_ns;
    u64 task_start_ns;
    u64 self_exec_id;
    u64 inode;
    u64 cgroup_id;
    u32 pid;
    u32 tid;
    u32 parent_pid;
    u32 device_major;
    u32 device_minor;
    u32 uid;
    u32 gid;
    char command[16];
    u32 reserved;
    u64 graph_start_ns;
    u64 graph_parent_start_ns;
};
_Static_assert(sizeof(struct graph_exec_event) == 104, "graph exec ABI changed");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20);
} GRAPH_EXEC_EVENTS SEC(".maps");

/* Index 0: incomplete kernel source read. Index 1: ring output loss.
 * Index 2: missing or conflicting graph state (per-record refusal). */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 3);
    __type(key, u32);
    __type(value, u64);
} GRAPH_EXEC_LOSS SEC(".maps");


#ifdef DA_GRAPH_MISSING_FORK_OBSERVER
/* Distinct, non-injection observer variant. Daemon attachment is explicitly
 * opt-in and does not change canonical publication. */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, u32);
    __type(value, u64);
} GRAPH_MISSING_FORK_OBSERVER SEC(".maps");
#endif


#if defined(DA_GRAPH_ORDERED_LIFECYCLE_OBSERVER)
#ifndef DA_GRAPH_MISSING_FORK_OBSERVER
#error "ordered lifecycle requires missing-fork coverage"
#endif
#endif


#ifdef DA_GRAPH_ORDERED_LIFECYCLE_OBSERVER
/* Explicit daemon opt-in. The single ring remains observation-only and its
 * records must not become a second canonical process publisher. */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, u32);
    __type(value, u64);
} GRAPH_ORDERED_LIFECYCLE_OBSERVER SEC(".maps");
#endif

#if defined(DA_GRAPH_COVERAGE_TEST) && defined(DA_GRAPH_MISSING_FORK_OBSERVER)
#error "missing-fork observer and coverage test variants are mutually exclusive"
#endif

static void *(*const bpf_map_lookup_elem)(void *, const void *) = (void *)1;
static u64 (*const bpf_ktime_get_ns)(void) = (void *)5;
static u64 (*const bpf_get_current_pid_tgid)(void) = (void *)14;
static u64 (*const bpf_get_current_uid_gid)(void) = (void *)15;
static long (*const bpf_get_current_comm)(void *, u32) = (void *)16;
static u64 (*const bpf_get_current_cgroup_id)(void) = (void *)80;
static long (*const bpf_probe_read_kernel)(void *, u32, const void *) = (void *)113;
static long (*const bpf_ringbuf_output)(void *, const void *, u64, u64) = (void *)130;

#define CORE_READ(dst, source, field) \
    bpf_probe_read_kernel(&(dst), sizeof(dst), \
        __builtin_preserve_access_index(&(source)->field))

static __attribute__((always_inline)) void record_loss(u32 index) {
    u64 *counter = bpf_map_lookup_elem(&GRAPH_EXEC_LOSS, &index);
    if (counter)
        __sync_fetch_and_add(counter, 1);
}

#if defined(DA_GRAPH_MISSING_FORK_OBSERVER)
static __attribute__((always_inline)) void record_missing_graph(void) {
    u32 index = 0;
    u64 *counter = bpf_map_lookup_elem(&GRAPH_MISSING_FORK_OBSERVER, &index);

    if (counter)
        __sync_fetch_and_add(counter, 1);
}
#endif

SEC("raw_tracepoint/sched_process_exec")
int da_graph_exec(struct bpf_raw_tracepoint_args *ctx) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 pid = (u32)(pid_tgid >> 32);
    struct task_struct *task = (void *)(unsigned long)ctx->args[0];
    struct task_struct *parent = 0;
    struct mm_struct *mm = 0;
    struct file *exe = 0;
    struct inode *inode = 0;
    struct super_block *sb = 0;
    struct graph_exec_event event = {};
    u32 device = 0;
    if (!task || CORE_READ(event.task_start_ns, task, start_time) ||
        !event.task_start_ns || CORE_READ(event.self_exec_id, task, self_exec_id) ||
        !event.self_exec_id || CORE_READ(parent, task, real_parent) || !parent ||
        CORE_READ(event.parent_pid, parent, tgid) || !event.parent_pid ||
        CORE_READ(mm, task, mm) || !mm || CORE_READ(exe, mm, exe_file) || !exe ||
        CORE_READ(inode, exe, f_inode) || !inode ||
        CORE_READ(sb, inode, i_sb) || !sb ||
        CORE_READ(event.inode, inode, i_ino) || !event.inode ||
        CORE_READ(device, sb, s_dev) ||
        bpf_get_current_comm(event.command, sizeof(event.command))) {
        record_loss(0);
        return 0;
    }
    u64 uid_gid = bpf_get_current_uid_gid();
    event.timestamp_ns = bpf_ktime_get_ns();
    event.cgroup_id = bpf_get_current_cgroup_id();
    event.pid = pid;
    event.tid = (u32)pid_tgid;
    event.device_major = device >> 20;
    event.device_minor = device & 0xfffff;
    event.uid = (u32)uid_gid;
    event.gid = (u32)(uid_gid >> 32);
    if (!event.timestamp_ns || event.task_start_ns > event.timestamp_ns ||
        !event.cgroup_id || event.pid != event.tid ||
        event.parent_pid == event.pid) {
        record_loss(0);
        return 0;
    }
    struct process_state *graph = bpf_map_lookup_elem(&PROCESS_STATES, &pid);
    if (!graph) {
#if defined(DA_GRAPH_MISSING_FORK_OBSERVER)
        /* Exact same-hook identity survives a collector restart, but graph
         * generation and ancestry remain explicitly unavailable. */
        event.reserved = 1;
        record_missing_graph();
        if (bpf_ringbuf_output(&GRAPH_EXEC_EVENTS, &event, sizeof(event), 0))
            record_loss(1);
        return 0;
#else
        record_loss(2);
        return 0;
#endif
    }
    if (!graph->start_time_ns || graph->parent_pid != event.parent_pid ||
        graph->start_time_ns > event.timestamp_ns ||
        graph->parent_start_time_ns > event.timestamp_ns) {
        record_loss(2);
        return 0;
    }
    event.graph_start_ns = graph->start_time_ns;
    event.graph_parent_start_ns = graph->parent_start_time_ns;
    if (bpf_ringbuf_output(&GRAPH_EXEC_EVENTS, &event, sizeof(event), 0))
        record_loss(1);
    return 0;
}

#if defined(DA_GRAPH_ORDERED_LIFECYCLE_OBSERVER)
SEC("raw_tracepoint/sched_process_exit")
int da_graph_exit(struct bpf_raw_tracepoint_args *ctx) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 pid = (u32)(pid_tgid >> 32);
    u32 tid = (u32)pid_tgid;
    if (pid != tid)
        return 0;
    struct task_struct *task = (void *)(unsigned long)ctx->args[0];
    struct graph_exec_event event = {};
    if (!task || CORE_READ(event.task_start_ns, task, start_time) ||
        !event.task_start_ns || CORE_READ(event.self_exec_id, task, self_exec_id)) {
        record_loss(0);
        return 0;
    }
    if (!event.self_exec_id)
        return 0;
    event.timestamp_ns = bpf_ktime_get_ns();
    event.pid = pid;
    event.tid = tid;
    event.reserved = 2;
    if (!event.timestamp_ns || event.task_start_ns > event.timestamp_ns) {
        record_loss(0);
        return 0;
    }
    if (bpf_ringbuf_output(&GRAPH_EXEC_EVENTS, &event, sizeof(event), 0))
        record_loss(1);
    return 0;
}
#endif

char LICENSE[] SEC("license") = "GPL";
