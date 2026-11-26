/* SPDX-License-Identifier: GPL-2.0-only */
/* Optional post-success exec argument source. This object is separate from
 * DarkAegis's proprietary collector because bpf_probe_read_user is GPL-only.
 * No command line is captured unless the userspace loader attaches it. */
typedef unsigned int u32;
typedef unsigned long long u64;

#define SEC(name) __attribute__((section(name), used))
#define __uint(name, value) int (*name)[value]
#define __type(name, value) value *name
#define BPF_MAP_TYPE_ARRAY 2
#define BPF_MAP_TYPE_LRU_HASH 9
#define BPF_MAP_TYPE_RINGBUF 27
#define DA_ARGUMENT_BYTES 512

struct mm_struct {
    unsigned long arg_start;
    unsigned long arg_end;
} __attribute__((preserve_access_index));
struct task_struct {
    struct mm_struct *mm;
    u64 self_exec_id;
    u64 start_time;
    u32 tgid;
} __attribute__((preserve_access_index));
struct bpf_raw_tracepoint_args { u64 args[0]; };

#ifdef DA_ARGUMENT_GRAPH
/* Reuse the main collector's exact fork map. The loader must verify the map
 * ID before attaching; a same-PID re-exec never changes this generation. */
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
#endif

/* The prefix is fixed-size and has no pointers. argv contains the first
 * DA_ARGUMENT_BYTES bytes of the kernel's NUL-separated argument range. */
struct exec_arguments_event {
    u64 timestamp_ns;
    u64 task_start_ns;
    u64 self_exec_id;
    u32 pid;
    u32 tid;
    u32 argument_bytes;
    u32 truncated;
    unsigned char argv[DA_ARGUMENT_BYTES];
#ifdef DA_ARGUMENT_GRAPH
    u64 graph_start_ns;
#endif
};
#ifdef DA_ARGUMENT_GRAPH
_Static_assert(sizeof(struct exec_arguments_event) == 560, "graph argv ABI changed");
#else
_Static_assert(sizeof(struct exec_arguments_event) == 552, "argv ABI changed");
#endif

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20);
} EXEC_ARGUMENT_EVENTS SEC(".maps");

/* Index 0: kernel/user read or invalid range; index 1: ring reservation loss;
 * index 2: no exact main-fork generation (pre-attach process, skipped). */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 3);
    __type(key, u32);
    __type(value, u64);
} EXEC_ARGUMENT_LOSS SEC(".maps");

/* Zero disables capture; UINT32_MAX enables all PIDs; any other value is an
 * isolated single-PID test gate. The loader must configure this before attach. */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, u32);
    __type(value, u32);
} EXEC_ARGUMENT_POLICY SEC(".maps");

static void *(*const bpf_map_lookup_elem)(void *, const void *) = (void *)1;
static u64 (*const bpf_ktime_get_ns)(void) = (void *)5;
static u64 (*const bpf_get_current_pid_tgid)(void) = (void *)14;
static long (*const bpf_probe_read_user)(void *, u32, const void *) = (void *)112;
static long (*const bpf_probe_read_kernel)(void *, u32, const void *) = (void *)113;
static void *(*const bpf_ringbuf_reserve)(void *, u64, u64) = (void *)131;
static void (*const bpf_ringbuf_submit)(void *, u64) = (void *)132;
static void (*const bpf_ringbuf_discard)(void *, u64) = (void *)133;

#define CORE_READ(dst, source, field) \
    bpf_probe_read_kernel(&(dst), sizeof(dst), \
        __builtin_preserve_access_index(&(source)->field))

static __attribute__((always_inline)) void record_loss(u32 index) {
    u64 *counter = bpf_map_lookup_elem(&EXEC_ARGUMENT_LOSS, &index);
    if (counter)
        __sync_fetch_and_add(counter, 1);
}

SEC("raw_tracepoint/sched_process_exec")
int da_exec_arguments(struct bpf_raw_tracepoint_args *ctx) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 pid = (u32)(pid_tgid >> 32);
    u32 tid = (u32)pid_tgid;
    u32 key = 0;
    u32 *watch_pid = bpf_map_lookup_elem(&EXEC_ARGUMENT_POLICY, &key);
    if (!watch_pid || !*watch_pid || (*watch_pid != pid && *watch_pid != 0xffffffff))
        return 0;
    struct task_struct *task = (void *)(unsigned long)ctx->args[0];
    struct mm_struct *mm = 0;
    unsigned long arg_start = 0;
    unsigned long arg_end = 0;
    u64 task_start_ns = 0;
    u64 self_exec_id = 0;
    u32 task_tgid = 0;

    if (!task || CORE_READ(task_start_ns, task, start_time) ||
        CORE_READ(self_exec_id, task, self_exec_id) ||
        CORE_READ(task_tgid, task, tgid) ||
        CORE_READ(mm, task, mm) || !mm ||
        CORE_READ(arg_start, mm, arg_start) ||
        CORE_READ(arg_end, mm, arg_end) ||
        !task_start_ns || !self_exec_id || !arg_start ||
        arg_end <= arg_start || task_tgid != pid || pid != tid) {
        record_loss(0);
        return 0;
    }

    unsigned long available = arg_end - arg_start;
    u32 capture = available > DA_ARGUMENT_BYTES ? DA_ARGUMENT_BYTES : (u32)available;
#ifdef DA_ARGUMENT_GRAPH
    struct process_state *graph = bpf_map_lookup_elem(&PROCESS_STATES, &pid);
    if (!graph || !graph->start_time_ns || graph->start_time_ns > bpf_ktime_get_ns()) {
        record_loss(2);
        return 0;
    }
    u64 graph_start_ns = graph->start_time_ns;
#endif
    struct exec_arguments_event *event =
        bpf_ringbuf_reserve(&EXEC_ARGUMENT_EVENTS, sizeof(*event), 0);
    if (!event) {
        record_loss(1);
        return 0;
    }
    /* Initialize every byte to avoid publishing stale ring-buffer contents. */
    __builtin_memset(event, 0, sizeof(*event));
    event->timestamp_ns = bpf_ktime_get_ns();
    event->task_start_ns = task_start_ns;
    event->self_exec_id = self_exec_id;
    event->pid = pid;
    event->tid = tid;
    event->argument_bytes = capture;
    event->truncated = available > DA_ARGUMENT_BYTES;
#ifdef DA_ARGUMENT_GRAPH
    event->graph_start_ns = graph_start_ns;
#endif
    if (bpf_probe_read_user(event->argv, capture,
                            (const void *)(unsigned long)arg_start)) {
        bpf_ringbuf_discard(event, 0);
        record_loss(0);
        return 0;
    }
    bpf_ringbuf_submit(event, 0);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
