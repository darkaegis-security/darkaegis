/* Optional CO-RE current-exec source. No executable bytes leave the kernel. */
typedef unsigned int u32;
typedef unsigned long long u64;

#define SEC(name) __attribute__((section(name), used))
#define __uint(name, value) int (*name)[value]
#define __type(name, value) value *name
#define BPF_MAP_TYPE_HASH 1
#define BPF_MAP_TYPE_ARRAY 2
#define BPF_MAP_TYPE_RINGBUF 27
#define BPF_HELPER_MAP_LOOKUP 1
#define BPF_HELPER_MAP_UPDATE 2
#define BPF_HELPER_MAP_DELETE 3
#define BPF_HELPER_KTIME 5
#define BPF_HELPER_PID_TGID 14
#define BPF_HELPER_PROBE_READ_KERNEL 113
#define BPF_HELPER_RINGBUF_OUTPUT 130

struct super_block {
    u32 s_dev;
} __attribute__((preserve_access_index));
struct inode {
    struct super_block *i_sb;
    u64 i_ino;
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

struct exec_key {
    u32 pid;
    u32 reserved;
    u64 task_start_ns;
};
struct exec_value {
    u64 self_exec_id;
    u64 inode;
    u32 device_major;
    u32 device_minor;
};
struct exec_event {
    u64 timestamp_ns;
    u64 task_start_ns;
    u64 self_exec_id;
    u64 inode;
    u32 pid;
    u32 tid;
    u32 device_major;
    u32 device_minor;
};
#ifdef DA_ENABLE_EXACT_EXIT_RING
struct exec_exit_event {
    u64 timestamp_ns;
    u64 task_start_ns;
    u64 self_exec_id;
    u32 pid;
    u32 reserved;
};
_Static_assert(sizeof(struct exec_exit_event) == 32, "exec exit event ABI changed");
#endif
_Static_assert(sizeof(struct exec_key) == 16, "exec key ABI changed");
_Static_assert(sizeof(struct exec_value) == 24, "exec value ABI changed");
_Static_assert(sizeof(struct exec_event) == 48, "exec event ABI changed");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, struct exec_key);
    __type(value, struct exec_value);
} CURRENT_EXEC_GENERATION SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20);
} EXEC_GENERATION_EVENTS SEC(".maps");

#ifdef DA_ENABLE_EXACT_EXIT_RING
/* Isolated lifecycle experiment; production loader rejects this variant. */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 18);
} EXEC_GENERATION_EXIT_EVENTS SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, u32);
    __type(value, u64);
} EXEC_GENERATION_EXIT_RING_DROPS SEC(".maps");
#endif

/* Read, state-mutation, ring, exit-read, and exit-delete failures. */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 5);
    __type(key, u32);
    __type(value, u64);
} EXEC_GENERATION_LOSS SEC(".maps");

#ifdef DA_TEST_FORCE_SOURCE_FAILURE
/* Test-only PID-scoped fault control. Absent from the production object. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1);
    __type(key, u32);
    __type(value, u32);
} EXEC_GENERATION_FORCE_SOURCE_FAILURE SEC(".maps");
#endif

static void *(*const bpf_map_lookup_elem)(void *, const void *) =
    (void *)BPF_HELPER_MAP_LOOKUP;
static long (*const bpf_map_update_elem)(void *, const void *, const void *, u64) =
    (void *)BPF_HELPER_MAP_UPDATE;
static long (*const bpf_map_delete_elem)(void *, const void *) =
    (void *)BPF_HELPER_MAP_DELETE;
static u64 (*const bpf_ktime_get_ns)(void) = (void *)BPF_HELPER_KTIME;
static u64 (*const bpf_get_current_pid_tgid)(void) =
    (void *)BPF_HELPER_PID_TGID;
static long (*const bpf_probe_read_kernel)(void *, u32, const void *) =
    (void *)BPF_HELPER_PROBE_READ_KERNEL;
static long (*const bpf_ringbuf_output)(void *, const void *, u64, u64) =
    (void *)BPF_HELPER_RINGBUF_OUTPUT;

static __attribute__((always_inline)) void record_loss(u32 index) {
    u64 *counter = bpf_map_lookup_elem(&EXEC_GENERATION_LOSS, &index);
    if (counter)
        __sync_fetch_and_add(counter, 1);
}

/* If an exec reaches the kernel hook but its source cannot be resolved, an
 * older value for this exact generation must no longer look current. The
 * sticky read-failure count remains necessary when the generation itself is
 * unavailable or a delete cannot be confirmed. */
static __attribute__((always_inline)) void invalidate_current(struct exec_key *key) {
    if (bpf_map_lookup_elem(&CURRENT_EXEC_GENERATION, key) &&
        bpf_map_delete_elem(&CURRENT_EXEC_GENERATION, key))
        record_loss(1);
}

#define CORE_READ(dst, source, field) \
    bpf_probe_read_kernel(&(dst), sizeof(dst), \
        __builtin_preserve_access_index(&(source)->field))

SEC("raw_tracepoint/sched_process_exec")
int da_exec_generation(struct bpf_raw_tracepoint_args *ctx) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 pid = (u32)(pid_tgid >> 32);
    struct task_struct *task = (void *)(unsigned long)ctx->args[0];
    struct mm_struct *mm = 0;
    struct file *exe = 0;
    struct inode *inode = 0;
    struct super_block *sb = 0;
    u64 task_start_ns = 0;
    u64 exec_id = 0;
    u64 ino = 0;
    u32 dev = 0;
    if (!task || CORE_READ(task_start_ns, task, start_time) || !task_start_ns) {
        record_loss(0);
        return 0;
    }
    struct exec_key key = {
        .pid = pid,
        .reserved = 0,
        .task_start_ns = task_start_ns,
    };
    int source_failed = 0;
#ifdef DA_TEST_FORCE_SOURCE_FAILURE
    u32 *force_failure = bpf_map_lookup_elem(&EXEC_GENERATION_FORCE_SOURCE_FAILURE, &pid);
    source_failed = force_failure && *force_failure;
#endif
    if (source_failed || CORE_READ(mm, task, mm) || !mm ||
        CORE_READ(exe, mm, exe_file) || !exe ||
        CORE_READ(inode, exe, f_inode) || !inode ||
        CORE_READ(sb, inode, i_sb) || !sb ||
        CORE_READ(ino, inode, i_ino) || !ino ||
        CORE_READ(dev, sb, s_dev) ||
        CORE_READ(exec_id, task, self_exec_id) || !exec_id) {
        invalidate_current(&key);
        record_loss(0);
        return 0;
    }
    struct exec_value value = {
        .self_exec_id = exec_id,
        .inode = ino,
        .device_major = dev >> 20,
        .device_minor = dev & 0xfffff,
    };
    if (bpf_map_update_elem(&CURRENT_EXEC_GENERATION, &key, &value, 0)) {
        invalidate_current(&key);
        record_loss(1);
        return 0;
    }
    struct exec_event event = {
        .timestamp_ns = bpf_ktime_get_ns(),
        .task_start_ns = task_start_ns,
        .self_exec_id = exec_id,
        .inode = ino,
        .pid = pid,
        .tid = (u32)pid_tgid,
        .device_major = value.device_major,
        .device_minor = value.device_minor,
    };
    if (bpf_ringbuf_output(&EXEC_GENERATION_EVENTS, &event, sizeof(event), 0))
        record_loss(2);
    return 0;
}

SEC("raw_tracepoint/sched_process_exit")
int da_exec_generation_exit(struct bpf_raw_tracepoint_args *ctx) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 pid = (u32)(pid_tgid >> 32);
    if (pid != (u32)pid_tgid)
        return 0;
    struct task_struct *task = (void *)(unsigned long)ctx->args[0];
    u64 task_start_ns = 0;
    if (!task || CORE_READ(task_start_ns, task, start_time) || !task_start_ns) {
        record_loss(3);
        return 0;
    }
    struct exec_key key = {
        .pid = pid,
        .reserved = 0,
        .task_start_ns = task_start_ns,
    };
    struct exec_value *current = bpf_map_lookup_elem(&CURRENT_EXEC_GENERATION, &key);
    if (!current)
        return 0;
#ifdef DA_ENABLE_EXACT_EXIT_RING
    u64 self_exec_id = current->self_exec_id;
#endif
    if (bpf_map_delete_elem(&CURRENT_EXEC_GENERATION, &key)) {
        record_loss(4);
        return 0;
    }
#ifdef DA_ENABLE_EXACT_EXIT_RING
    struct exec_exit_event event = {
        .timestamp_ns = bpf_ktime_get_ns(),
        .task_start_ns = task_start_ns,
        .self_exec_id = self_exec_id,
        .pid = pid,
        .reserved = 0,
    };
    if (bpf_ringbuf_output(&EXEC_GENERATION_EXIT_EVENTS, &event, sizeof(event), 0)) {
        u32 zero = 0;
        u64 *drops = bpf_map_lookup_elem(&EXEC_GENERATION_EXIT_RING_DROPS, &zero);
        if (drops)
            __sync_fetch_and_add(drops, 1);
    }
#endif
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
