/* SPDX-License-Identifier: GPL-2.0-only
 * Isolated explicit-interpreter input qualification, selected owned TGID only.
 * Captured argv requires a separate default-zero privacy switch. No script-file
 * or read-buffer contents are inspected. Open/read joins use a per-attachment
 * opaque handle token; kernel pointers never leave the source. */
#include "pre_exec_image.bpf.c"
#define BPF_MAP_TYPE_HASH 1
#define BPF_MAP_TYPE_PERCPU_ARRAY 6

struct mm_struct___input {
    u64 arg_start;
    u64 arg_end;
} __attribute__((preserve_access_index));
struct filename {
    const char *name;
} __attribute__((preserve_access_index));

struct input_actor {
    u64 timestamp_ns;
    u64 birth_ns;
    u64 exec_epoch;
    u64 image_inode;
    u32 pid;
    u32 tid;
    u32 image_major;
    u32 image_minor;
    u32 image_mode;
    u32 kind;
};
struct input_event {
    struct input_actor actor;
    u64 handle;
    u64 inode;
    u32 major;
    u32 minor;
    u32 mode;
    u32 length;
    /* exec: 0 complete, 1 truncated, 2 disabled. open: 0 complete, 1 truncated. */
    u32 flags;
    u32 reserved;
    unsigned char bytes[512];
};
#ifdef DA_INPUT_RUNTIME_SCOPE
static __attribute__((always_inline)) int da_input_runtime_ready(struct input_event *);
#endif
_Static_assert(sizeof(struct input_event) == 608, "input experiment ABI changed");
struct input_handle {
    u64 birth_ns;
    u64 exec_epoch;
    u64 handle;
    u64 inode;
    u64 image_inode;
    u32 pid;
    u32 major;
    u32 minor;
    u32 read_reported;
};
struct { __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY); __uint(max_entries, 1);
    __type(key, u32); __type(value, struct input_event); } INPUT_SCRATCH SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_HASH);
#ifdef DA_INPUT_RUNTIME_SCOPE
    __uint(max_entries, 4096);
#else
    __uint(max_entries, 256);
#endif
    __type(key, u64); __type(value, struct input_handle); } INPUT_HANDLES SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1);
    __type(key, u32); __type(value, u32); } INPUT_ARGUMENT_OPT_IN SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1);
    __type(key, u32); __type(value, u64); } INPUT_SEQUENCE SEC(".maps");
/* failures, ring drops, unbound regular reads, repeated reads, nonleader gap */
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 5);
    __type(key, u32); __type(value, u64); } INPUT_HEALTH SEC(".maps");

static long (*const input_map_update)(void *, const void *, const void *, u64) = (void *)2;
static long (*const input_map_delete)(void *, const void *) = (void *)3;
static long (*const input_read_user)(void *, u32, const void *) = (void *)112;
static long (*const input_read_kernel_str)(void *, u32, const void *) = (void *)115;

static __attribute__((always_inline)) void input_loss(u32 slot) {
    u64 *counter = bpf_map_lookup_elem(&INPUT_HEALTH, &slot);
    if (counter) __sync_fetch_and_add(counter, 1);
}
static __attribute__((always_inline)) int input_file(
    struct file *file, u64 *ino, u32 *major, u32 *minor, u32 *mode) {
    struct inode *inode = 0; struct super_block *sb = 0;
    u32 dev = 0; u16 bits = 0;
    if (!file || CORE_READ(inode, file, f_inode) || !inode ||
        CORE_READ(sb, inode, i_sb) || !sb || CORE_READ(*ino, inode, i_ino) || !*ino ||
        CORE_READ(dev, sb, s_dev) || CORE_READ(bits, inode, i_mode)) return -1;
    *major = dev >> 20; *minor = dev & 0xfffff; *mode = bits;
    return 0;
}
static __attribute__((always_inline)) struct input_event *input_begin(u32 kind) {
    u64 ids = bpf_get_current_pid_tgid(); u32 zero = 0;
    if (!watched((u32)(ids >> 32))) return 0;
    struct input_event *event = bpf_map_lookup_elem(&INPUT_SCRATCH, &zero);
    if (!event) { input_loss(0); return 0; }
    __builtin_memset(event, 0, sizeof(*event));
    struct task_struct *task = bpf_get_current_task_btf();
    struct mm_struct *mm = 0; struct file *image = 0;
    event->actor.pid = (u32)(ids >> 32); event->actor.tid = (u32)ids; event->actor.kind = kind;
    if (!task || CORE_READ(event->actor.birth_ns, task, start_time) || !event->actor.birth_ns ||
        CORE_READ(event->actor.exec_epoch, task, self_exec_id) || !event->actor.exec_epoch ||
        CORE_READ(mm, task, mm) || !mm || CORE_READ(image, mm, exe_file) ||
        input_file(image, &event->actor.image_inode, &event->actor.image_major,
                   &event->actor.image_minor, &event->actor.image_mode)) { input_loss(0); return 0; }
#ifdef DA_INPUT_RUNTIME_SCOPE
    if (!da_input_runtime_ready(event)) return 0;
#endif
    if ((u32)ids != (u32)(ids >> 32)) { input_loss(4); return 0; }
    event->actor.timestamp_ns = bpf_ktime_get_ns();
    return event;
}
static __attribute__((always_inline)) int input_emit(struct input_event *event) {
    if (bpf_ringbuf_output(&PRE_EXEC_IMAGE_EVENTS, event, sizeof(*event), 0)) input_loss(1);
    return 0;
}

SEC("raw_tracepoint/sched_process_exec")
int da_input_exec(struct bpf_raw_tracepoint_args *ctx) {
    (void)ctx;
    struct input_event *event = input_begin(1); if (!event) return 0;
    u32 zero = 0; u32 *enabled = bpf_map_lookup_elem(&INPUT_ARGUMENT_OPT_IN, &zero);
    if (!enabled || *enabled != 1) { event->flags = 2; return input_emit(event); }
    struct task_struct *task = bpf_get_current_task_btf(); struct mm_struct *mm = 0;
    u64 begin = 0, end = 0;
    if (!task || CORE_READ(mm, task, mm) || !mm ||
        CORE_READ(begin, (struct mm_struct___input *)mm, arg_start) ||
        CORE_READ(end, (struct mm_struct___input *)mm, arg_end) || !begin || end <= begin) {
        input_loss(0); return 0;
    }
    u64 length = end - begin;
    if (length > sizeof(event->bytes)) { length = sizeof(event->bytes); event->flags = 1; }
    event->length = (u32)length;
    if (input_read_user(event->bytes, length, (void *)(unsigned long)begin)) { input_loss(0); return 0; }
    return input_emit(event);
}

/* do_file_open and legacy do_filp_open have the same qualified three-argument
 * prototype. The Rust loader selects an existing BTF target, never a distro or
 * version string. An incompatible prototype must fail verifier/health gates. */
SEC("fexit/do_file_open")
int da_input_open(void *ctx) {
    struct file *file = (void *)(unsigned long)((u64 *)ctx)[3];
    if (!file || (u64)file >= (u64)-4095LL) return 0;
    struct input_event *event = input_begin(2); if (!event) return 0;
    if (input_file(file, &event->inode, &event->major, &event->minor, &event->mode)) { input_loss(0); return 0; }
    if ((event->mode & 0170000) != 0100000) return 0;
    struct filename *name = (void *)(unsigned long)((u64 *)ctx)[1]; const char *path = 0;
    if (!name || CORE_READ(path, name, name) || !path) { input_loss(0); return 0; }
    long length = input_read_kernel_str(event->bytes, sizeof(event->bytes), path);
    if (length <= 0 || length > sizeof(event->bytes)) { input_loss(0); return 0; }
    event->length = (u32)length; event->flags = length == sizeof(event->bytes);
    u32 zero = 0; u64 *sequence = bpf_map_lookup_elem(&INPUT_SEQUENCE, &zero);
    if (!sequence || !(event->handle = __sync_fetch_and_add(sequence, 1) + 1)) { input_loss(0); return 0; }
    struct input_handle handle = { .birth_ns = event->actor.birth_ns, .exec_epoch = event->actor.exec_epoch,
        .handle = event->handle, .inode = event->inode, .image_inode = event->actor.image_inode,
        .pid = event->actor.pid, .major = event->major, .minor = event->minor };
    u64 key = (u64)file;
    if (input_map_update(&INPUT_HANDLES, &key, &handle, 0)) { input_loss(0); return 0; }
    return input_emit(event);
}

/* Final file release can run in another task. Delete globally by internal file
 * address before it can be reused; never select/capture that other task. */
SEC("fentry/__fput")
int da_input_release(void *ctx) {
    u64 key = ((u64 *)ctx)[0]; input_map_delete(&INPUT_HANDLES, &key); return 0;
}

SEC("fexit/vfs_read")
int da_input_read(void *ctx) {
    if ((long)((u64 *)ctx)[4] <= 0) return 0;
    struct input_event *event = input_begin(3); if (!event) return 0;
    struct file *file = (void *)(unsigned long)((u64 *)ctx)[0];
    if (input_file(file, &event->inode, &event->major, &event->minor, &event->mode)) { input_loss(0); return 0; }
    if ((event->mode & 0170000) != 0100000) return 0;
    u64 key = (u64)file; struct input_handle *handle = bpf_map_lookup_elem(&INPUT_HANDLES, &key);
    if (!handle || handle->pid != event->actor.pid || handle->birth_ns != event->actor.birth_ns ||
        handle->exec_epoch != event->actor.exec_epoch || handle->image_inode != event->actor.image_inode ||
        handle->inode != event->inode || handle->major != event->major || handle->minor != event->minor) {
        input_loss(2); return 0;
    }
    if (handle->read_reported) { input_loss(3); return 0; }
    handle->read_reported = 1; event->handle = handle->handle;
    return input_emit(event);
}
