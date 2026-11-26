/* Combined old-image / resolved-target checkpoint. The daemon can attach it
 * only through the default-off observe-only source. Entry, target check,
 * failed return, and success share the image
 * ring in reservation order. The target-only ring remains a diagnostic copy.
 * This hook does not assert that every binary check succeeds. */
#define DA_PRE_EXEC_TARGET_SOURCE 1
#include "pre_exec_image.bpf.c"

struct linux_binprm {
    struct file *file;
} __attribute__((preserve_access_index));

struct pre_exec_target_event {
    u64 timestamp_ns;
    u64 task_start_ns;
    u64 self_exec_id;
    u64 old_inode;
    u64 target_inode;
    u32 pid;
    u32 tid;
    u32 old_device_major;
    u32 old_device_minor;
    u32 target_device_major;
    u32 target_device_minor;
    u32 old_mode;
    u32 target_mode;
};
_Static_assert(sizeof(struct pre_exec_target_event) == 72,
               "pre-exec target event ABI changed");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20);
} PRE_EXEC_TARGET_EVENTS SEC(".maps");

/* Index 0: source/read failure; index 1: ring drop. */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 2);
    __type(key, u32);
    __type(value, u64);
} PRE_EXEC_TARGET_LOSS SEC(".maps");

static __attribute__((always_inline)) void record_target_loss(u32 index) {
    u64 *counter = bpf_map_lookup_elem(&PRE_EXEC_TARGET_LOSS, &index);
    if (counter)
        __sync_fetch_and_add(counter, 1);
}

SEC("fentry/security_bprm_check")
int da_pre_exec_resolved_target(void *ctx) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 pid = (u32)(pid_tgid >> 32);
    if (!watched(pid))
        return 0;

    struct linux_binprm *bprm = (void *)(unsigned long)((u64 *)ctx)[0];
    struct task_struct *task = bpf_get_current_task_btf();
    struct mm_struct *mm = 0;
    struct file *old_exe = 0, *target = 0;
    struct inode *old_inode = 0, *target_inode = 0;
    struct super_block *old_sb = 0, *target_sb = 0;
    u64 start = 0, exec_id = 0, old_ino = 0, target_ino = 0;
    u32 old_dev = 0, target_dev = 0;
    u16 old_mode = 0, target_mode = 0;
    if (!bprm || !task ||
        CORE_READ(start, task, start_time) || !start ||
        CORE_READ(exec_id, task, self_exec_id) || !exec_id ||
        CORE_READ(mm, task, mm) || !mm ||
        CORE_READ(old_exe, mm, exe_file) || !old_exe ||
        CORE_READ(old_inode, old_exe, f_inode) || !old_inode ||
        CORE_READ(old_sb, old_inode, i_sb) || !old_sb ||
        CORE_READ(old_ino, old_inode, i_ino) || !old_ino ||
        CORE_READ(old_dev, old_sb, s_dev) ||
        CORE_READ(old_mode, old_inode, i_mode) ||
        CORE_READ(target, bprm, file) || !target ||
        CORE_READ(target_inode, target, f_inode) || !target_inode ||
        CORE_READ(target_sb, target_inode, i_sb) || !target_sb ||
        CORE_READ(target_ino, target_inode, i_ino) || !target_ino ||
        CORE_READ(target_dev, target_sb, s_dev) ||
        CORE_READ(target_mode, target_inode, i_mode)) {
        record_target_loss(0);
        return 0;
    }
    struct pre_exec_target_event event = {
        .timestamp_ns = bpf_ktime_get_ns(),
        .task_start_ns = start,
        .self_exec_id = exec_id,
        .old_inode = old_ino,
        .target_inode = target_ino,
        .pid = pid,
        .tid = (u32)pid_tgid,
        .old_device_major = old_dev >> 20,
        .old_device_minor = old_dev & 0xfffff,
        .target_device_major = target_dev >> 20,
        .target_device_minor = target_dev & 0xfffff,
        .old_mode = old_mode,
        .target_mode = target_mode,
    };
    if (bpf_ringbuf_output(&PRE_EXEC_IMAGE_EVENTS, &event, sizeof(event), 0))
        record_loss(1);
#ifndef DA_CANONICAL_ONLY
    if (!capture_all() &&
        bpf_ringbuf_output(&PRE_EXEC_TARGET_EVENTS, &event, sizeof(event), 0))
        record_target_loss(1);
#endif
    return 0;
}
