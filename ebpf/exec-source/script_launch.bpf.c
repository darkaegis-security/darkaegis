/* SPDX-License-Identifier: GPL-2.0-only
 * Isolated, metadata-only kernel script-launch qualification. Not a daemon
 * source. All hooks share the existing ordered ring and watched-TGID switch.
 * load_script success proves a kernel interpreter handoff, not execution of
 * script instructions or the identity of bytes later opened by an interpreter.
 * No paths, arguments, script headers or contents are read by this source.
 */
#include "pre_exec_target.bpf.c"

/* CO-RE flavor: resolve fields against linux_binprm on the running kernel. */
struct linux_binprm___script {
    struct file *file;
    struct file *interpreter;
} __attribute__((preserve_access_index));

struct script_launch_event {
    u64 timestamp_ns;
    u64 task_start_ns;
    u64 self_exec_id;
    u64 old_inode;
    u64 script_inode;
    u64 interpreter_inode;
    u32 pid;
    u32 tid;
    u32 old_device_major;
    u32 old_device_minor;
    u32 script_device_major;
    u32 script_device_minor;
    u32 interpreter_device_major;
    u32 interpreter_device_minor;
    u32 old_mode;
    u32 script_mode;
    u32 interpreter_mode;
    u32 reserved;
};
_Static_assert(sizeof(struct script_launch_event) == 96,
               "script-launch experiment ABI changed");
#ifdef DA_SCRIPT_NAME_SOURCE
static __attribute__((always_inline)) void da_script_name_capture(
    struct linux_binprm___script *, const struct script_launch_event *);
#endif

static __attribute__((always_inline)) int script_file_identity(
    struct file *file, u64 *number, u32 *major, u32 *minor, u32 *mode) {
    struct inode *inode = 0;
    struct super_block *sb = 0;
    u32 dev = 0;
    u16 permissions = 0;
    if (!file || CORE_READ(inode, file, f_inode) || !inode ||
        CORE_READ(sb, inode, i_sb) || !sb ||
        CORE_READ(*number, inode, i_ino) || !*number ||
        CORE_READ(dev, sb, s_dev) || CORE_READ(permissions, inode, i_mode))
        return -1;
    *major = dev >> 20;
    *minor = dev & 0xfffff;
    *mode = permissions;
    return 0;
}

SEC("fexit/load_script")
int da_script_handoff(void *ctx) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    if (!watched((u32)(pid_tgid >> 32)))
        return 0;
    /* fexit's return slot follows the one function argument. Negative results
     * include non-script ELF/data, invalid headers and unavailable interpreter.
     * Those are not handoffs; syscall failure remains independently observed. */
    if ((long)((u64 *)ctx)[1] != 0)
        return 0;
    struct linux_binprm___script *bprm = (void *)(unsigned long)((u64 *)ctx)[0];
    struct task_struct *task = bpf_get_current_task_btf();
    struct mm_struct *mm = 0;
    struct file *old = 0, *script = 0, *interpreter = 0;
    struct script_launch_event event = {
        .pid = (u32)(pid_tgid >> 32),
        .tid = (u32)pid_tgid,
    };
    if (!bprm || !task ||
        CORE_READ(event.task_start_ns, task, start_time) || !event.task_start_ns ||
        CORE_READ(event.self_exec_id, task, self_exec_id) || !event.self_exec_id ||
        CORE_READ(mm, task, mm) || !mm ||
        CORE_READ(old, mm, exe_file) ||
        CORE_READ(script, bprm, file) ||
        CORE_READ(interpreter, bprm, interpreter) ||
        script_file_identity(old, &event.old_inode, &event.old_device_major,
                             &event.old_device_minor, &event.old_mode) ||
        script_file_identity(script, &event.script_inode, &event.script_device_major,
                             &event.script_device_minor, &event.script_mode) ||
        script_file_identity(interpreter, &event.interpreter_inode,
                             &event.interpreter_device_major,
                             &event.interpreter_device_minor, &event.interpreter_mode)) {
        record_target_loss(0);
        return 0;
    }
    event.timestamp_ns = bpf_ktime_get_ns();
    if (bpf_ringbuf_output(&PRE_EXEC_IMAGE_EVENTS, &event, sizeof(event), 0))
        record_loss(1);
#ifdef DA_SCRIPT_NAME_SOURCE
    da_script_name_capture(bprm, &event);
#endif
    return 0;
}
