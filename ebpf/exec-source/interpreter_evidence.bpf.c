/* SPDX-License-Identifier: GPL-2.0-only
 * Optional scoped canonical observer. No policy verdict or permission hook.
 * Scope selection is cgroup identity, not names, OS versions or all-process.
 */
#define DA_SCOPE_SELECTOR 1
#define DA_CANONICAL_ONLY 1
#define DA_PRE_EXEC_TARGET_SOURCE 1
#define DA_SCRIPT_NAME_SOURCE 1
#define DA_INPUT_RUNTIME_SCOPE 1
static __attribute__((always_inline)) int da_scope_enabled(void);
static __attribute__((always_inline)) int da_scope_selected(unsigned int);
#include "interpreter_input.bpf.c"
#include "script_launch.bpf.c"

/* The two added fields are CO-RE-resolved; no kernel layout offsets. */
struct linux_binprm___name {
    const char *filename;
} __attribute__((preserve_access_index));
struct runtime_key {u64 inode;u32 major;u32 minor;u32 mode;u32 reserved;};
struct executed_key {u64 birth;u64 epoch;};
struct {__uint(type,BPF_MAP_TYPE_ARRAY);__uint(max_entries,1);__type(key,u32);__type(value,u32);} INTERPRETER_CONTROL SEC(".maps");
struct {__uint(type,BPF_MAP_TYPE_HASH);__uint(max_entries,8);__type(key,u64);__type(value,u32);} INTERPRETER_SCOPES SEC(".maps");
/* Protected parent cgroup ID and complete child basename. mkdir runs before
 * userspace can place the first service process in the new cgroup. */
struct service_key {u64 parent;char name[128];};
struct {__uint(type,BPF_MAP_TYPE_HASH);__uint(max_entries,8);__type(key,struct service_key);__type(value,u32);} SERVICE_KEYS SEC(".maps");
struct kernfs_node___service {u64 id;const char *name;u16 mode;} __attribute__((preserve_access_index));
struct cgroup___service;
struct cgroup_subsys_state___service {
    struct cgroup_subsys_state___service *parent;
    struct cgroup___service *cgroup;
} __attribute__((preserve_access_index));
struct cgroup___service {
    struct cgroup_subsys_state___service self;
    struct kernfs_node___service *kn;
} __attribute__((preserve_access_index));
static u64 (*const service_uid_gid)(void)=(void *)15;
SEC("raw_tracepoint/cgroup_mkdir")
int da_service_mkdir(struct bpf_raw_tracepoint_args *ctx) {
    struct cgroup___service *group=(void *)ctx->args[0], *parent=0;
    struct cgroup_subsys_state___service *css=0;
    struct kernfs_node___service *kn=0,*parent_kn=0;
    struct service_key key={};const char *name=0;u64 id=0;u16 mode=0;
    if ((u32)service_uid_gid()!=0 || CORE_READ(css,group,self.parent) || !css ||
        CORE_READ(parent,css,cgroup) || !parent || CORE_READ(parent_kn,parent,kn) || !parent_kn ||
        CORE_READ(key.parent,parent_kn,id) || CORE_READ(kn,group,kn) || !kn ||
        CORE_READ(mode,kn,mode) || (mode&0022) || CORE_READ(name,kn,name) || !name) return 0;
    long n=input_read_kernel_str(key.name,sizeof(key.name),name);
    if (n<=1 || n>=sizeof(key.name)) return 0;
    u32 *slot=bpf_map_lookup_elem(&SERVICE_KEYS,&key);
    if (slot && !CORE_READ(id,kn,id) && id &&
        input_map_update(&INTERPRETER_SCOPES,&id,slot,0)) input_loss(0);
    return 0;
}
static __attribute__((always_inline)) int forget_service(struct bpf_raw_tracepoint_args *ctx) {
    struct cgroup___service *group=(void *)ctx->args[0];
    struct kernfs_node___service *kn=0;u64 id=0;
    if (!CORE_READ(kn,group,kn) && kn && !CORE_READ(id,kn,id))
        input_map_delete(&INTERPRETER_SCOPES,&id);
    return 0;
}
SEC("raw_tracepoint/cgroup_rmdir")
int da_service_removed(struct bpf_raw_tracepoint_args *ctx) {return forget_service(ctx);}
SEC("raw_tracepoint/cgroup_rename")
int da_service_renamed(struct bpf_raw_tracepoint_args *ctx) {return forget_service(ctx);}
struct {__uint(type,BPF_MAP_TYPE_HASH);__uint(max_entries,2);__type(key,struct runtime_key);__type(value,u32);} INTERPRETER_RUNTIMES SEC(".maps");
struct {__uint(type,BPF_MAP_TYPE_HASH);__uint(max_entries,4096);__type(key,u32);__type(value,struct executed_key);} INTERPRETER_EXECUTED SEC(".maps");
struct {__uint(type,BPF_MAP_TYPE_HASH);__uint(max_entries,4096);__type(key,u32);__type(value,u64);} INTERPRETER_OBSERVED SEC(".maps");
static u64 (*const da_current_cgroup_id)(void)=(void *)80;
static __attribute__((always_inline)) int da_scope_enabled(void) {
    u32 zero=0;u32 *control=bpf_map_lookup_elem(&INTERPRETER_CONTROL,&zero);
    if (!control || *control!=1) return 0;
    u64 id=da_current_cgroup_id();
    return bpf_map_lookup_elem(&INTERPRETER_SCOPES,&id) != 0;
}
static __attribute__((always_inline)) int da_scope_selected(u32 pid) {
    if (!da_scope_enabled()) return 0;
    /* Thread activity can be inspected by its own hook, but only the leader
     * owns the retirement record keyed by the thread-group ID. */
    if ((u32)bpf_get_current_pid_tgid() != pid) return 1;
    struct task_struct *task=bpf_get_current_task_btf();u64 birth=0;
    if (!task || CORE_READ(birth,task,start_time) || !birth) {input_loss(0);return 0;}
    if (input_map_update(&INTERPRETER_OBSERVED,&pid,&birth,0)) {input_loss(0);return 0;}
    return 1;
}
static __attribute__((always_inline)) int da_input_runtime_ready(struct input_event *event) {
    if (event->actor.kind==4) return 1; /* Kernel script name, independent of argv. */
    struct runtime_key key={.inode=event->actor.image_inode,.major=event->actor.image_major,.minor=event->actor.image_minor,.mode=event->actor.image_mode};
    if (!bpf_map_lookup_elem(&INTERPRETER_RUNTIMES,&key)) return 0;
    u32 pid=event->actor.pid;
    if (event->actor.kind==1) {
        struct executed_key seen={.birth=event->actor.birth_ns,.epoch=event->actor.exec_epoch};
        if (input_map_update(&INTERPRETER_EXECUTED,&pid,&seen,0)) {input_loss(0);return 0;}
        return 1;
    }
    struct executed_key *seen=bpf_map_lookup_elem(&INTERPRETER_EXECUTED,&pid);
    return seen && seen->birth==event->actor.birth_ns && seen->epoch==event->actor.exec_epoch;
}
static __attribute__((always_inline)) void da_script_name_capture(
    struct linux_binprm___script *bprm,const struct script_launch_event *handoff) {
    struct input_event *event=input_begin(4);if (!event) return;
    const char *name=0;
    if (CORE_READ(name,(struct linux_binprm___name *)bprm,filename) || !name) {input_loss(0);return;}
    long length=input_read_kernel_str(event->bytes,sizeof(event->bytes),name);
    if (length<=1 || length>sizeof(event->bytes)) {input_loss(0);return;}
    event->inode=handoff->script_inode;event->major=handoff->script_device_major;event->minor=handoff->script_device_minor;event->mode=handoff->script_mode;
    event->length=(u32)length;event->flags=length==sizeof(event->bytes);
    input_emit(event);
}
/* Leader retirement bounds working state. It grants no whole-process-exit
 * claim: unsupported nonleader execution is never promoted. */
struct interpreter_exit {u64 timestamp;u64 birth;u64 epoch;u32 pid;u32 tid;};
SEC("raw_tracepoint/sched_process_exit")
int da_interpreter_exit(struct bpf_raw_tracepoint_args *ctx) {
    (void)ctx;u64 ids=bpf_get_current_pid_tgid();u32 pid=(u32)(ids>>32);
    if ((u32)ids!=pid) return 0;
    /* Retire only actors already observed in scope, even if they moved out.
     * No argv/path/exit collection for unrelated processes. */
    u64 *observed=bpf_map_lookup_elem(&INTERPRETER_OBSERVED,&pid);
    if (!observed) return 0;
    u64 expected=*observed;
    struct task_struct *task=bpf_get_current_task_btf();struct interpreter_exit event={.timestamp=bpf_ktime_get_ns(),.pid=pid,.tid=(u32)ids};
    if (!task || CORE_READ(event.birth,task,start_time) || CORE_READ(event.epoch,task,self_exec_id)) {input_loss(0);return 0;}
    if (event.birth!=expected) {input_loss(0);return 0;}
    input_map_delete(&INTERPRETER_OBSERVED,&pid);
    input_map_delete(&INTERPRETER_EXECUTED,&pid);
    if (bpf_ringbuf_output(&PRE_EXEC_IMAGE_EVENTS,&event,sizeof(event),0)) input_loss(1);
    return 0;
}
