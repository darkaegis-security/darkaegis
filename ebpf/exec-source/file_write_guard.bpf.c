/* SPDX-License-Identifier: GPL-2.0-only */
#include <linux/bpf.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>

#define CORE __attribute__((preserve_access_index))
struct super_block { __u32 s_dev; } CORE;
struct inode { unsigned long i_ino; struct super_block *i_sb; } CORE;
struct qstr { __u32 len; const unsigned char *name; } CORE;
struct dentry { struct qstr d_name; struct dentry *d_parent; struct inode *d_inode; } CORE;
struct path { struct dentry *dentry; } CORE;
struct file { struct path f_path; } CORE;
struct mm_struct { struct file *exe_file; } CORE;
struct vm_area_struct { struct file *vm_file; unsigned long vm_flags; } CORE;
struct kernfs_node { __u64 id; const char *name; } CORE;
struct cgroup;
struct cgroup_subsys_state { struct cgroup_subsys_state *parent; struct cgroup *cgroup; } CORE;
struct cgroup { struct cgroup_subsys_state self; struct kernfs_node *kn; } CORE;
struct css_set { struct cgroup *dfl_cgrp; } CORE;
struct task_struct {
    __u64 start_time; struct task_struct *group_leader;
    struct mm_struct *mm; struct css_set *cgroups;
} CORE;

enum operation { WRITE=1, TRUNCATE, RENAME, UNLINK, MAP_WRITE, PROTECT_WRITE };
struct selection {
    __u64 slice, inode, parent_inode;
    __u32 device, parent_device, mode, name_length;
};
struct file_name { char bytes[256]; };
struct unit_name { char bytes[132]; };
struct decision {
    __u64 time, birth, image_inode, target_inode;
    __u32 image_dev, pid, uid, gid, tid, mode, target_dev, operation;
    char executable[128];
};
struct { __uint(type,BPF_MAP_TYPE_ARRAY); __uint(max_entries,1);
    __type(key,__u32); __type(value,struct selection);
} policy_v2 SEC(".maps");
#define NAME_MAP(name, key_type) struct { __uint(type,BPF_MAP_TYPE_HASH); __uint(max_entries,1); \
    __type(key,struct key_type); __type(value,__u32); } name SEC(".maps")
NAME_MAP(unit_names, unit_name);
NAME_MAP(file_names, file_name);
struct { __uint(type,BPF_MAP_TYPE_RINGBUF); __uint(max_entries,262144); } decisions SEC(".maps");
struct { __uint(type,BPF_MAP_TYPE_ARRAY); __uint(max_entries,1);
    __type(key,__u32); __type(value,__u64); } losses SEC(".maps");

/* Read the task's own unified cgroup, including at the first access after
 * systemd creates a service. A same-named service elsewhere cannot match. */
static __noinline int selected_actor(__u64 slice)
{
    struct task_struct *task = (void *)bpf_get_current_task_btf();
    struct cgroup *group = BPF_CORE_READ(task, cgroups, dfl_cgrp);
    if (!group || BPF_CORE_READ(group, self.parent, cgroup, kn, id) != slice) return 0;
    const char *name = BPF_CORE_READ(group, kn, name);
    struct unit_name key = {};
    long n = bpf_probe_read_kernel_str(&key, sizeof(key), name);
    return n > 1 && n < sizeof(key) && bpf_map_lookup_elem(&unit_names, &key);
}

static __noinline int selected_entry(struct dentry *d, const struct selection *s)
{
    if (BPF_CORE_READ(d, d_name.len) != s->name_length) return 0;
    struct inode *parent = BPF_CORE_READ(d, d_parent, d_inode);
    if (!parent || BPF_CORE_READ(parent, i_ino) != s->parent_inode ||
        BPF_CORE_READ(parent, i_sb, s_dev) != s->parent_device) return 0;
    struct file_name key = {};
    const unsigned char *name = BPF_CORE_READ(d, d_name.name);
    long n = bpf_probe_read_kernel_str(&key, sizeof(key), name);
    return n == s->name_length + 1 && bpf_map_lookup_elem(&file_names, &key);
}

static __noinline int check_entry(struct dentry *d, __u32 op)
{
    const __u32 zero = 0;
    const struct selection *s = bpf_map_lookup_elem(&policy_v2, &zero);
    if (!s || !s->mode || !d) return 0;
    struct inode *inode = BPF_CORE_READ(d, d_inode);
    __u64 ino = inode ? BPF_CORE_READ(inode, i_ino) : 0;
    __u32 dev = inode ? BPF_CORE_READ(inode, i_sb, s_dev) : 0;
    if ((ino != s->inode || dev != s->device) && !selected_entry(d, s)) return 0;
    if (!selected_actor(s->slice)) return 0;
    __u32 mode = s->mode;
    struct decision *r = bpf_ringbuf_reserve(&decisions, sizeof(*r), 0);
    if (r) {
        __builtin_memset(r, 0, sizeof(*r));
        __u64 account=bpf_get_current_uid_gid(), ids=bpf_get_current_pid_tgid();
        struct task_struct *task=(void *)bpf_get_current_task_btf();
        struct dentry *image=BPF_CORE_READ(task, mm, exe_file, f_path.dentry);
        r->time=bpf_ktime_get_ns(); r->birth=BPF_CORE_READ(task, group_leader, start_time);
        r->image_inode=BPF_CORE_READ(image, d_inode, i_ino);
        r->image_dev=BPF_CORE_READ(image, d_inode, i_sb, s_dev);
        r->target_inode=ino; r->target_dev=dev; r->pid=ids>>32; r->tid=(__u32)ids;
        r->uid=(__u32)account; r->gid=account>>32; r->mode=mode; r->operation=op;
        const unsigned char *name=BPF_CORE_READ(image, d_name.name);
        long n=bpf_probe_read_kernel_str(r->executable,sizeof(r->executable),name);
        if (n<=1 || n>=sizeof(r->executable)) r->executable[0]=0;
        bpf_ringbuf_submit(r,0);
    } else {
        __u64 *lost=bpf_map_lookup_elem(&losses,&zero);
        if (lost) __sync_fetch_and_add(lost,1);
    }
    /* A positive value is internal: an Audit match already emitted its receipt. */
    return mode==2 ? -1 : 1;
}

static __always_inline int result(int matched) { return matched < 0 ? matched : 0; }

SEC("lsm/file_permission") int da_file_write(__u64 *ctx) {
    int prior=ctx[2];
    if (prior || !(ctx[1]&2)) return prior;
    struct file *f=(void *)ctx[0];
    return result(check_entry(BPF_CORE_READ(f,f_path.dentry),WRITE));
}
SEC("lsm/path_truncate") int da_path_trunc(__u64 *ctx) {
    int prior=ctx[1]; if (prior) return prior;
    struct path *p=(void *)ctx[0];
    return result(check_entry(BPF_CORE_READ(p,dentry),TRUNCATE));
}
SEC("lsm/file_truncate") int da_file_trunc(__u64 *ctx) {
    int prior=ctx[1]; if (prior) return prior;
    struct file *f=(void *)ctx[0];
    return result(check_entry(BPF_CORE_READ(f,f_path.dentry),TRUNCATE));
}
SEC("lsm/inode_rename") int da_rename(__u64 *ctx) {
    int prior=ctx[4]; if (prior) return prior;
    int matched=check_entry((void *)ctx[3],RENAME);
    return result(matched ? matched : check_entry((void *)ctx[1],RENAME));
}
SEC("lsm/inode_unlink") int da_unlink(__u64 *ctx) {
    int prior=ctx[2]; if (prior) return prior;
    return result(check_entry((void *)ctx[1],UNLINK));
}
SEC("lsm/mmap_file") int da_mmap(__u64 *ctx) {
    int prior=ctx[4]; /* effective PROT_WRITE and MAP_SHARED (including SHARED_VALIDATE) */
    if (prior || !ctx[0] || !(ctx[2]&2) || !(ctx[3]&1)) return prior;
    struct file *f=(void *)ctx[0];
    return result(check_entry(BPF_CORE_READ(f,f_path.dentry),MAP_WRITE));
}
SEC("lsm/file_mprotect") int da_mprotect(__u64 *ctx) {
    int prior=ctx[3]; if (prior || !(ctx[2]&2)) return prior;
    struct vm_area_struct *v=(void *)ctx[0];
    unsigned long flags=BPF_CORE_READ(v,vm_flags);
    if (!(flags&8) || (flags&2)) return 0; /* VM_SHARED and acquiring VM_WRITE */
    struct file *f=BPF_CORE_READ(v,vm_file);
    return f ? result(check_entry(BPF_CORE_READ(f,f_path.dentry),PROTECT_WRITE)) : 0;
}
char da_license[] SEC("license")="GPL";
