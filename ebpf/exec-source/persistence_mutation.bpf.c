/* SPDX-License-Identifier: GPL-2.0-only
 * Opt-in metadata observer, never a permission/denial hook. Only exact selected
 * cgroups and directory/file objects. No user buffer, content or argv reads.
 */
typedef unsigned int u32;
typedef unsigned short u16;
typedef unsigned long long u64;
typedef long long s64;
#define SEC(x) __attribute__((section(x),used))
#define __uint(n,v) int (*n)[v]
#define __type(n,v) v *n
#define CORE(dst,p,field) (__builtin_preserve_field_info((p)->field,1)!=sizeof(dst) ? -1 : read_kernel(&(dst),sizeof(dst),__builtin_preserve_access_index(&(p)->field)))
struct super_block {u32 s_dev;} __attribute__((preserve_access_index));
struct inode {struct super_block *i_sb;u64 i_ino;u16 i_mode;u32 i_nlink;s64 i_size;} __attribute__((preserve_access_index));
struct qstr {u32 len;const unsigned char *name;} __attribute__((preserve_access_index));
struct hlist_bl_node {struct hlist_bl_node *next,**pprev;} __attribute__((preserve_access_index));
struct seqcount {u32 sequence;} __attribute__((preserve_access_index));
struct seqcount_spinlock {struct seqcount seqcount;} __attribute__((preserve_access_index));
struct dentry {struct inode *d_inode;struct dentry *d_parent;struct qstr d_name;struct hlist_bl_node d_hash;struct seqcount_spinlock d_seq;} __attribute__((preserve_access_index));
struct path {struct dentry *dentry;} __attribute__((preserve_access_index));
struct file {struct inode *f_inode;struct path f_path;} __attribute__((preserve_access_index));
struct mm_struct {struct file *exe_file;} __attribute__((preserve_access_index));
struct ns_common {u32 inum;} __attribute__((preserve_access_index));
struct mnt_namespace {struct ns_common ns;} __attribute__((preserve_access_index));
struct pid_namespace {struct ns_common ns;} __attribute__((preserve_access_index));
struct user_namespace {struct ns_common ns;} __attribute__((preserve_access_index));
struct nsproxy {struct mnt_namespace *mnt_ns;struct pid_namespace *pid_ns_for_children;} __attribute__((preserve_access_index));
struct kuid_t {u32 val;} __attribute__((preserve_access_index));
struct kgid_t {u32 val;} __attribute__((preserve_access_index));
struct cred {struct kuid_t uid,euid;struct kgid_t gid,egid;struct user_namespace *user_ns;} __attribute__((preserve_access_index));
struct task_struct {struct task_struct *group_leader;struct mm_struct *mm;struct nsproxy *nsproxy;const struct cred *cred;u64 start_time,self_exec_id;u32 tgid;} __attribute__((preserve_access_index));
struct renamedata {struct inode *old_dir;struct dentry *old_dentry;struct inode *new_dir;struct dentry *new_dentry;u32 flags;} __attribute__((preserve_access_index));
struct renamedata___parents {struct dentry *old_parent,*new_parent;} __attribute__((preserve_access_index));
struct object_id {u64 inode;u32 major,minor;};
struct actor {u64 birth,thread_birth,epoch,cgroup,mnt_ns,pid_ns,user_ns;struct object_id image;u32 pid,tid,uid,gid,euid,egid;};
struct mutation_event {
    u64 entry_ns,completed_ns;struct actor actor;struct object_id file,parent,old_parent;s64 result;
    u32 version,operation,scope,flags,mode,name_length,old_name_length,reserved;
    u32 return_uid,return_gid,return_euid,return_egid;
    unsigned char name[256],old_name[256];
    s64 requested_size,entry_size,return_size;u32 entry_links,unlink_state;
};
_Static_assert(sizeof(struct actor)==96,"actor ABI");
_Static_assert(sizeof(struct mutation_event)==760,"mutation ABI");
struct target_key {struct object_id parent;u32 length,reserved;unsigned char name[256];};
/* Stacked filesystems can call the same VFS hook again on a backing object.
 * The root slot counts all nested invocations, including unselected ones. */
#define MAX_NESTED_MUTATIONS 4
struct pending_key {u64 ids;u32 operation,depth;};
struct pending {struct mutation_event event;u64 file_pointer,dentry_pointer;u32 nested;};
struct config {u64 mnt_ns,pid_ns,user_ns;u32 enabled,extra_operations;};
struct scratch {struct mutation_event event;struct actor after;struct target_key target;struct object_id file,parent;u32 mode,length;unsigned char name[256];};
struct {__uint(type,2);__uint(max_entries,1);__type(key,u32);__type(value,struct config);} MUTATION_CONFIG SEC(".maps");
struct {__uint(type,1);__uint(max_entries,8);__type(key,u64);__type(value,u32);} MUTATION_CGROUPS SEC(".maps");
struct {__uint(type,1);__uint(max_entries,64);__type(key,struct target_key);__type(value,u32);} MUTATION_TARGETS SEC(".maps");
struct {__uint(type,1);__uint(max_entries,4096);__type(key,struct pending_key);__type(value,struct pending);} MUTATION_PENDING SEC(".maps");
struct {__uint(type,6);__uint(max_entries,1);__type(key,u32);__type(value,struct scratch);} MUTATION_SCRATCH SEC(".maps");
struct {__uint(type,6);__uint(max_entries,1);__type(key,u32);__type(value,struct pending);} MUTATION_STAGING SEC(".maps");
/* read/map failures, ring drops, failed/zero ops, namespace refusals, changed
 * actor/location, unsupported rename flags/no-op, successful records */
struct {__uint(type,2);__uint(max_entries,7);__type(key,u32);__type(value,u64);} MUTATION_HEALTH SEC(".maps");
struct {__uint(type,27);__uint(max_entries,1<<20);} MUTATION_EVENTS SEC(".maps");
static void *(*lookup)(void *,const void *)=(void *)1;
static long (*update)(void *,const void *,const void *,u64)=(void *)2;
static long (*remove_key)(void *,const void *)=(void *)3;
static u64 (*now_ns)(void)=(void *)5;
static u64 (*current_ids)(void)=(void *)14;
static u64 (*current_cgroup)(void)=(void *)80;
static long (*read_kernel)(void *,u32,const void *)=(void *)113;
static long (*emit)(void *,const void *,u64,u64)=(void *)130;
static void *(*current_task)(void)=(void *)158;
static __attribute__((always_inline)) void count(u32 slot){u64 *n=lookup(&MUTATION_HEALTH,&slot);if(n)__sync_fetch_and_add(n,1);}
static __attribute__((always_inline)) int equal_object(struct object_id *a,struct object_id *b){return a->inode==b->inode && a->major==b->major && a->minor==b->minor;}
static __attribute__((always_inline)) int object(struct inode *inode,struct object_id *out,u32 *mode){
    struct super_block *sb=0;u32 dev=0;u16 bits=0;
    if(!inode || CORE(sb,inode,i_sb) || !sb || CORE(out->inode,inode,i_ino) || !out->inode || CORE(dev,sb,s_dev) || CORE(bits,inode,i_mode))return -1;
    out->major=dev>>20;out->minor=dev&0xfffff;if(mode)*mode=bits;return 0;
}
static __attribute__((always_inline)) int read_actor(struct actor *out){
    u32 zero=0;struct config *cfg=lookup(&MUTATION_CONFIG,&zero);if(!cfg || !cfg->enabled)return 1;
    u64 cg=current_cgroup();if(!lookup(&MUTATION_CGROUPS,&cg))return 1;
    struct task_struct *task=current_task(),*leader=0;struct mm_struct *mm=0;struct file *image=0;struct inode *inode=0;
    struct nsproxy *ns=0;struct mnt_namespace *mnt=0;struct pid_namespace *pidns=0;const struct cred *cred=0;struct user_namespace *userns=0;
    u32 m=0,p=0,u=0,tgid=0;
    if(!task || CORE(leader,task,group_leader) || !leader || CORE(out->birth,leader,start_time) || !out->birth || CORE(out->thread_birth,task,start_time) || !out->thread_birth ||
       CORE(out->epoch,leader,self_exec_id) || !out->epoch || CORE(tgid,task,tgid) || CORE(mm,task,mm) || !mm || CORE(image,mm,exe_file) || !image || CORE(inode,image,f_inode) || object(inode,&out->image,0) ||
       CORE(ns,task,nsproxy) || !ns || CORE(mnt,ns,mnt_ns) || !mnt || CORE(pidns,ns,pid_ns_for_children) || !pidns || CORE(m,mnt,ns.inum) || CORE(p,pidns,ns.inum) ||
       CORE(cred,task,cred) || !cred || CORE(userns,cred,user_ns) || !userns || CORE(u,userns,ns.inum) ||
       CORE(out->uid,cred,uid.val) || CORE(out->gid,cred,gid.val) || CORE(out->euid,cred,euid.val) || CORE(out->egid,cred,egid.val)) {count(0);return -1;}
    if(m!=cfg->mnt_ns || p!=cfg->pid_ns || u!=cfg->user_ns){count(3);return 1;}
    u64 ids=current_ids();out->pid=ids>>32;out->tid=(u32)ids;out->cgroup=cg;out->mnt_ns=m;out->pid_ns=p;out->user_ns=u;
    if(!out->pid || tgid!=out->pid){count(0);return -1;}return 0;
}
static __attribute__((always_inline)) int name_of(struct dentry *d,unsigned char *bytes,u32 *length){
    const unsigned char *name=0;u32 size=0,before=0,after=0;
    if(!d || CORE(before,d,d_seq.seqcount.sequence)){count(0);return -1;}
    if(before&1){count(4);return 1;}
    if(CORE(size,d,d_name.len) || CORE(name,d,d_name.name) || !name){count(0);return -1;}
    if(!size || size>255){count(4);return 1;}
    if(read_kernel(bytes,size,name) || CORE(after,d,d_seq.seqcount.sequence)){count(0);return -1;}
    if(after!=before){count(4);return 1;}*length=size;return 0;
}
static __attribute__((always_inline)) int location(struct dentry *d,struct object_id *file,struct object_id *parent,u32 *mode,unsigned char *name,u32 *length){
    struct inode *inode=0,*directory=0;struct dentry *up=0;u32 parent_mode=0,links=0,before=0,after=0;void *hashed=0;
    if(!d || CORE(before,d,d_seq.seqcount.sequence)){count(0);return -1;}
    if(before&1){count(4);return 1;}
    if(CORE(inode,d,d_inode) || object(inode,file,mode)){count(0);return -1;}
    if((*mode&0170000)!=0100000)return 1;
    if(CORE(links,inode,i_nlink) || CORE(hashed,d,d_hash.pprev)){count(0);return -1;}
    /* An open descriptor may outlive unlink while retaining its old name. */
    if(!links || !hashed){count(4);return 1;}
    if(CORE(up,d,d_parent) || !up || CORE(directory,up,d_inode) || object(directory,parent,&parent_mode)){count(0);return -1;}
    if((parent_mode&0170000)!=0040000)return 1;
    if(name_of(d,name,length))return 1;
    if(CORE(after,d,d_seq.seqcount.sequence)){count(0);return -1;}
    if(after!=before){count(4);return 1;}return 0;
}
static __attribute__((always_inline)) int names_equal(unsigned char *a,unsigned char *b,u32 length){
    for(u32 i=0;i<256;i++){if(i>=length)break;if(a[i]!=b[i])return 0;}return 1;
}
static __attribute__((always_inline)) u32 target(struct scratch *s){
    __builtin_memset(&s->target,0,sizeof(s->target));s->target.parent=s->event.parent;
    u32 *value=lookup(&MUTATION_TARGETS,&s->target);if(value)return *value;
    s->target.length=s->event.name_length;__builtin_memcpy(s->target.name,s->event.name,256);
    value=lookup(&MUTATION_TARGETS,&s->target);return value?*value:0;
}
static __attribute__((always_inline)) int enter(void *ctx,u32 operation){
    struct pending_key key={.ids=current_ids(),.operation=operation};
    struct pending *outer=lookup(&MUTATION_PENDING,&key);
    if(outer)key.depth=++outer->nested;
    u32 zero=0;struct config *cfg=lookup(&MUTATION_CONFIG,&zero);if(!cfg || !cfg->enabled)return 0;
    u64 cg=current_cgroup();if(!lookup(&MUTATION_CGROUPS,&cg))return 0;
    struct scratch *s=lookup(&MUTATION_SCRATCH,&zero);if(!s)return 0;
    /* BPF has no libc memset. Force inline stores for this large map value. */
    __builtin_memset_inline(s,0,sizeof(*s));if(read_actor(&s->event.actor))return 0;
    u64 file_pointer=0,dentry_pointer=0;
    if(operation==5 || operation==6){
        struct dentry *d=(void *)(unsigned long)((u64 *)ctx)[operation==5?1:2];
        struct inode *inode=0;
        if(!(cfg->extra_operations & (operation==5?1:2)))return 0;
        if(location(d,&s->event.file,&s->event.parent,&s->event.mode,s->event.name,&s->event.name_length))return 0;
        if(CORE(inode,d,d_inode) || !inode){count(0);return 0;}
        if(operation==5){
            s->event.requested_size=(s64)((u64 *)ctx)[2];
            if(CORE(s->event.entry_size,inode,i_size)){count(0);return 0;}
            if(s->event.requested_size<0 || s->event.entry_size<0 || s->event.requested_size==s->event.entry_size){count(2);return 0;}
        }else{
            struct inode *dir=(void *)(unsigned long)((u64 *)ctx)[1];
            if(object(dir,&s->parent,0) || CORE(s->event.entry_links,inode,i_nlink)){count(0);return 0;}
            if(!equal_object(&s->parent,&s->event.parent) || !s->event.entry_links){count(4);return 0;}
        }
        dentry_pointer=(u64)d;
    }else if(operation!=4){
        struct file *file=(void *)(unsigned long)((u64 *)ctx)[0];struct dentry *d=0;struct inode *actual=0;
        if(!file || CORE(d,file,f_path.dentry) || CORE(actual,file,f_inode)){count(0);return 0;}
        if(location(d,&s->event.file,&s->event.parent,&s->event.mode,s->event.name,&s->event.name_length))return 0;
        if(object(actual,&s->file,0) || !equal_object(&s->file,&s->event.file)){count(4);return 0;}
        file_pointer=(u64)file;dentry_pointer=(u64)d;
    }else{
        struct renamedata *rd=(void *)(unsigned long)((u64 *)ctx)[0];struct dentry *old=0,*new=0;struct inode *old_dir=0,*new_dir=0,*existing=0,*original=0;u32 bits=0;
        if(!rd || CORE(old,rd,old_dentry) || CORE(new,rd,new_dentry) || CORE(s->event.flags,rd,flags)){count(0);return 0;}
        if(__builtin_preserve_field_info(((struct renamedata___parents *)rd)->old_parent,2)){
            struct dentry *a=0,*b=0;
            if(CORE(a,(struct renamedata___parents *)rd,old_parent) || CORE(b,(struct renamedata___parents *)rd,new_parent) || !a || !b || CORE(old_dir,a,d_inode) || CORE(new_dir,b,d_inode)){count(0);return 0;}
        }else if(CORE(old_dir,rd,old_dir) || CORE(new_dir,rd,new_dir)){count(0);return 0;}
        if(s->event.flags>1){count(5);return 0;}
        if(CORE(original,old,d_inode) || object(original,&s->event.file,&s->event.mode) || object(old_dir,&s->event.old_parent,&bits) || object(new_dir,&s->event.parent,&bits)){count(0);return 0;}
        if((s->event.mode&0170000)!=0100000)return 0;
        if(CORE(existing,new,d_inode)){count(0);return 0;}
        if(existing==original){count(5);return 0;}
        if(name_of(old,s->event.old_name,&s->event.old_name_length) || name_of(new,s->event.name,&s->event.name_length))return 0;
        dentry_pointer=(u64)old;
    }
    s->event.scope=target(s);if(!s->event.scope)return 0;
    if(key.depth>MAX_NESTED_MUTATIONS){count(0);return 0;}
    s->event.version=2;s->event.operation=operation;s->event.entry_ns=now_ns();
    struct pending *staging=lookup(&MUTATION_STAGING,&zero);if(!staging){count(0);return 0;}
    staging->event=s->event;staging->file_pointer=file_pointer;staging->dentry_pointer=dentry_pointer;
    staging->nested=0;
    if(update(&MUTATION_PENDING,&key,staging,1))count(0);return 0;
}
static __attribute__((always_inline)) int finish(void *ctx,u32 operation,u32 return_index){
    struct pending_key key={.ids=current_ids(),.operation=operation};struct pending *pending=lookup(&MUTATION_PENDING,&key);if(!pending)return 0;
    if(pending->nested){
        key.depth=pending->nested--;
        if(key.depth>MAX_NESTED_MUTATIONS)return 0;
        pending=lookup(&MUTATION_PENDING,&key);
        if(!pending)return 0;
    }
    u32 zero=0;struct scratch *s=lookup(&MUTATION_SCRATCH,&zero);if(!s){remove_key(&MUTATION_PENDING,&key);count(0);return 0;}
    __builtin_memset_inline(s,0,sizeof(*s));s->event=pending->event;struct dentry *d=(void *)(unsigned long)pending->dentry_pointer;
    struct file *file=(void *)(unsigned long)pending->file_pointer;
    remove_key(&MUTATION_PENDING,&key);
    s64 result=(s64)((u64 *)ctx)[return_index];
    if((operation>=4 && result!=0) || (operation<4 && result<=0)){count(2);return 0;}
    if(read_actor(&s->after))return 0;
    if(s->after.pid!=s->event.actor.pid || s->after.tid!=s->event.actor.tid || s->after.birth!=s->event.actor.birth || s->after.thread_birth!=s->event.actor.thread_birth ||
       s->after.epoch!=s->event.actor.epoch || s->after.cgroup!=s->event.actor.cgroup || !equal_object(&s->after.image,&s->event.actor.image)){count(4);return 0;}
    if(operation==6){
        /* vfs_unlink's caller still holds dentry, but the entry's inode may
         * already have been freed. Never dereference a saved inode pointer.
         * Negative/unhashed completion establishes entry removal, not erasure
         * of contents or destruction of other hard links/open descriptors. */
        struct inode *inode=0,*directory=0;struct dentry *up=0;void *hashed=0;u32 before=0,after=0;
        if(CORE(before,d,d_seq.seqcount.sequence) || CORE(inode,d,d_inode) || CORE(hashed,d,d_hash.pprev) ||
           CORE(up,d,d_parent) || !up || CORE(directory,up,d_inode) || object(directory,&s->parent,0)){count(0);return 0;}
        if(before&1){count(4);return 0;}
        s->event.unlink_state=(!inode?1:0) | (!hashed?2:0);
        if(!s->event.unlink_state){count(4);return 0;}
        /* A positive dentry owns its current inode, making this read safe. */
        if(inode && (object(inode,&s->file,0) || !equal_object(&s->file,&s->event.file))){count(4);return 0;}
        if(name_of(d,s->name,&s->length))return 0;
        if(CORE(after,d,d_seq.seqcount.sequence)){count(0);return 0;}
        if(after!=before || !equal_object(&s->parent,&s->event.parent) || s->length!=s->event.name_length ||
           !names_equal(s->name,s->event.name,s->length)){count(4);return 0;}
    }else{
    if(location(d,&s->file,&s->parent,&s->mode,s->name,&s->length))return 0;
    if(!equal_object(&s->file,&s->event.file) || !equal_object(&s->parent,&s->event.parent) || s->length!=s->event.name_length || !names_equal(s->name,s->event.name,s->length)){count(4);return 0;}
    if(operation<4){struct inode *actual=0;if(!file || CORE(actual,file,f_inode) || object(actual,&s->file,0)){count(0);return 0;}
        if(!equal_object(&s->file,&s->event.file)){count(4);return 0;}}
    if(operation==5){
        struct inode *inode=0;
        if(CORE(inode,d,d_inode) || !inode || CORE(s->event.return_size,inode,i_size)){count(0);return 0;}
        if(s->event.return_size!=s->event.requested_size){count(4);return 0;}
    }
    }
    s->event.return_uid=s->after.uid;s->event.return_gid=s->after.gid;s->event.return_euid=s->after.euid;s->event.return_egid=s->after.egid;
    s->event.completed_ns=now_ns();s->event.result=result;
    if(emit(&MUTATION_EVENTS,&s->event,sizeof(s->event),0))count(1);else count(6);return 0;
}
SEC("fentry/vfs_write") int da_mutation_write_enter(void *ctx){return enter(ctx,1);}
SEC("fexit/vfs_write") int da_mutation_write_exit(void *ctx){return finish(ctx,1,4);}
SEC("fentry/vfs_writev") int da_mutation_writev_enter(void *ctx){return enter(ctx,2);}
SEC("fexit/vfs_writev") int da_mutation_writev_exit(void *ctx){return finish(ctx,2,5);}
SEC("fentry/vfs_iter_write") int da_mutation_iter_enter(void *ctx){return enter(ctx,3);}
SEC("fexit/vfs_iter_write") int da_mutation_iter_exit(void *ctx){return finish(ctx,3,4);}
SEC("fentry/vfs_rename") int da_mutation_rename_enter(void *ctx){return enter(ctx,4);}
SEC("fexit/vfs_rename") int da_mutation_rename_exit(void *ctx){return finish(ctx,4,1);}
SEC("fentry/do_truncate") int da_mutation_truncate_enter(void *ctx){return enter(ctx,5);}
SEC("fexit/do_truncate") int da_mutation_truncate_exit(void *ctx){return finish(ctx,5,5);}
SEC("fentry/vfs_unlink") int da_mutation_unlink_enter(void *ctx){return enter(ctx,6);}
SEC("fexit/vfs_unlink") int da_mutation_unlink_exit(void *ctx){return finish(ctx,6,4);}
SEC("raw_tracepoint/sched_process_exit") int da_mutation_exit(void *ctx){
    (void)ctx;u64 ids=current_ids();
    for(u32 operation=1;operation<=6;operation++){
        struct pending_key key={.ids=ids,.operation=operation};
        struct pending *root=lookup(&MUTATION_PENDING,&key);
        if(!root)continue;
        u32 nested=root->nested;
        for(u32 depth=1;depth<=MAX_NESTED_MUTATIONS && depth<=nested;depth++){
            key.depth=depth;remove_key(&MUTATION_PENDING,&key);
        }
        key.depth=0;remove_key(&MUTATION_PENDING,&key);
    }
    return 0;
}
char LICENSE[] SEC("license")="GPL";
