/* SPDX-License-Identifier: GPL-2.0-only
 * Bind an owned fanotify read to its original notifications. No user buffers,
 * paths, contents or arguments are read. Internal pointers never leave kernel
 * maps. This optional source shares only the qualified immutable birth cache.
 */
typedef unsigned int u32;
typedef unsigned long long u64;
typedef long long s64;
#define SEC(name) __attribute__((section(name), used))
#define __uint(name,value) int (*name)[value]
#define __type(name,value) value *name
#define INLINE static __attribute__((always_inline))
#define READ(dst,obj,field) read_kernel(&(dst),sizeof(dst),__builtin_preserve_access_index(&(obj)->field))
const volatile u32 OWNER_TGID = 0;
struct pid { u64 ino; } __attribute__((preserve_access_index));
struct file { void *private_data; } __attribute__((preserve_access_index));
struct fsnotify_event {} __attribute__((preserve_access_index));
struct fanotify_event {
    struct fsnotify_event fse;
    u32 mask;
    struct pid *pid;
} __attribute__((preserve_access_index));
struct pt_regs { u64 di, dx; } __attribute__((preserve_access_index));
struct raw_ctx { u64 args[0]; };
struct pinned_birth {u64 timestamp_ns,birth_ns,boottime_ns;u32 pid,reserved;};
struct request {u64 nonce,fd;};
struct active {u64 nonce,group,records,error,depth;};
struct status {u64 nonce,returned,records,error;};
struct proof {u64 observed_ns,birth_ns,pidfs_ino,reader,mask,pid;};
struct key {u64 nonce,index;};
struct {__uint(type,9);__uint(max_entries,65536);__type(key,u64);__type(value,struct pinned_birth);} BIRTH_PIDFDS SEC(".maps");
struct {__uint(type,1);__uint(max_entries,32);__type(key,u64);__type(value,struct request);} ACTOR_REQUESTS SEC(".maps");
struct {__uint(type,1);__uint(max_entries,32);__type(key,u64);__type(value,struct active);} ACTOR_ACTIVE SEC(".maps");
struct {__uint(type,1);__uint(max_entries,32);__type(key,u64);__type(value,struct status);} ACTOR_STATUS SEC(".maps");
struct {__uint(type,1);__uint(max_entries,4096);__type(key,struct key);__type(value,struct proof);} ACTOR_PROOFS SEC(".maps");
/* read starts, notifications, bound births, missing birth, source read errors,
 * capacity refusals, completed reads, invalid read shapes. */
struct {__uint(type,2);__uint(max_entries,8);__type(key,u32);__type(value,u64);} ACTOR_COUNTS SEC(".maps");
static void *(*const lookup)(void *,const void *)=(void *)1;
static long (*const update)(void *,const void *,const void *,u64)=(void *)2;
static long (*const remove_key)(void *,const void *)=(void *)3;
static u64 (*const clock_ns)(void)=(void *)5;
static u64 (*const current_id)(void)=(void *)14;
static long (*const read_kernel)(void *,u32,const void *)=(void *)113;
INLINE void count(u32 key){u64 *v=lookup(&ACTOR_COUNTS,&key);if(v)__sync_fetch_and_add(v,1);}
INLINE u64 reader(void){u64 id=current_id();return OWNER_TGID && id>>32==OWNER_TGID?id:0;}

SEC("raw_tracepoint/sys_enter")
int da_actor_read_enter(struct raw_ctx *ctx){
    u64 id=reader();if(!id || ctx->args[1]!=0)return 0; /* native x86-64 read */
    struct request *request=lookup(&ACTOR_REQUESTS,&id);if(!request || !request->nonce)return 0;
    struct pt_regs *regs=(void *)ctx->args[0];u64 fd=0,size=0;
    if(READ(fd,regs,di) || READ(size,regs,dx)){count(4);return 0;}
    if(fd!=request->fd)return 0;
    if(!size || size>4096){count(7);return 0;}
    struct active state={.nonce=request->nonce};
    if(update(&ACTOR_ACTIVE,&id,&state,0))count(5);else count(0);
    return 0;
}
SEC("fentry/fanotify_read")
int da_actor_fanotify_enter(void *ctx){
    u64 id=reader();if(!id)return 0;
    struct active *s=lookup(&ACTOR_ACTIVE,&id);if(!s)return 0;
    struct file *file=(void *)((u64 *)ctx)[0];void *group=0;
    if(s->depth || !file || READ(group,file,private_data) || !group){s->error=1;count(4);}
    else s->group=(u64)group;
    s->depth++;
    return 0;
}
SEC("fentry/fsnotify_destroy_event")
int da_actor_notification(void *ctx){
    u64 id=reader();if(!id)return 0;
    struct active *s=lookup(&ACTOR_ACTIVE,&id);if(!s || !s->group)return 0;
    if((u64)((u64 *)ctx)[0]!=s->group)return 0;
    if(s->depth!=1 || s->records>=128){s->error=1;count(7);return 0;}
    void *base=(void *)((u64 *)ctx)[1];
    u64 offset=__builtin_preserve_field_info(((struct fanotify_event *)0)->fse,0);
    struct fanotify_event *event=(void *)((char *)base-offset);
    struct pid *pid=0;u32 mask=0;u64 ino=0,now=clock_ns();
    struct proof proof={.observed_ns=now,.reader=id};
    if(!base || READ(mask,event,mask) || READ(pid,event,pid)){
        s->error=1;count(4);return 0;
    }
    proof.mask=mask;
    /* Permission events are not handled by this observer and cannot be
     * promoted through a completed notification-read witness. */
    if(mask & 0x70000){s->error=1;count(7);return 0;}
    if(pid && !READ(ino,pid,ino) && ino){
        struct pinned_birth *birth=lookup(&BIRTH_PIDFDS,&ino);
        if(birth && birth->pid && !birth->reserved && birth->birth_ns && birth->boottime_ns
           && birth->timestamp_ns>=birth->birth_ns && birth->timestamp_ns<=now
           && now-birth->timestamp_ns<=300000000000ULL){
            proof.birth_ns=birth->birth_ns;proof.pidfs_ino=ino;proof.pid=birth->pid;count(2);
        }else count(3);
    }else if(!(mask & 0x4000))count(3);
    struct key key={s->nonce,s->records};
    if(update(&ACTOR_PROOFS,&key,&proof,1)){s->error=1;count(5);}
    s->records++;count(1);
    return 0;
}
SEC("fexit/fanotify_read")
int da_actor_fanotify_exit(void *ctx){
    u64 id=reader();if(!id)return 0;
    struct active *s=lookup(&ACTOR_ACTIVE,&id);if(!s)return 0;
    if(s->depth!=1){s->error=1;if(s->depth)s->depth--;return 0;}
    struct status status={s->nonce,((u64 *)ctx)[4],s->records,s->error};
    if(update(&ACTOR_STATUS,&id,&status,0))count(5);else count(6);
    remove_key(&ACTOR_ACTIVE,&id);
    return 0;
}
char LICENSE[] SEC("license")="GPL";
