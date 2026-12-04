// SPDX-License-Identifier: GPL-2.0
#ifndef AF_INET
#define AF_INET 2
#endif

#ifndef AF_INET6
#define AF_INET6 10
#endif

#include "vmlinux.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "../include/events.h"

char LICENSE[] SEC("license") = "GPL";

struct {
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, 8 * 1024 * 1024);
} events SEC(".maps");

/* key 0 = PID of the collector, so we never trace ourselves. */
struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, __u32);
} config_map SEC(".maps");

/* key 0 = number of events dropped inside the kernel */
struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, __u64);
} drops SEC(".maps");

/* Events waiting for their syscall to return keyed by pid_tgid.
 * LRU so entries from threads that died mid syscall gets evicted never emitted
 */
struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, 4096);
  __type(key, __u64);
  __type(value, struct event);
} inflight SEC(".maps");

/* Scratch space: struct event is too big for the 512-byte BPF stack. */
struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct event);
} scratch SEC(".maps");

static __always_inline void count_drop(void) {
  __u32 key = 0;
  __u64 *n = bpf_map_lookup_elem(&drops, &key);

  if (n)
    __sync_fetch_and_add(n, 1);
}

static __always_inline bool is_collector(void) {
  __u32 key = 0;
  __u32 *pid = bpf_map_lookup_elem(&config_map, &key);

  return pid && *pid == (__u32)(bpf_get_current_pid_tgid() >> 32);
}

/* Start an event at syscall enter. Returns a pointer you fill in place. */
static __always_inline struct event *begin_event(void) {
  __u32 zero = 0;
  __u64 id = bpf_get_current_pid_tgid();
  struct event *s = bpf_map_lookup_elem(&scratch, &zero);

  if (!s)
    return NULL;

  __builtin_memset(s, 0, sizeof(*s));
  if (bpf_map_update_elem(&inflight, &id, s, BPF_ANY)) {
    count_drop();
    return NULL;
  }

  return bpf_map_lookup_elem(&inflight, &id);
}

/* Finish at syscall exit: add the return value, emit, forget. */
static __always_inline int finish_event(long ret) {
  __u64 id = bpf_get_current_pid_tgid();
  struct event *e = bpf_map_lookup_elem(&inflight, &id);

  if (!e)
    return 0;

  e->ret = ret;
  if (bpf_ringbuf_output(&events, e, sizeof(*e), 0))
    count_drop();

  bpf_map_delete_elem(&inflight, &id);
  return 0;
}

/* Fill socket type/protocol by resolving fd -> struct file -> struct socket. */
static __always_inline void get_socket_metadata(struct task_struct *task,
                                                int fd, struct event *e) {
  struct file **fd_array;
  struct file *file = NULL;
  struct socket *sock;
  struct sock *sk;

  if (fd < 0 || (__u32)fd >= BPF_CORE_READ(task, files, fdt, max_fds))
    return;

  fd_array = BPF_CORE_READ(task, files, fdt, fd);
  if (!fd_array)
    return;

  bpf_probe_read_kernel(&file, sizeof(file), &fd_array[fd]);
  if (!file)
    return;

  sock = BPF_CORE_READ(file, private_data);
  if (!sock)
    return;

  e->socket_type = BPF_CORE_READ(sock, type);

  sk = BPF_CORE_READ(sock, sk);
  if (!sk)
    return;

  e->protocol = BPF_CORE_READ(sk, sk_protocol);
}

static __always_inline void populate_event_generic(struct task_struct *task,
                                                   struct event *e) {
  __u64 pid_tgid = bpf_get_current_pid_tgid();
  e->timestamp_ns = bpf_ktime_get_ns();
  e->pid = pid_tgid >> 32;
  e->tid = (__u32)pid_tgid;
  e->ppid = BPF_CORE_READ(task, real_parent, tgid);
  e->uid = (__u32)bpf_get_current_uid_gid();
  bpf_get_current_comm(e->comm, sizeof(e->comm));
}

SEC("tp/sched/sched_process_exec")
int handle_exec(struct trace_event_raw_sched_process_exec *ctx) {
  struct event *e;
  struct task_struct *task;

  if (is_collector())
    return 0;

  task = (struct task_struct *)bpf_get_current_task();

  e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
  if (!e) {
    count_drop();
    return 0;
  }

  __builtin_memset(e, 0, sizeof(*e));

  populate_event_generic(task, e);
  e->type = EVT_PROCESS_EXEC;

  bpf_probe_read_kernel_str(e->path, sizeof(e->path),
                            (void *)ctx + (ctx->__data_loc_filename & 0xffff));

  bpf_ringbuf_submit(e, 0);
  return 0;
}

SEC("tp/sched/sched_process_fork")
int handle_fork(struct trace_event_raw_sched_process_fork *ctx) {
  struct event *e;
  struct task_struct *task;

  if (is_collector())
    return 0;

  task = (struct task_struct *)bpf_get_current_task();

  e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
  if (!e) {
    count_drop();
    return 0;
  }

  __builtin_memset(e, 0, sizeof(*e));

  populate_event_generic(task, e);
  e->type = EVT_PROCESS_FORK;
  e->child_pid = ctx->child_pid;

  bpf_ringbuf_submit(e, 0);
  return 0;
}

SEC("tp/syscalls/sys_enter_openat")
int handle_file_openat(struct trace_event_raw_sys_enter *ctx) {
  struct event *e;
  struct task_struct *task;

  if (is_collector())
    return 0;

  task = (struct task_struct *)bpf_get_current_task();

  e = begin_event();
  if (!e)
    return 0;

  populate_event_generic(task, e);
  e->type = EVT_FILE_OPEN;
  e->dfd = (__s32)ctx->args[0];
  e->flags = (__u32)ctx->args[2];
  e->mode = (__u32)ctx->args[3];

  bpf_probe_read_user_str(e->path, sizeof(e->path), (const char *)ctx->args[1]);

  return 0;
}

SEC("tp/syscalls/sys_exit_openat")
int handle_file_openat_exit(struct trace_event_raw_sys_exit *ctx) {
  return finish_event(ctx->ret);
}

SEC("tp/syscalls/sys_enter_connect")
int handle_connect(struct trace_event_raw_sys_enter *ctx) {
  struct event *e;
  struct sockaddr *addr;
  struct task_struct *task;

  if (is_collector())
    return 0;

  e = begin_event();
  if (!e)
    return 0;

  task = (struct task_struct *)bpf_get_current_task();

  populate_event_generic(task, e);
  e->type = EVT_NET_CONNECT;
  e->addrlen = (__u32)ctx->args[2];

  get_socket_metadata(task, (__s32)ctx->args[0], e);

  addr = (struct sockaddr *)ctx->args[1];

  if (bpf_probe_read_user(&e->family, sizeof(e->family), &addr->sa_family) ==
      0) {

    if (e->family == AF_INET) {
      struct sockaddr_in sa = {};

      if (bpf_probe_read_user(&sa, sizeof(sa), addr) == 0) {
        __builtin_memcpy(e->addr, &sa.sin_addr, 4);
        e->port = bpf_ntohs(sa.sin_port);
      }

    } else if (e->family == AF_INET6) {
      struct sockaddr_in6 sa6 = {};

      if (bpf_probe_read_user(&sa6, sizeof(sa6), addr) == 0) {
        __builtin_memcpy(e->addr, &sa6.sin6_addr, 16);
        e->port = bpf_ntohs(sa6.sin6_port);
      }
    }
  }

  return 0;
}
/* again im using exit hook to save the ret so i can know the return value and
 * append errors in json */
SEC("tp/syscalls/sys_exit_connect")
int handle_connect_exit(struct trace_event_raw_sys_exit *ctx) {
  return finish_event(ctx->ret);
}

#define AT_FDCWD_ (-100)
#define MAY_WRITE 2

/* shared enter handler for path-based file syscalls. */
static __always_inline int file_op(__u32 type, __s32 dfd, const char *p1,
                                   const char *p2, __u32 flags, __u32 mode) {
  struct event *e;

  if (is_collector())
    return 0;

  e = begin_event();
  if (!e)
    return 0;

  populate_event_generic((struct task_struct *)bpf_get_current_task(), e);
  e->type = type;
  e->dfd = dfd;
  e->flags = flags;
  e->mode = mode;

  bpf_probe_read_user_str(e->path, sizeof(e->path), p1);
  if (p2)
    bpf_probe_read_user_str(e->path2, sizeof(e->path2), p2);
  return 0;
}

#define EXIT_HANDLER(name)                                                     \
  SEC("tp/syscalls/sys_exit_" #name)                                           \
  int exit_##name(struct trace_event_raw_sys_exit *ctx) {                      \
    return finish_event(ctx->ret);                                             \
  }
SEC("tp/syscalls/sys_enter_unlinkat")
int enter_unlinkat(struct trace_event_raw_sys_enter *ctx) {
  return file_op(EVT_FILE_DELETE, ctx->args[0], (void *)ctx->args[1], NULL,
                 ctx->args[2], 0);
}
EXIT_HANDLER(unlinkat)

SEC("tp/syscalls/sys_enter_unlink")
int enter_unlink(struct trace_event_raw_sys_enter *ctx) {
  return file_op(EVT_FILE_DELETE, AT_FDCWD_, (void *)ctx->args[0], NULL, 0, 0);
}
EXIT_HANDLER(unlink)

SEC("tp/syscalls/sys_enter_renameat2")
int enter_renameat2(struct trace_event_raw_sys_enter *ctx) {
  return file_op(EVT_FILE_RENAME, ctx->args[0], (void *)ctx->args[1],
                 (void *)ctx->args[3], ctx->args[4], 0);
}
EXIT_HANDLER(renameat2)

SEC("tp/syscalls/sys_enter_renameat")
int enter_renameat(struct trace_event_raw_sys_enter *ctx) {
  return file_op(EVT_FILE_RENAME, ctx->args[0], (void *)ctx->args[1],
                 (void *)ctx->args[3], 0, 0);
}
EXIT_HANDLER(renameat)

SEC("tp/syscalls/sys_enter_rename")
int enter_rename(struct trace_event_raw_sys_enter *ctx) {
  return file_op(EVT_FILE_RENAME, AT_FDCWD_, (void *)ctx->args[0],
                 (void *)ctx->args[1], 0, 0);
}
EXIT_HANDLER(rename)

SEC("tp/syscalls/sys_enter_fchmodat")
int enter_fchmodat(struct trace_event_raw_sys_enter *ctx) {
  return file_op(EVT_FILE_CHMOD, ctx->args[0], (void *)ctx->args[1], NULL, 0,
                 ctx->args[2]);
}
EXIT_HANDLER(fchmodat)

SEC("tp/syscalls/sys_enter_chmod")
int enter_chmod(struct trace_event_raw_sys_enter *ctx) {
  return file_op(EVT_FILE_CHMOD, AT_FDCWD_, (void *)ctx->args[0], NULL, 0,
                 ctx->args[1]);
}
EXIT_HANDLER(chmod)

SEC("tp/syscalls/sys_enter_mkdirat")
int enter_mkdirat(struct trace_event_raw_sys_enter *ctx) {
  return file_op(EVT_FILE_MKDIR, ctx->args[0], (void *)ctx->args[1], NULL, 0,
                 ctx->args[2]);
}
EXIT_HANDLER(mkdirat)

SEC("tp/syscalls/sys_enter_mkdir")
int enter_mkdir(struct trace_event_raw_sys_enter *ctx) {
  return file_op(EVT_FILE_MKDIR, AT_FDCWD_, (void *)ctx->args[0], NULL, 0,
                 ctx->args[1]);
}
EXIT_HANDLER(mkdir)

/* One FILE_WRITE per open file remember which struct file we already saw */
struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, 16384);
  __type(key, __u64);
  __type(value, __u8);
} written SEC(".maps");

SEC("fentry/security_file_permission")
int BPF_PROG(handle_write, struct file *file, int mask) {
  struct event *e;
  __u64 key = (__u64)file;
  __u8 one = 1;

  if (!(mask & MAY_WRITE) || is_collector())
    return 0;

  if (bpf_map_lookup_elem(&written, &key))
    return 0;
  bpf_map_update_elem(&written, &key, &one, BPF_ANY);

  e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
  if (!e) {
    count_drop();
    return 0;
  }

  __builtin_memset(e, 0, sizeof(*e));
  populate_event_generic((struct task_struct *)bpf_get_current_task(), e);
  e->type = EVT_FILE_WRITE;
  e->dfd = AT_FDCWD_;
  bpf_d_path(&file->f_path, e->path, sizeof(e->path));

  bpf_ringbuf_submit(e, 0);
  return 0;
}
