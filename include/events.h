#ifndef EVENTS_H
#define EVENTS_H

#ifndef __VMLINUX_H__
#include <linux/types.h>
#endif

#ifndef TASK_COMM_LEN
#define TASK_COMM_LEN 16
#endif
#define MAX_PATH_LEN 256

enum event_type {
  EVT_PROCESS_FORK = 1,
  EVT_PROCESS_EXEC = 2,
  EVT_FILE_OPEN = 3,
  EVT_NET_CONNECT = 4,
  EVT_FILE_DELETE = 5,
  EVT_FILE_RENAME = 6,
  EVT_FILE_CHMOD = 7,
  EVT_FILE_MKDIR = 8,
  EVT_FILE_WRITE = 9,
};

struct event {
  // general
  __u64 timestamp_ns;
  __u32 type;
  __u32 pid;
  __u32 child_pid;
  __u32 tid;
  __u32 ppid;
  __u32 uid;
  char comm[TASK_COMM_LEN];
  char path[MAX_PATH_LEN];
  char path2[MAX_PATH_LEN]; 
  // files
  __u32 flags;
  __s32 dfd;
  __u16 mode;
  // network
  __u32 addrlen;
  __u16 family;
  __u16 port;
  __u8 addr[16];
  __u32 socket_type;
  __u32 protocol;
  // result of the syscall (0 for exec/fork)
  __s64 ret;
};

#endif
