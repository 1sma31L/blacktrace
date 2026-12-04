#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <uuid/uuid.h>
#include "../include/events.h"

#define MAX_PROGRAMS 32
#define OUTPUT_PATH "evidence/events.jsonl"

static volatile bool exiting = false;
static FILE *output_file = NULL;
static int64_t clock_offset_ns; /* CLOCK_REALTIME - CLOCK_MONOTONIC */

static void write_open_flags(FILE *file, uint32_t flags) {
  bool first = true;

#define ADD_FLAG(flag)                                                         \
  do {                                                                         \
    if ((flags & (flag)) == (flag)) {                                          \
      fprintf(file, "%s%s", first ? "" : "|", #flag);                          \
      first = false;                                                           \
    }                                                                          \
  } while (0)
  switch (flags & O_ACCMODE) {
  case O_RDONLY:
    ADD_FLAG(O_RDONLY);
    break;
  case O_WRONLY:
    ADD_FLAG(O_WRONLY);
    break;
  case O_RDWR:
    ADD_FLAG(O_RDWR);
    break;
  }

  ADD_FLAG(O_CREAT);
  ADD_FLAG(O_EXCL);
  ADD_FLAG(O_NOCTTY);
  ADD_FLAG(O_TRUNC);
  ADD_FLAG(O_APPEND);
  ADD_FLAG(O_NONBLOCK);
  /* O_SYNC includes the O_DSYNC bit so we only report one of them... */
  if ((flags & O_SYNC) == O_SYNC)
    ADD_FLAG(O_SYNC);
  else
    ADD_FLAG(O_DSYNC);
  ADD_FLAG(O_ASYNC);
  ADD_FLAG(O_DIRECTORY);
  ADD_FLAG(O_NOFOLLOW);
  ADD_FLAG(O_CLOEXEC);

#undef ADD_FLAG
}

/* compute the monotonic realtime offset once so timestamps are stable making it
 * rasy for the analyzer to get the correct timesatmps */
static void init_clock_offset(void) {
  struct timespec mono, real;

  clock_gettime(CLOCK_MONOTONIC, &mono);
  clock_gettime(CLOCK_REALTIME, &real);

  clock_offset_ns =
      ((int64_t)real.tv_sec - (int64_t)mono.tv_sec) * 1000000000LL +
      real.tv_nsec - mono.tv_nsec;
}

/* convert kernel monotonic timestamp to UTC. */
static void format_timestamp(uint64_t timestamp_ns, char *buffer,
                             size_t buffer_size) {
  int64_t event_ns = (int64_t)timestamp_ns + clock_offset_ns;

  time_t seconds = event_ns / 1000000000LL;
  long nanoseconds = event_ns % 1000000000LL;

  if (nanoseconds < 0) {
    seconds--;
    nanoseconds += 1000000000L;
  }

  struct tm tm;
  gmtime_r(&seconds, &tm);
  char date[32];

  strftime(date, sizeof(date), "%Y-%m-%dT%H:%M:%S", &tm);

  snprintf(buffer, buffer_size, "%s.%09ldZ", date, nanoseconds);
}

static const char *event_type_to_string(enum event_type type) {
  switch (type) {
  case EVT_PROCESS_FORK:
    return "PROCESS_FORK";
  case EVT_PROCESS_EXEC:
    return "PROCESS_EXEC";
  case EVT_FILE_OPEN:
    return "FILE_OPEN";
  case EVT_NET_CONNECT:
    return "NET_CONNECT";
  case EVT_FILE_DELETE:
    return "FILE_DELETE";
  case EVT_FILE_RENAME:
    return "FILE_RENAME";
  case EVT_FILE_CHMOD:
    return "FILE_CHMOD";
  case EVT_FILE_MKDIR:
    return "FILE_MKDIR";
  case EVT_FILE_WRITE:
    return "FILE_WRITE";
  default:
    return "UNKNOWN";
  }
}

static const char *socket_type_to_string(uint32_t type) {
  switch (type) {
  case SOCK_STREAM:
    return "STREAM";
  case SOCK_DGRAM:
    return "DGRAM";
  case SOCK_RAW:
    return "RAW";
  default:
    return "UNKNOWN";
  }
}

/* convert IP protocol to readable name 0 means not resolved */
static const char *protocol_to_string(uint32_t protocol) {
  switch (protocol) {
  case IPPROTO_ICMP:
    return "ICMP";
  case IPPROTO_TCP:
    return "TCP";
  case IPPROTO_UDP:
    return "UDP";
  case IPPROTO_ICMPV6:
    return "ICMPV6";
  default:
    return "UNKNOWN";
  }
}

static const char *errno_name(int err) {
  switch (err) {
  case EPERM:
    return "EPERM";
  case ENOENT:
    return "ENOENT";
  case EINTR:
    return "EINTR";
  case EIO:
    return "EIO";
  case EACCES:
    return "EACCES";
  case EEXIST:
    return "EEXIST";
  case ENOTDIR:
    return "ENOTDIR";
  case EISDIR:
    return "EISDIR";
  case EINVAL:
    return "EINVAL";
  case EMFILE:
    return "EMFILE";
  case ELOOP:
    return "ELOOP";
  case EAGAIN:
    return "EAGAIN";
  case EINPROGRESS:
    return "EINPROGRESS";
  case ECONNREFUSED:
    return "ECONNREFUSED";
  case ETIMEDOUT:
    return "ETIMEDOUT";
  case ENETUNREACH:
    return "ENETUNREACH";
  case EHOSTUNREACH:
    return "EHOSTUNREACH";
  default:
    return NULL;
  }
}

/*  HELP :'( */
static size_t utf8_len(const unsigned char *s, size_t max) {
  unsigned char c = s[0];
  size_t n;

  if (c >= 0xC2 && c <= 0xDF)
    n = 2;
  else if (c >= 0xE0 && c <= 0xEF)
    n = 3;
  else if (c >= 0xF0 && c <= 0xF4)
    n = 4;
  else
    return 0;

  if (n > max)
    return 0;

  for (size_t i = 1; i < n; i++)
    if ((s[i] & 0xC0) != 0x80)
      return 0;

  /* reject overlong forms */
  if ((c == 0xE0 && s[1] < 0xA0) || (c == 0xED && s[1] >= 0xA0) ||
      (c == 0xF0 && s[1] < 0x90) || (c == 0xF4 && s[1] >= 0x90))
    return 0;

  return n;
}

/* write a json string invalid utf8 bytes become U+FFFD so the line parses */
static void write_json_string(FILE *file, const char *value,
                              size_t max_length) {
  fputc('"', file);

  for (size_t i = 0; i < max_length && value[i] != '\0';) {
    unsigned char c = (unsigned char)value[i];

    if (c >= 0x80) {
      size_t n = utf8_len((const unsigned char *)value + i, max_length - i);

      if (n == 0) {
        fputs("\\ufffd", file);
        i++;
      } else {
        fwrite(value + i, 1, n, file);
        i += n;
      }
      continue;
    }

    switch (c) {
    case '"':
      fputs("\\\"", file);
      break;
    case '\\':
      fputs("\\\\", file);
      break;
    case '\b':
      fputs("\\b", file);
      break;
    case '\f':
      fputs("\\f", file);
      break;
    case '\n':
      fputs("\\n", file);
      break;
    case '\r':
      fputs("\\r", file);
      break;
    case '\t':
      fputs("\\t", file);
      break;
    default:
      if (c < 0x20)
        fprintf(file, "\\u%04x", c);
      else
        fputc(c, file);
    }
    i++;
  }

  fputc('"', file);
}

/* every event ends with the same four result fields */
static void write_result(FILE *file, int64_t ret) {
  bool ok = ret >= 0 || ret == -EINPROGRESS;

  fprintf(file, ",\"ret\":%" PRId64 ",\"success\":%s", ret,
          ok ? "true" : "false");

  if (ret >= 0) {
    fputs(",\"error\":null,\"error_msg\":null", file);
    return;
  }

  const char *name = errno_name((int)-ret);
  const char *msg = strerror((int)-ret);
  char buf[16];

  if (!name) {
    snprintf(buf, sizeof(buf), "E%d", (int)-ret);
    name = buf;
  }

  fprintf(file, ",\"error\":\"%s\",\"error_msg\":", name);
  write_json_string(file, msg, strlen(msg));
}

/* "dir" is the directory a relative path was resolved against else its null */
static void write_dir(FILE *file, const struct event *e) {
  char link[64], dir[MAX_PATH_LEN];
  ssize_t n;

  if (e->path[0] == '/')
    goto none;

  if (e->dfd == AT_FDCWD)
    snprintf(link, sizeof(link), "/proc/%u/cwd", e->pid);
  else
    snprintf(link, sizeof(link), "/proc/%u/fd/%d", e->pid, e->dfd);

  n = readlink(link, dir, sizeof(dir) - 1);
  if (n > 0) {
    fputs(",\"dir\":", file);
    write_json_string(file, dir, (size_t)n);
    return;
  }

none:
  fputs(",\"dir\":null", file);
}

/* handle termination signals */
static void handle_sig(int sig) {
  (void)sig;
  exiting = true;
}

/* write one event as one jsonl record */
static int on_event(void *ctx, void *data, size_t data_sz) {
  (void)ctx;

  if (data_sz < sizeof(struct event))
    return 0;

  if (!output_file)
    return -EIO;

  const struct event *e = data;

  char timestamp[64];
  uuid_t binuuid;
  char uuid_str[37];

  format_timestamp(e->timestamp_ns, timestamp, sizeof(timestamp));

  uuid_generate_random(binuuid);
  uuid_unparse_lower(binuuid, uuid_str);

  /* common envelope */
  fprintf(output_file,
          "{"
          "\"uuid\":\"%s\","
          "\"timestamp\":\"%s\","
          "\"type\":\"%s\","
          "\"pid\":%u,"
          "\"ppid\":%u,"
          "\"tid\":%u,"
          "\"uid\":%u,"
          "\"comm\":",
          uuid_str, timestamp, event_type_to_string(e->type), e->pid, e->ppid,
          e->tid, e->uid);

  write_json_string(output_file, e->comm, sizeof(e->comm));

  /* type-specific fields */
  switch (e->type) {

  case EVT_PROCESS_FORK:
    fprintf(output_file, ",\"child_pid\":%u", e->child_pid);
    break;

  case EVT_PROCESS_EXEC:
    fputs(",\"exe\":", output_file);
    write_json_string(output_file, e->path, sizeof(e->path));
    break;

  case EVT_FILE_OPEN:
  case EVT_FILE_DELETE:
  case EVT_FILE_RENAME:
  case EVT_FILE_CHMOD:
  case EVT_FILE_MKDIR:
  case EVT_FILE_WRITE:
    fputs(",\"path\":", output_file);
    write_json_string(output_file, e->path, sizeof(e->path));
    write_dir(output_file, e);

    fputs(",\"path2\":", output_file);
    if (e->type == EVT_FILE_RENAME)
      write_json_string(output_file, e->path2, sizeof(e->path2));
    else
      fputs("null", output_file);

    fprintf(output_file, ",\"dfd\":%d,\"flags\":", e->dfd);
    if (e->type == EVT_FILE_OPEN) {
      fputc('"', output_file);
      write_open_flags(output_file, e->flags);
      fputc('"', output_file);
    } else {
      fputs("null", output_file);
    }

    if (e->type == EVT_FILE_OPEN || e->type == EVT_FILE_CHMOD ||
        e->type == EVT_FILE_MKDIR)
      fprintf(output_file, ",\"mode\":\"%o\"", e->mode);
    else
      fputs(",\"mode\":null", output_file);
    break;

  case EVT_NET_CONNECT: {
    const char *family = "UNKNOWN";
    char ip[INET6_ADDRSTRLEN] = "";

    if (e->family == AF_INET) {
      family = "IPv4";
      inet_ntop(AF_INET, e->addr, ip, sizeof(ip));
    } else if (e->family == AF_INET6) {
      family = "IPv6";
      inet_ntop(AF_INET6, e->addr, ip, sizeof(ip));
    } else if (e->family == AF_UNIX) {
      family = "UNIX";
    } else if (e->family == AF_UNSPEC) {
      family = "UNSPEC";
    }

    fprintf(output_file,
            ",\"family\":\"%s\",\"socket_type\":\"%s\",\"protocol\":\"%s\"",
            family, socket_type_to_string(e->socket_type),
            protocol_to_string(e->protocol));

    if (ip[0])
      fprintf(output_file, ",\"dst_ip\":\"%s\"", ip);
    else
      fputs(",\"dst_ip\":null", output_file);

    if (ip[0] && (e->protocol == IPPROTO_TCP || e->protocol == IPPROTO_UDP))
      fprintf(output_file, ",\"dst_port\":%u", e->port);
    else
      fputs(",\"dst_port\":null", output_file);
    break;
  }

  default:
    break;
  }

  /* common tail for every event. */
  write_result(output_file, e->ret);
  fputs("}\n", output_file);

  /* make the event available to readers immediately */
  if (fflush(output_file) != 0)
    return -EIO;

  return 0;
}

int main(void) {
  struct bpf_object *obj = NULL;
  struct bpf_program *prog = NULL;
  struct bpf_link *links[MAX_PROGRAMS] = {};
  struct bpf_map *map = NULL;
  struct ring_buffer *rb = NULL;

  size_t link_count = 0;
  int err = 0;

  init_clock_offset();

  /* create evidence directory if it does not exist */
  if (mkdir("evidence", 0755) != 0 && errno != EEXIST) {
    perror("Failed to create evidence directory");
    return 1;
  }

  /* open JSONL output file in append mode */
  output_file = fopen(OUTPUT_PATH, "a");
  if (!output_file) {
    perror("Failed to open JSONL output");
    return 1;
  }

  /* line buffer output */
  setvbuf(output_file, NULL, _IOLBF, 0);

  signal(SIGINT, handle_sig);
  signal(SIGTERM, handle_sig);

  /* open compiled BPF object .o */
  obj = bpf_object__open_file("bpf/monitor.bpf.o", NULL);
  if (!obj) {
    fprintf(stderr, "Failed to open BPF object\n");
    err = 1;
    goto cleanup;
  }

  /* load bpf programs in the kernel */
  err = bpf_object__load(obj);
  if (err) {
    fprintf(stderr, "Failed to load BPF object: %d\n", err);
    goto cleanup;
  }

  /* tell the BPF side our pid so it ignores our own activity */
  {
    uint32_t key = 0;
    uint32_t pid = (uint32_t)getpid();
    int cfg_fd = bpf_object__find_map_fd_by_name(obj, "config_map");

    if (cfg_fd < 0 || bpf_map_update_elem(cfg_fd, &key, &pid, BPF_ANY) != 0) {
      fprintf(stderr, "Failed to set collector PID in config_map\n");
      err = 1;
      goto cleanup;
    }
  }

  /* attach all BPF programs */
  bpf_object__for_each_program(prog, obj) {
    if (link_count >= MAX_PROGRAMS) {
      fprintf(stderr, "Maximum number of programs reached\n");
      err = 1;
      goto cleanup;
    }

    struct bpf_link *link = bpf_program__attach(prog);

    if (!link) {
      fprintf(stderr, "Failed to attach program: %s\n",
              bpf_program__name(prog));
      err = 1;
      goto cleanup;
    }

    links[link_count++] = link;
  }

  /* find ring buffer map */
  map = bpf_object__find_map_by_name(obj, "events");
  if (!map) {
    fprintf(stderr, "Could not find map 'events'\n");
    err = 1;
    goto cleanup;
  }

  /* create ring buffer reader */
  rb = ring_buffer__new(bpf_map__fd(map), on_event, NULL, NULL);
  if (!rb) {
    fprintf(stderr, "Failed to create ring buffer reader\n");
    err = 1;
    goto cleanup;
  }

  fprintf(stderr, "BLACKTRACE collector started. Writing to %s\n", OUTPUT_PATH);

  /* poll events until termination */
  while (!exiting) {
    err = ring_buffer__poll(rb, 100);

    if (err == -EINTR) {
      err = 0;
      break;
    }

    if (err < 0) {
      fprintf(stderr, "Ring buffer polling failed: %d\n", err);
      break;
    }

    err = 0;
  }

  fprintf(stderr, "Stopping collector...\n");

  /* drain whatever is still queued then report kernel-side drops */
  ring_buffer__consume(rb);

  {
    uint32_t key = 0;
    uint64_t dropped = 0;
    int drops_fd = bpf_object__find_map_fd_by_name(obj, "drops");

    if (drops_fd >= 0 && bpf_map_lookup_elem(drops_fd, &key, &dropped) == 0 &&
        dropped)
      fprintf(stderr, "WARNING: %" PRIu64 " events were dropped\n", dropped);
  }

cleanup:
  ring_buffer__free(rb);

  for (size_t i = 0; i < link_count; i++)
    bpf_link__destroy(links[i]);

  bpf_object__close(obj);

  if (output_file) {
    fclose(output_file);
    output_file = NULL;
  }

  return err != 0 ? 1 : 0;
}
