# eBPF kernel level loging with forensic capabilities

basically a Linux forensic tool in two parts: an eBPF sensor that records what processes do on a machine (programs started, files touched, network connections), and a Python analyzer that reads that record, flags suspicious behavior and writes a report.

It was written for a 24-hour hackathon, so it is small and covers a few things well rather than everything badly. Developed and tested on Arch Linux only.

## How it works

```
kernel tracepoints / fentry
        |
  bpf/monitor.bpf.c   -- eBPF programs, events go into a ring buffer
        |
  src/collector.c     -- userspace reader, writes one JSON object per line
        |
  evidence/events.jsonl
        |
  analyzer/           -- Python: load, process tree, detection rules
        |
  reports/report.md
```

For syscalls that can fail (`openat`, `connect`, `unlink`, ...), the sensor saves the arguments at syscall entry, waits for the return, and emits a single event with both the arguments and the result. A failed `openat` on `/etc/shadow` therefore shows up as one record with `success: false` and `error: "EACCES"`.

## What it records

| Event          | Source                            | Notes                                              |
| -------------- | --------------------------------- | -------------------------------------------------- |
| `PROCESS_EXEC` | `sched_process_exec`              | `exe` is the path passed to `execve`               |
| `PROCESS_FORK` | `sched_process_fork`              | includes thread creation                           |
| `FILE_OPEN`    | `openat`                          | path, flags, mode, result                          |
| `FILE_DELETE`  | `unlink`, `unlinkat`              |                                                    |
| `FILE_RENAME`  | `rename`, `renameat`, `renameat2` | `path2` is the destination                         |
| `FILE_CHMOD`   | `chmod`, `fchmodat`               |                                                    |
| `FILE_MKDIR`   | `mkdir`, `mkdirat`                |                                                    |
| `FILE_WRITE`   | `fentry/security_file_permission` | first write per open file, not every write         |
| `NET_CONNECT`  | `connect`                         | family, socket type, protocol, destination, result |

Every line has the same envelope: `uuid`, `timestamp` (UTC, nanoseconds), `type`, `pid`, `ppid`, `tid`, `uid`, `comm`, followed by type-specific fields, followed by `ret`, `success`, `error`, `error_msg`.

```json
{
	"uuid": "...",
	"timestamp": "2026-12-04T10:07:36.680163746Z",
	"type": "NET_CONNECT",
	"pid": 5023,
	"ppid": 3658,
	"tid": 5023,
	"uid": 1000,
	"comm": "ping",
	"family": "IPv6",
	"socket_type": "DGRAM",
	"protocol": "UDP",
	"dst_ip": "2a00:1450:4006:816::200e",
	"dst_port": 0,
	"ret": -101,
	"success": false,
	"error": "ENETUNREACH",
	"error_msg": "Network is unreachable"
}
```

Exec and fork events happen only after the kernel has already succeeded, so they always carry `ret: 0` and `success: true`.

## What the analyzer detects

| Rule             | Fires when                                                                                                   |
| ---------------- | ------------------------------------------------------------------------------------------------------------ |
| `exec_from_tmp`  | a program runs from `/tmp`, `/dev/shm` or `/var/tmp`                                                         |
| `dropper`        | a file gets an executable bit and is run within 60 s                                                         |
| `anti_forensics` | a file that was executed is deleted, or `/var/log/*` or `.bash_history` is deleted                           |
| `sensitive_read` | `/etc/shadow`, `/etc/gshadow`, `/etc/sudoers` or anything under `.ssh/` is opened (failed attempts included) |
| `port_scan`      | one process contacts 20 or more distinct IP/port pairs                                                       |

Each finding in the report comes with the process lineage (who started whom) and the events from that process family within 30 seconds. The report header has the SHA-256 of the log file so you can show it was not modified after analysis.

## Requirements

- Linux with BTF (`/sys/kernel/btf/vmlinux` must exist) and kernel 5.10 or newer (`fentry` and `bpf_d_path`)
- `clang`, `gcc`, `make`, `bpftool`, `libbpf`, `libuuid`
- Python 3.10+; `pytest` for the tests

On Arch:

```sh
sudo pacman -S clang gcc make bpf libbpf util-linux-libs python python-pytest
```

## Build

```sh
make          # generates bpf/vmlinux.h on first run, builds bpf/monitor.bpf.o and build/collector
make clean
```

## Usage

Run everything from the project root.

```sh
python blacktrace.py start --fresh   # build, delete the old log, run the collector (Ctrl-C to stop)
python blacktrace.py stats           # event counts by type and ok/fail, busiest processes
python blacktrace.py analyze         # run the rules, write reports/report.md (default command)
python blacktrace.py clear -y        # delete the log
python blacktrace.py --log other.jsonl analyze --report reports/other.md
```

The default log is `evidence/events.jsonl`. The collector appends to it, so use `--fresh` when you want a clean run. Wait for the collector to print its shutdown messages before analyzing: it drains the ring buffer on exit and warns if the kernel dropped events.

`analyze` exits with code 1 if any high-severity finding exists, so it can be used in scripts.

### Demo

`lab/attack.sh` simulates a small attack using only `/tmp` and localhost: it drops a script, makes it executable, runs it, reads `/etc/shadow`, scans 26 local ports and deletes the script, you can use your own attack.sh and simulate an attack and see if the tool detects it ?

```sh
python blacktrace.py start --fresh   # terminal 1
bash lab/attack.sh                   # terminal 2
# Ctrl-C terminal 1, then
python blacktrace.py analyze
```

On a normal desktop session without an attack, the report should have zero findings.

### Useful queries

```sh
jq -r .type evidence/events.jsonl | sort | uniq -c                          # events per type
jq -r 'select(.type=="FILE_OPEN") | .success' evidence/events.jsonl | sort | uniq -c
jq -c 'select(.error=="EACCES")' evidence/events.jsonl                      # denied accesses
```

## Project layout

```
bpf/        eBPF program (monitor.bpf.c), generated vmlinux.h
src/        collector.c
include/    events.h, shared struct between kernel and userspace
analyzer/   events.py (loader), process_tree.py, correlate.py (rules), timeline.py, report.py
lab/        attack.sh
tests/      pytest tests
evidence/   event logs
reports/    generated reports
blacktrace.py   command line entry point
```

## Limitations

**Sensor**

- No command-line arguments on exec, only the executable path. `curl -o /tmp/x http://...` and plain `curl` look the same.
- `openat2`, `sendto`, `sendmsg`, `accept`, `socket` and `rmdir` are not traced. ICMP (ping), unconnected UDP and inbound connections are invisible. The `ping`-looking entries in a log are libc route probes, not real ping traffic.
- `chmod` via `fchmodat2` (used by newer glibc) is only seen if that syscall is hooked.
- Legacy syscalls (`unlink`, `rename`, `mkdir`, `chmod`) exist only on x86_64. On arm64 their tracepoints are missing and the collector will fail to attach.
- Only the destination address is read from the `connect` call, from user memory at syscall entry. A malicious process could change it between the read and the kernel's use (TOCTOU). Failed connects show up, successful content does not.
- Paths are cut at 256 bytes with no marker. Relative paths are logged as given; the directory they resolve against (`dir`) is looked up in `/proc` after the fact, so it is missing for processes that already exited.
- `FILE_WRITE` fires once per open file, not per write, and has no return value.
- Fork events include thread creation, so `child_pid` is sometimes a thread ID.
- If a process dies in the middle of a syscall, that event is never emitted.
- Timestamps use a clock offset computed once at startup. Suspend or a large NTP jump during a run shifts them from true wall time; the order of events stays correct.
- Events are written when the syscall returns, so file order is not time order. The analyzer sorts by timestamp.
- The ring buffer is 8 MB. A burst bigger than that drops events; the collector prints the count on exit. (but dont worry a read from libbpf will free the memory)
- The log is not tamper-evident. Hash it yourself after stopping (`sha256sum evidence/events.jsonl`).
- The sensor ignores its own process, and nothing stops a root attacker from killing the collector or unloading the programs.

**Analyzer**

- Rules compare raw strings. `./x.sh` run from `/tmp` records the path as `./x.sh`, so `exec_from_tmp` misses it; deletes by relative name (`rm x`) miss `anti_forensics`.
- The port-scan threshold (20 distinct destinations) is a guess and may need tuning on your machine.
- PIDs are reused by the kernel. The process tree keys on PID alone, so on a long log a lineage can mix two different processes.
- The rules are simple and signature-like. They catch the demo and obvious cases; they are not a replacement for an EDR.
- A desktop produces a lot of noise (a few hundred events per second here). The analyzer reads everything and does not filter.

## WHATS NEXT ?

it was done in a very short amount of time so i will keep working on it more, focusing on the arm64, add more rule to avoid missing threats maybe add AI agents (cuz its the case for all IDSs nowadays), better `finidngs` representation maybe a TUI or a localhost web dashaboard.

## License

BLACKTRACE is licensed under the GNU General Public License v3.0 or later.
See the [LICENSE](LICENSE) file for details.
