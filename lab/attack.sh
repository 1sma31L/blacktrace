#!/bin/bash
# Harmless local attack simulation: dropper, secret read, port scan, cleanup.
# Everything stays on this machine (files in /tmp, connects to 127.0.0.1).
D=/tmp/bt_demo
P=$D/payload.sh

mkdir -p "$D"

# 1. Drop a script into a temp dir (FILE_OPEN with write intent)
printf '#!/bin/sh\ncat /etc/shadow 2>/dev/null\nsleep 1\n' > "$P"

# 2. Make it executable (FILE_CHMOD), then run it (PROCESS_EXEC from /tmp)
chmod +x "$P"
"$P"

# 3. Scan 26 localhost ports from ONE process (no subshells, so one pid)
for p in $(seq 8000 8025); do
  { : > /dev/tcp/127.0.0.1/$p; } 2>/dev/null
done

# 4. Clean up like an attacker would (FILE_DELETE of a file that was executed)
unlink "$P"
rmdir "$D"