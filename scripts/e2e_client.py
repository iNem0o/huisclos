#!/usr/bin/env python3
"""Keep test-only tmpfs evidence available until Docker exec reads it out.

The container remains unprivileged with a read-only root filesystem. Its smoke
exit code is handed off atomically; staying alive never means the tests passed.
The orchestrator always removes this uniquely named container afterwards.
"""
from __future__ import annotations

from pathlib import Path
import signal
import subprocess
import sys


def main() -> int:
    child = subprocess.Popen([sys.executable, "-I", "/smoke.py", *sys.argv[1:]])

    def stop(signum: int, _frame: object) -> None:
        if child.poll() is None:
            child.terminate()
        raise SystemExit(128 + signum)

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    status = child.wait()
    pending = Path("/tmp/client-exit-code.tmp")
    pending.write_text(str(status) + "\n", encoding="ascii")
    pending.replace("/tmp/client-exit-code")
    while True:
        signal.pause()


if __name__ == "__main__":
    raise SystemExit(main())
