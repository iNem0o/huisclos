#!/usr/bin/env python3
"""User-zone network probe, run in a container attached ONLY to the
edge network of the e2e stack. The gateway must be the only reachable
service: the upstream and any management listener must stay out of reach.
Prints one JSON report line; exit code 0 only when every probe passed.
"""
from __future__ import annotations

import json
import socket
import sys
import urllib.request


def reachable(host: str, port: int) -> bool:
    try:
        with socket.create_connection((host, port), timeout=3):
            return True
    except OSError:
        return False


def resolves(host: str) -> bool:
    try:
        socket.getaddrinfo(host, None)
        return True
    except OSError:
        return False


def main() -> int:
    checks = []

    def check(name: str, passed: bool) -> None:
        checks.append({"name": name, "status": "passed" if passed else "failed"})

    try:
        with urllib.request.urlopen("http://gateway:8080/healthz", timeout=5) as response:
            check("gateway-reachable-from-user-zone", response.status == 200)
    except OSError:
        check("gateway-reachable-from-user-zone", False)
    upstream_hidden = not resolves("upstream") or not any(reachable("upstream", port) for port in (8080, 8081))
    check("upstream-unreachable-from-user-zone", upstream_hidden)
    check("caddy-admin-api-closed", not reachable("gateway", 2019))
    check("no-other-gateway-listener", not any(reachable("gateway", port) for port in (80, 443, 2019, 8081, 9090)))
    status = "passed" if all(item["status"] == "passed" for item in checks) else "failed"
    print(json.dumps({"status": status, "checks": checks}, sort_keys=True))
    return 0 if status == "passed" else 1


if __name__ == "__main__":
    sys.exit(main())
