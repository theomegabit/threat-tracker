#!/usr/bin/env python3
"""Host exposure checks for security-check (design §3 port map).

  exposure_scan.py published HOST-PORT CONTAINER-ID...
      Every published port of the given containers must be exactly one binding:
      container port 8443/tcp on 127.0.0.1:HOST-PORT, on a container of service web.
  exposure_scan.py scan HOST-PORT [EXTRA-PORT...]
      A TCP connect scan. On every non-loopback IPv4 address of this host, HOST-PORT
      and each EXTRA-PORT must be closed; on 127.0.0.1, HOST-PORT must be open and
      each EXTRA-PORT closed.

Prints one summary line (never a secret), exits 0 when the check holds, 1 when it
does not, 2 when it could not be run.
"""
import json
import re
import socket
import subprocess
import sys


def published(host_port, ids):
    bindings = []
    for item in json.loads(subprocess.check_output(["docker", "inspect"] + ids)):
        service = item.get("Config", {}).get("Labels", {}).get("com.docker.compose.service", "?")
        for port, hosts in (item["NetworkSettings"].get("Ports") or {}).items():
            for h in hosts or []:
                bindings.append((service, port, h.get("HostIp", ""), h.get("HostPort", "")))
    ok = bindings and all(b[0] == "web" and b[1] == "8443/tcp" and b[2] == "127.0.0.1" and b[3] == host_port for b in bindings) and len(bindings) == 1
    # No other form of the same binding (for example the IPv6 wildcard) may exist.
    print("published bindings: " + ", ".join("%s %s -> %s:%s" % b for b in bindings) if bindings else "published bindings: none")
    return 0 if ok else 1


def host_addresses():
    out = ""
    for cmd in (["ip", "-o", "-4", "addr", "show"], ["ifconfig"]):
        try:
            out = subprocess.check_output(cmd, stderr=subprocess.DEVNULL).decode()
            break
        except (OSError, subprocess.CalledProcessError):
            continue
    addrs = set(re.findall(r"inet (\d+\.\d+\.\d+\.\d+)", out))
    return sorted(a for a in addrs if not a.startswith("127."))


def is_open(addr, port):
    s = socket.socket()
    s.settimeout(2)
    try:
        s.connect((addr, int(port)))
        return True
    except OSError:
        return False
    finally:
        s.close()


def scan(host_port, extra):
    addrs = host_addresses()
    if not addrs:
        print("no non-loopback IPv4 address found on this host; nothing to scan")
        return 2
    open_ones = []
    for a in addrs:
        for p in [host_port] + extra:
            if is_open(a, p):
                open_ones.append("%s:%s" % (a, p))
    loop_ok = is_open("127.0.0.1", host_port)
    loop_open_extra = [p for p in extra if is_open("127.0.0.1", p)]
    print("scanned %d non-loopback address(es) x %d port(s); open off-loopback: %s; 127.0.0.1:%s open: %s; other loopback ports open: %s"
          % (len(addrs), 1 + len(extra), ", ".join(open_ones) or "none", host_port, loop_ok, ", ".join(loop_open_extra) or "none"))
    return 0 if not open_ones and loop_ok and not loop_open_extra else 1


if __name__ == "__main__":
    if len(sys.argv) >= 4 and sys.argv[1] == "published":
        sys.exit(published(sys.argv[2], sys.argv[3:]))
    if len(sys.argv) >= 3 and sys.argv[1] == "scan":
        sys.exit(scan(sys.argv[2], sys.argv[3:]))
    print("usage: exposure_scan.py published|scan ...", file=sys.stderr)
    sys.exit(2)
