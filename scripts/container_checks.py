#!/usr/bin/env python3
"""Container hardening and topology checks shared by compose-e2e and security-check (design §3, §4.1).

Command line:
  container_checks.py [--project NAME --config DIR --certs DIR [--extra-network SERVICE:NET]...] CONTAINER-ID...
    prints one "PASS <service> <check>" or "FAIL <service> <check>" line per check and
    exits 1 when any check failed. Without --project only the hardening checks run;
    with it the topology is checked too: exactly the expected mounts (host directories
    and read/write mode), exactly the expected networks, and the restart policy.
Library use:  from container_checks import hardening_checks, topology_checks

Every check reads `docker inspect` output, never the compose file, so it proves what
Docker actually runs. Nothing here prints an environment variable or a mount path.
"""
import json
import os
import subprocess
import sys

def is_root(user):
    """True when the user component (before ":") is root: empty, "root" or any spelling of UID 0 ("0", "00", " 0")."""
    name = (user or "").split(":", 1)[0].strip()
    return name == "" or name == "root" or (name.isdigit() and int(name) == 0)


def inspect(container_id):
    return json.loads(subprocess.check_output(["docker", "inspect", container_id]))[0]


def service_of(item):
    return item.get("Config", {}).get("Labels", {}).get("com.docker.compose.service", item.get("Name", "?").lstrip("/"))


def hardening_checks(item):
    """Return [(label, ok)] for one `docker inspect` document."""
    hc = item["HostConfig"]
    user = item["Config"].get("User", "") or ""
    security_opt = hc.get("SecurityOpt") or []
    tmpfs = hc.get("Tmpfs") or {}
    mounts = item.get("Mounts", [])
    return [
        ("user non-root", not is_root(user)),
        ("read_only", hc.get("ReadonlyRootfs") is True),
        ("cap_drop ALL", "ALL" in (hc.get("CapDrop") or [])),
        ("cap_add empty", not (hc.get("CapAdd") or [])),
        ("no-new-privileges", "no-new-privileges:true" in security_opt or "no-new-privileges" in security_opt),
        ("not privileged", hc.get("Privileged") is False),
        ("default seccomp and apparmor", not any("unconfined" in o for o in security_opt)),
        ("no host network", hc.get("NetworkMode") != "host"),
        ("no host PID namespace", hc.get("PidMode") != "host"),
        ("no host IPC namespace", hc.get("IpcMode") != "host"),
        ("no host UTS namespace", hc.get("UTSMode") != "host"),
        ("no host devices", not (hc.get("Devices") or [])),
        ("no docker.sock", all("docker.sock" not in m.get("Source", "") + m.get("Destination", "") for m in mounts)),
        ("pids limit", (hc.get("PidsLimit") or 0) > 0),
        ("memory limit", (hc.get("Memory") or 0) > 0),
        ("cpus limit", (hc.get("NanoCpus") or 0) > 0),
        ("/tmp tmpfs noexec", "/tmp" in tmpfs and "noexec" in tmpfs["/tmp"]),
    ]


def expected_topology(config, certs):
    """Per service: (mounts {destination: (host directory or "volume", mode)}, networks, restart policy). Design §3, §4.1."""
    return {
        "web": ({"/config": (config, "rw"), "/certs": (certs, "ro"), "/run/secrets": ("volume", "rw")}, {"frontend", "backend"}, "unless-stopped"),
        "worker": ({"/config": (config, "ro"), "/run/secrets": ("volume", "rw")}, {"backend", "egress"}, "unless-stopped"),
        "egress-proxy": ({"/config": (config, "ro")}, {"egress", "internet"}, "unless-stopped"),
        "postgres": ({"/var/lib/postgresql/data": ("volume", "rw"), "/run/secrets": ("volume", "rw")}, {"backend"}, "unless-stopped"),
        "migrate": ({"/run/secrets": ("volume", "rw")}, {"backend"}, "no"),
    }


def topology_checks(item, project, config, certs, extra_networks=()):
    """Return [(label, ok)]: mounts exact, networks exact (plus any a suite adds for its fixtures), restart policy."""
    service = service_of(item)
    mounts_expected, networks_expected, restart_expected = expected_topology(config, certs)[service]
    by_dest = {m["Destination"]: m for m in item.get("Mounts", [])}
    exact = set(by_dest) == set(mounts_expected)
    for dest, (source, mode) in mounts_expected.items():
        mount = by_dest.get(dest)
        if not mount:
            exact = False
            continue
        if source == "volume":
            exact = exact and mount["Type"] == "volume"
        else:
            exact = exact and mount["Type"] == "bind" and os.path.realpath(mount["Source"]) == os.path.realpath(source)
        exact = exact and mount["RW"] == (mode == "rw")
    wanted = {project + "_" + n for n in networks_expected | set(extra_networks)}
    return [
        ("mounts exact", exact),
        ("networks exact", set(item["NetworkSettings"]["Networks"]) == wanted),
        ("restart policy", item["HostConfig"].get("RestartPolicy", {}).get("Name") == restart_expected),
    ]


def main(argv):
    project = config = certs = None
    extra = {}
    ids = []
    it = iter(argv)
    for a in it:
        if a == "--project":
            project = next(it)
        elif a == "--config":
            config = next(it)
        elif a == "--certs":
            certs = next(it)
        elif a == "--extra-network":
            service, _, net = next(it).partition(":")
            extra.setdefault(service, set()).add(net)
        else:
            ids.append(a)
    if not ids or (project and not (config and certs)):
        print("usage: container_checks.py [--project NAME --config DIR --certs DIR [--extra-network SERVICE:NET]...] CONTAINER-ID...", file=sys.stderr)
        return 2
    bad = 0
    for cid in ids:
        item = inspect(cid)
        name = service_of(item)
        checks = hardening_checks(item)
        if project:
            checks += topology_checks(item, project, config, certs, extra.get(name, ()))
        for label, ok in checks:
            print(("PASS " if ok else "FAIL ") + name + " " + label)
            bad += not ok
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
