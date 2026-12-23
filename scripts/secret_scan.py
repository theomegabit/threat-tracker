#!/usr/bin/env python3
"""Look for secret values in files, without ever printing one.

  secret_scan.py --secrets FILE-OR-DIR [--secrets ...] TARGET...

Every file under the --secrets paths is a secret whose content (stripped of a
trailing newline; at least 8 bytes) is searched for, raw and as base64, URL-safe
base64 and hex, in each TARGET (a file, or a directory searched recursively; a tar
archive is just bytes). The output names the secret FILE and the target, never the
value. Exit 0: nothing found. 1: something found. 2: the scan was incomplete and
proves nothing: a secret or target path is missing or unreadable, no secret value
was registered, or no target bytes were scanned.
"""
import base64
import binascii
import os
import sys


class Incomplete(Exception):
    pass


def collect(paths):
    """{name: value} for every file under paths. A path that does not exist, a file that cannot be read, or a value under 8 bytes is an error: a scan with a silently dropped secret proves nothing."""
    out = {}
    for p in paths:
        if not os.path.exists(p):
            raise Incomplete("a secret path does not exist")
        files = [os.path.join(d, f) for d, _, fs in os.walk(p, onerror=_walk_error) for f in fs] if os.path.isdir(p) else [p]
        for f in files:
            try:
                v = open(f, "rb").read().rstrip(b"\r\n")
            except OSError:
                raise Incomplete("a secret file could not be read")
            if len(v) < 8:
                raise Incomplete("a secret value is shorter than 8 bytes (%s)" % os.path.basename(f))
            out[os.path.basename(f)] = v
    return out


def _walk_error(err):
    """os.walk skips a directory it cannot open unless told otherwise: a secret in an unreadable directory would go unseen."""
    raise Incomplete("a directory could not be read: %s" % os.path.basename(getattr(err, "filename", "") or "?"))


def forms(v):
    return {v, base64.b64encode(v), base64.urlsafe_b64encode(v), base64.b64encode(v).rstrip(b"="), base64.urlsafe_b64encode(v).rstrip(b"="), binascii.hexlify(v)}


def targets(paths):
    for p in paths:
        if os.path.isdir(p):
            for d, _, fs in os.walk(p, onerror=_walk_error):
                for f in fs:
                    yield os.path.join(d, f)
        else:
            yield p


def main(argv):
    secrets_paths, rest = [], []
    it = iter(argv)
    for a in it:
        if a == "--secrets":
            secrets_paths.append(next(it))
        else:
            rest.append(a)
    try:
        secrets = collect(secrets_paths)
    except Incomplete as e:
        print("incomplete scan: %s" % e)
        return 2
    if not secrets or not rest:
        print("nothing to check: %d secret(s), %d target(s)" % (len(secrets), len(rest)))
        return 2
    for t in rest:
        if not os.path.exists(t):
            print("incomplete scan: a target does not exist")
            return 2
    leaks, scanned, total = [], 0, 0
    try:
        files = list(targets(rest))  # a directory that cannot be read raises Incomplete here
    except Incomplete as e:
        print("incomplete scan: %s" % e)
        return 2
    for t in files:
        try:
            data = open(t, "rb").read()
        except OSError:
            print("incomplete scan: could not read a target")
            return 2
        scanned += 1
        total += len(data)
        for name, v in secrets.items():
            if any(f in data for f in forms(v)):
                leaks.append("%s in %s" % (name, os.path.basename(t)))
    if scanned == 0 or total == 0:
        print("incomplete scan: %d file(s), %d byte(s) scanned" % (scanned, total))
        return 2
    print("scanned %d file(s), %d byte(s) for %d secret(s); found: %s" % (scanned, total, len(secrets), "; ".join(leaks) or "none"))
    return 1 if leaks else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
