#!/usr/bin/env python3
"""The pass/fail rule for the ZAP baseline scan of security-check.

  zap_gate.py REPORT.json RULES.conf TARGET-URL SCAN-LOG

TARGET-URL is the stack's URL that was scanned; SCAN-LOG is the output of
zap-baseline.py. Fails (exit 1) when the report is not evidence of a scan of that
target, that is, when
  * the report has no "site" list, or no site whose "@name" is the target, or
  * nothing shows that ZAP saw any response: the log lacks "Total of N URLs" with
    N >= 1 and the target's site has no alert instance, or
and, for a report that does show a scan, when it has
  * any High or Medium alert, whatever the rules file says, or
  * any other alert whose rule is not listed as IGNORE in RULES.conf, or
  * an IGNORE entry in RULES.conf without a "# reason:" line directly above it
    (every ignored rule must say why).
Prints one line per problem and a summary; never a request or response body.
Exit 2: the report or the rules file could not be read.

RULES.conf is ZAP's own format: "<rule id> TAB IGNORE|WARN|FAIL TAB (<name>)", with
"#" comment lines. This gate treats WARN like a missing entry.
"""
import json
import re
import sys

RISK = {"0": "Info", "1": "Low", "2": "Medium", "3": "High"}


def read_rules(path):
    ignored, undocumented = {}, []
    prev = ""
    for raw in open(path, encoding="utf-8"):
        line = raw.rstrip("\n")
        if line.startswith("#") or not line.strip():
            if line.startswith("#"):
                prev = line
            continue
        fields = line.split("\t")
        if len(fields) >= 2 and fields[1].strip() == "IGNORE":
            ignored[fields[0].strip()] = fields[2].strip() if len(fields) > 2 else ""
            if not prev.lower().startswith("# reason:"):
                undocumented.append(fields[0].strip())
        prev = ""
    return ignored, undocumented


def scanned_urls(log_path):
    """N of the "Total of N URLs" line zap-baseline.py prints after crawling; 0 when the line is missing."""
    found = re.findall(r"Total of (\d+) URLs", open(log_path, encoding="utf-8", errors="replace").read())
    return max((int(n) for n in found), default=0)


def main(report, rules, target, log):
    try:
        data = json.load(open(report, encoding="utf-8"))
        ignored, undocumented = read_rules(rules)
        urls = scanned_urls(log)
    except (OSError, ValueError) as e:
        print("could not read the report, the rules file or the scan log: %s" % type(e).__name__)
        return 2
    sites = data.get("site") if isinstance(data, dict) else None
    if not isinstance(sites, list):
        print("ZAP: the report has no site list; problems: not a ZAP report")
        return 1
    mine = [s for s in sites if isinstance(s, dict) and s.get("@name") == target]
    if not mine:
        print("ZAP: no site named the target in the report (%d other site(s)); problems: the scan did not cover the target" % len(sites))
        return 1
    instances = sum(len(a.get("instances", [])) for s in mine for a in s.get("alerts", []))
    if urls < 1 and instances < 1:
        print("ZAP: the target is listed but no scanned URL or alert instance is recorded; problems: no evidence that any response was scanned")
        return 1
    alerts = [a for site in mine for a in site.get("alerts", [])]
    problems = []
    for a in alerts:
        rid, risk = str(a.get("pluginid", "?")), str(a.get("riskcode", "?"))
        where = ", ".join(sorted({i.get("uri", "").split("://", 1)[-1].split("/", 1)[-1][:60] for i in a.get("instances", [])})[:4])
        if risk in ("2", "3"):
            problems.append("%s alert %s (%s) x%s at /%s" % (RISK[risk], rid, a.get("name", "?"), a.get("count", "?"), where))
        elif rid not in ignored:
            problems.append("%s alert %s (%s) at /%s is not ignored in the rules file" % (RISK.get(risk, risk), rid, a.get("name", "?"), where))
    for rid in undocumented:
        problems.append("rule %s is ignored without a '# reason:' line above it" % rid)
    seen = sorted({str(a.get("pluginid")) for a in alerts})
    print("ZAP: %d URL(s) crawled, %d alert(s) from %d rule(s) [%s]; %d ignored rule(s) in the rules file; problems: %s"
          % (urls, len(alerts), len(seen), ", ".join(seen), len(ignored), "; ".join(problems) or "none"))
    return 1 if problems else 0


if __name__ == "__main__":
    if len(sys.argv) != 5:
        print("usage: zap_gate.py REPORT.json RULES.conf TARGET-URL SCAN-LOG", file=sys.stderr)
        sys.exit(2)
    sys.exit(main(*sys.argv[1:]))
