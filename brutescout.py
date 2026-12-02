#!/usr/bin/env python3
"""brutescout: find brute-force attacks hiding in your auth logs.

Parses OpenSSH/sudo auth logs (auth.log, secure, journalctl exports),
aggregates failed and successful logins by source IP and account, flags
offenders, distributed attacks and possible compromises, and prints the
firewall commands you could run. Read-only by design: it never touches the
firewall itself. Standard library only, Python 3.9+.
"""
import argparse
import ipaddress
import json
import os
import re
import sys
from collections import defaultdict
from datetime import datetime

VERSION = "1.1.0"

MONTHS = {m: i + 1 for i, m in enumerate(
    ("Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"))}

# sshd: "Failed password for invalid user admin from 203.0.113.7 port 52114 ssh2"
RE_FAILED = re.compile(
    r"Failed password for (invalid user )?(?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+) port (?P<port>\d+)")
# sshd: "Accepted password for deploy from 198.51.100.9 port 51022 ssh2"
RE_ACCEPTED = re.compile(
    r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+) port (?P<port>\d+)")
# sshd: "Invalid user oracle from 203.0.113.7 port 52114"
RE_INVALID = re.compile(
    r"Invalid user (?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)(?: port (?P<port>\d+))?")
# sudo: "bob : 3 incorrect password attempts ; TTY=pts/1 ..."
RE_SUDO_FAIL = re.compile(
    r"(?P<user>\S+) : (?P<n>\d+) incorrect password attempt")
# syslog prefix: "Nov 30 03:12:41 host sshd[123]: ..."
RE_PREFIX = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<hms>\d{2}:\d{2}:\d{2})")
# ISO variant: "2026-11-30T03:12:41+02:00 host sshd[123]: ..."
RE_ISO = re.compile(r"^(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})")


class Event:
    __slots__ = ("kind", "user", "ip", "ts", "port", "invalid_user", "attempts")

    def __init__(self, kind, user, ip, ts, port=None, invalid_user=False, attempts=1):
        self.kind = kind        # "fail" | "invalid" | "success" | "sudo_fail"
        self.user = user
        self.ip = ip            # None for sudo failures (local accounts have no source IP)
        self.ts = ts            # datetime or None
        self.port = port
        self.invalid_user = invalid_user  # fail line was "Failed password for invalid user ..."
        self.attempts = attempts          # sudo lines report their own attempt count


def parse_ts(line, default_year=None):
    m = RE_PREFIX.match(line)
    if m:
        year = default_year or datetime.now().year
        try:
            return datetime(year, MONTHS[m.group("mon")], int(m.group("day")),
                            *map(int, m.group("hms").split(":")))
        except (KeyError, ValueError):
            return None
    m = RE_ISO.match(line)
    if m:
        try:
            return datetime.fromisoformat(m.group("iso")).replace(tzinfo=None)
        except ValueError:
            return None
    return None


def parse_line(line, default_year=None):
    """Parse one log line into an Event or None."""
    ts = parse_ts(line, default_year)
    m = RE_FAILED.search(line)
    if m:
        return Event("fail", m.group("user"), m.group("ip"), ts,
                     port=int(m.group("port")), invalid_user=bool(m.group(1)))
    m = RE_ACCEPTED.search(line)
    if m:
        return Event("success", m.group("user"), m.group("ip"), ts,
                     port=int(m.group("port")))
    m = RE_INVALID.search(line)
    if m:
        return Event("invalid", m.group("user"), m.group("ip"), ts,
                     port=int(m.group("port")) if m.group("port") else None)
    m = RE_SUDO_FAIL.search(line)
    if m:
        return Event("sudo_fail", m.group("user"), None, ts,
                     attempts=int(m.group("n")))
    return None


def dedupe_attempts(events):
    """sshd logs one failed invalid-user attempt as two lines: 'Invalid user U
    from IP port P' followed by 'Failed password for invalid user U from IP
    port P'. Pair them on (ip, user, port) so one attempt is counted once.
    Lines whose partner is missing keep counting on their own.
    """
    pending = {}
    drop = set()
    for i, ev in enumerate(events):
        if ev.kind == "invalid":
            pending.setdefault((ev.ip, ev.user, ev.port), []).append(i)
        elif ev.kind == "fail" and ev.invalid_user:
            lst = pending.get((ev.ip, ev.user, ev.port))
            if lst:
                drop.add(lst.pop(0))
    return [ev for i, ev in enumerate(events) if i not in drop]


def parse_log(text, default_year=None):
    events = []
    for line in text.splitlines():
        ev = parse_line(line, default_year)
        if ev:
            events.append(ev)
    return dedupe_attempts(events)


_CGNAT = ipaddress.ip_network("100.64.0.0/10")


def is_public_ip(text):
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return False
    if ip.version == 4 and ip in _CGNAT:
        return False  # carrier-grade NAT 100.64.0.0/10 is not publicly routable
    return not (ip.is_private or ip.is_loopback or ip.is_link_local
                or ip.is_multicast or ip.is_reserved or ip.is_unspecified)


# ------------------------------------------------------------------ analysis

class IpReport:
    __slots__ = ("ip", "fails", "invalids", "invalid_attempts", "successes", "users_tried",
                 "users_ok", "first_seen", "last_seen")

    def __init__(self, ip):
        self.ip = ip
        self.fails = 0
        self.invalids = 0
        self.invalid_attempts = 0  # all attempts against non-existent users (paired or not)
        self.successes = 0
        self.users_tried = set()
        self.users_ok = set()
        self.first_seen = None
        self.last_seen = None

    def note_ts(self, ts):
        if ts is None:
            return
        if self.first_seen is None or ts < self.first_seen:
            self.first_seen = ts
        if self.last_seen is None or ts > self.last_seen:
            self.last_seen = ts


def analyze(events, flag_after=10):
    by_ip = {}
    user_to_ips = defaultdict(set)
    sudo = {}
    for ev in events:
        if ev.kind == "sudo_fail":
            s = sudo.setdefault(ev.user, {"user": ev.user, "events": 0,
                                          "attempts": 0, "last_seen": None})
            s["events"] += 1
            s["attempts"] += ev.attempts
            if ev.ts and (s["last_seen"] is None or ev.ts > s["last_seen"]):
                s["last_seen"] = ev.ts
            continue
        rep = by_ip.setdefault(ev.ip, IpReport(ev.ip))
        rep.note_ts(ev.ts)
        if ev.kind == "fail":
            rep.fails += ev.attempts
            if ev.invalid_user:
                rep.invalid_attempts += ev.attempts
            rep.users_tried.add(ev.user)
        elif ev.kind == "invalid":
            rep.invalids += 1
            rep.invalid_attempts += 1
            rep.users_tried.add(ev.user)
        elif ev.kind == "success":
            rep.successes += 1
            rep.users_ok.add(ev.user)
        if ev.kind in ("fail", "invalid"):
            user_to_ips[ev.user].add(ev.ip)

    offenders = []
    compromised = []
    for rep in by_ip.values():
        attacks = rep.fails + rep.invalids
        if attacks >= flag_after:
            offenders.append(rep)
        if rep.successes and (rep.fails or rep.invalids):
            compromised.append(rep)
    offenders.sort(key=lambda r: -(r.fails + r.invalids))
    compromised.sort(key=lambda r: -(r.fails + r.invalids))

    distributed = []
    for user, ips in user_to_ips.items():
        publics = {ip for ip in ips if is_public_ip(ip)}
        if len(publics) >= 5:
            distributed.append((user, len(publics)))
    distributed.sort(key=lambda t: -t[1])

    totals = {
        "events": len(events),
        "failed": sum(1 for e in events if e.kind == "fail"),
        "invalid_users": sum(1 for e in events if e.kind == "invalid"),
        "invalid_attempts": sum(r.invalid_attempts for r in by_ip.values()),
        "successful": sum(1 for e in events if e.kind == "success"),
        "sudo_events": sum(s["events"] for s in sudo.values()),
        "sudo_attempts": sum(s["attempts"] for s in sudo.values()),
        "unique_ips": len(by_ip),
    }
    return {
        "offenders": offenders,
        "compromised": compromised,
        "distributed": distributed,
        "sudo": sorted(sudo.values(), key=lambda s: -s["attempts"]),
        "totals": totals,
        "by_ip": by_ip,
    }


def ban_commands(ip):
    return [
        "sudo ufw deny from %s" % ip,
        "sudo iptables -A INPUT -s %s -j DROP" % ip,
        "sudo nft add rule inet filter input ip saddr %s drop" % ip,
    ]


# ------------------------------------------------------------------ output

class Palette:
    def __init__(self, enabled):
        self.enabled = enabled

    def _w(self, code, t):
        return "\x1b[%sm%s\x1b[0m" % (code, t) if self.enabled else t

    def red(self, t): return self._w("31", t)
    def yellow(self, t): return self._w("33", t)
    def green(self, t): return self._w("32", t)
    def dim(self, t): return self._w("90", t)
    def bold(self, t): return self._w("1", t)


def fmt_dt(ts):
    return ts.strftime("%b %d %H:%M") if ts else "-"


def render(report, pal, top, show_bans, flag_after):
    lines = []
    t = report["totals"]
    lines.append(pal.bold("brutescout report"))
    lines.append(pal.dim("%d events · %d failed logins · %d of them on non-existent users · "
                         "%d successful logins · %d sudo failures (local) · %d unique IPs" %
                         (t["events"], t["failed"], t["invalid_attempts"],
                          t["successful"], t["sudo_attempts"], t["unique_ips"])))
    lines.append("")

    if report["compromised"]:
        lines.append(pal.red("POSSIBLE COMPROMISE - success from an IP that also failed"))
        for rep in report["compromised"]:
            lines.append("  %s logged in as %s after %d failed attempts" %
                         (pal.red(rep.ip), ",".join(sorted(rep.users_ok)),
                          rep.fails + rep.invalids))
        lines.append("")

    if report["distributed"]:
        lines.append(pal.yellow("DISTRIBUTED ATTACKS - same account probed from many IPs"))
        for user, count in report["distributed"]:
            lines.append("  %s probed from %d distinct public IPs" %
                         (pal.yellow(user), count))
        lines.append("")

    if report["sudo"]:
        lines.append(pal.yellow("SUDO FAILURES") +
                     pal.dim(" (local accounts - no source IP to ban)"))
        for s in report["sudo"][:top]:
            when = " · last %s" % fmt_dt(s["last_seen"]) if s["last_seen"] else ""
            lines.append("  %s: %d reported attempt%s across %d sudo event%s%s" %
                         (pal.yellow(s["user"]), s["attempts"],
                          "s" if s["attempts"] != 1 else "",
                          s["events"], "s" if s["events"] != 1 else "",
                          pal.dim(when)))
        lines.append("")

    offenders = report["offenders"][:top]
    if offenders:
        lines.append(pal.bold("TOP OFFENDERS") +
                     pal.dim(" (>= %d failed attempts)" % flag_after))
        lines.append("  %-18s %-7s %-8s %-16s %-16s %s" %
                     ("IP", "FAILS", "INVALID", "FIRST SEEN", "LAST SEEN", "USERS TRIED"))
        lines.append("  " + "-" * 88)
        for rep in offenders:
            users = ",".join(sorted(rep.users_tried))
            if len(users) > 30:
                users = users[:29].rstrip(",") + "…"
            ip_s = "%-18s" % rep.ip
            if rep.fails + rep.invalids >= flag_after * 5:
                ip_s = pal.red(ip_s)
            lines.append("  %s %-7s %-8s %-16s %-16s %s" % (
                ip_s, rep.fails, rep.invalid_attempts, fmt_dt(rep.first_seen),
                fmt_dt(rep.last_seen), pal.dim(users)))
        lines.append("")
        if show_bans:
            lines.append(pal.bold("Suggested firewall commands")
                         + pal.dim(" (printed, never executed)"))
            for rep in offenders:
                lines.append(pal.dim("  # %s - %d failures" %
                                     (rep.ip, rep.fails + rep.invalids)))
                lines.append("  " + ban_commands(rep.ip)[0])
            lines.append("")
    elif not report["compromised"] and not report["distributed"] and not report["sudo"]:
        lines.append(pal.green("No offenders above the flag threshold. The log looks calm."))
    return "\n".join(lines)


# ------------------------------------------------------------------ cli

def read_inputs(paths):
    texts = []
    for path in paths:
        if path == "-":
            texts.append(sys.stdin.read())
        else:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                texts.append(fh.read())
    return texts


def main(argv=None):
    p = argparse.ArgumentParser(
        prog="brutescout",
        description="Find brute-force attacks in auth logs. Read-only: prints "
                    "findings and suggested firewall commands, never runs them.")
    p.add_argument("--version", action="version", version="brutescout " + VERSION)
    p.add_argument("logs", nargs="+",
                   help="auth log files (auth.log, secure, journal export; - for stdin)")
    p.add_argument("--flag-after", type=int, default=10,
                   help="flag IPs with at least this many failed attempts (default: 10)")
    p.add_argument("--top", type=int, default=10,
                   help="show this many top offenders (default: 10)")
    p.add_argument("--bans", action="store_true",
                   help="also print suggested firewall commands")
    p.add_argument("--year", type=int, default=None,
                   help="year for syslog timestamps that lack one (default: current)")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.add_argument("--no-color", dest="color", action="store_false")
    args = p.parse_args(argv)

    try:
        texts = read_inputs(args.logs)
    except OSError as exc:
        print("brutescout: %s" % exc, file=sys.stderr)
        return 2

    events = []
    for text in texts:
        events.extend(parse_log(text, args.year))
    if not events:
        print("brutescout: no auth events found in the given logs", file=sys.stderr)
        return 2

    report = analyze(events, args.flag_after)

    if args.json:
        def rep_dict(r):
            return {"ip": r.ip, "failed": r.fails, "invalid_users": r.invalids, "invalid_attempts": r.invalid_attempts,
                    "successes": r.successes,
                    "users_tried": sorted(r.users_tried),
                    "users_ok": sorted(r.users_ok),
                    "first_seen": r.first_seen.isoformat() if r.first_seen else None,
                    "last_seen": r.last_seen.isoformat() if r.last_seen else None}
        print(json.dumps({
            "version": VERSION,
            "totals": report["totals"],
            "offenders": [rep_dict(r) for r in report["offenders"]],
            "compromised": [rep_dict(r) for r in report["compromised"]],
            "distributed": [{"user": u, "public_ips": n}
                            for u, n in report["distributed"]],
            "sudo": [{"user": s["user"], "events": s["events"],
                      "attempts": s["attempts"],
                      "last_seen": s["last_seen"].isoformat() if s["last_seen"] else None}
                     for s in report["sudo"]],
        }, indent=2))
    else:
        tty = sys.stdout.isatty() if hasattr(sys.stdout, "isatty") else False
        pal = Palette(args.color and (tty or os.environ.get("BRUTESCOUT_FORCE_COLOR") == "1"))
        print(render(report, pal, args.top, args.bans, args.flag_after))

    # exit 1 when something needs attention: compromise sign or any offender
    return 1 if (report["compromised"] or report["offenders"]) else 0


if __name__ == "__main__":
    sys.exit(main())
