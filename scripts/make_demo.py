"""Generate a realistic attacked auth.log fixture and capture a real report."""
import os, random, subprocess, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
random.seed(7)

USERNAMES = ["root", "admin", "oracle", "postgres", "test", "ubuntu", "git", "mysql"]

def main():
    lines = []

    def ts(day, h, m, s):
        return "Nov %d %02d:%02d:%02d web sshd[%d]: " % (day, h, m, s, random.randint(100, 9999))

    # heavy single-IP brute force
    for i in range(137):
        u = "root" if i % 3 else random.choice(USERNAMES)
        lines.append(ts(29, 3 + (i // 60), i % 60, random.randint(0, 59))
                     + "Failed password for %s from 203.0.113.7 port %d ssh2"
                     % (("invalid user " + u) if u != "root" else u, 40000 + i))
    # medium offender
    for i in range(23):
        lines.append(ts(29, 5, i % 60, random.randint(0, 59))
                     + "Failed password for invalid user admin from 198.51.100.44 port %d ssh2" % (50000 + i))
    # distributed attack on 'admin' (many public IPs, one account)
    dist_ips = ["45.148.10.%d" % n for n in (11, 23, 37, 42, 58, 66, 79, 84, 97)]
    for i, ip in enumerate(dist_ips):
        lines.append(ts(29, 6, i * 3 % 60, random.randint(0, 59))
                     + "Failed password for invalid user admin from %s port %d ssh2"
                     % (ip, 51000 + i))
    # compromise signal: fails then success
    for i in range(8):
        lines.append(ts(30, 1, i, random.randint(0, 59))
                     + "Failed password for deploy from 203.0.113.99 port %d ssh2" % (61000 + i))
    lines.append(ts(30, 1, 9, 3) + "Accepted password for deploy from 203.0.113.99 port 61010 ssh2")
    # normal traffic
    for i in range(14):
        lines.append(ts(30, 8 + (i % 4), (i * 7) % 60, random.randint(0, 59))
                     + "Accepted publickey for deploy from 10.0.0.2 port %d ssh2" % (62000 + i))
    lines.append("Nov 30 09:12:44 web sudo[812]: deploy : 1 incorrect password attempt ; TTY=pts/2")
    log = os.path.join(ROOT, "docs", "demo-auth.log")
    with open(log, "w") as fh:
        fh.write("\n".join(lines) + "\n")
    env = dict(os.environ, BRUTESCOUT_FORCE_COLOR="1")
    out = subprocess.run([sys.executable, os.path.join(ROOT, "brutescout.py"),
                          "--year", "2026", "--bans", log],
                         env=env, capture_output=True, text=True)
    with open(os.path.join(ROOT, "docs", "report.txt"), "w") as fh:
        fh.write(out.stdout)
    print("captured, exit", out.returncode)

if __name__ == "__main__":
    main()
