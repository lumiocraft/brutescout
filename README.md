# brutescout

**Find brute-force attacks hiding in your auth logs.**

One Python file, standard library only. Feed it `auth.log`, `secure`, or a `journalctl`
export: it aggregates failed and successful logins by source IP, flags offenders, catches
distributed attacks and possible compromises, and prints the firewall commands you could
run. Read-only by design: brutescout never touches your firewall, your logs, or anything else.

```sh
curl -LO https://raw.githubusercontent.com/lumiocraft/brutescout/main/brutescout.py && chmod +x brutescout.py
./brutescout.py /var/log/auth.log   # needs only Python 3.9+
```

**1. The problem: an auth log nobody reads** (`docs/demo-auth.log`, a generated demo log)

![193 lines of sshd log, mostly failed passwords](docs/1-input.png)

**2. Run it**

![brutescout report on an attacked server log](docs/report.png)

**3. Use the result in cron or scripts** (exit 1 when offenders are found, `--bans` prints firewall commands without running them, `--json`)

![brutescout --bans tail, exit code and --json](docs/3-result.png)

[![CI](https://github.com/lumiocraft/brutescout/actions/workflows/ci.yml/badge.svg)](https://github.com/lumiocraft/brutescout/actions/workflows/ci.yml)
[![release](https://img.shields.io/github/v/release/lumiocraft/brutescout?color=d97706)](https://github.com/lumiocraft/brutescout/releases)
[![license: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![python: 3.9+](https://img.shields.io/badge/python-3.9%2B-d97706.svg)](https://www.python.org)

## Why brutescout

Inspired by [Fail2ban](https://github.com/fail2ban/fail2ban) (10k+ stars), which is the
standard reactive defense: it runs as a daemon and bans IPs live. brutescout answers the
complementary question Fail2ban leaves open - *what is actually happening in my logs?* - as a
zero-install, zero-risk analyzer you can run anywhere, including on copied log files:

| | Fail2ban | brutescout |
|---|---|---|
| Model | daemon, reacts live | one-shot analysis, run anywhere |
| Needs root/daemon | yes | no |
| Changes the system | bans IPs | never (prints suggested commands) |
| Works on copied/archived logs | not its job | yes, that is the point |
| Compromise signal (success after fails) | no | yes |
| Distributed-attack detection | no | yes |
| Output | ban actions | report + JSON + exit code for cron |

They pair well: brutescout tells you what to tune in Fail2ban.

## Install

```sh
curl -LO https://raw.githubusercontent.com/lumiocraft/brutescout/main/brutescout.py
chmod +x brutescout.py
```

Verify the download against the checksums published with the release:

```sh
curl -LO https://github.com/lumiocraft/brutescout/releases/latest/download/SHA256SUMS.txt
sha256sum -c SHA256SUMS.txt --ignore-missing
```

Or copy `brutescout.py`. It is the whole program.

## Usage

```sh
./brutescout.py /var/log/auth.log                 # report
./brutescout.py /var/log/auth.log.1 /var/log/auth.log   # several logs at once
journalctl -u ssh --since "7 days ago" | ./brutescout.py -   # straight from journald
zcat /var/log/auth.log.2.gz | ./brutescout.py -   # archived logs: decompress first
./brutescout.py --bans /var/log/auth.log          # also print suggested firewall commands
./brutescout.py --flag-after 25 --top 20 /var/log/auth.log
./brutescout.py --json /var/log/auth.log | jq .offenders
```

Exit codes: `1` when something needs attention (an offender over the threshold or a
possible compromise), `0` when the log is calm, `2` on usage errors, a missing or
unreadable log file, or a log with no parsable auth events. Cron-friendly:

```cron
17 * * * * /usr/local/bin/brutescout.py /var/log/auth.log || mail -s "brutescout alert" me@example.com < /dev/null
```

## What it detects

- **Brute-force offenders** - source IPs over the failure threshold, with users tried and
  first/last seen.
- **Distributed attacks** - one account probed from many distinct public IPs.
- **Possible compromises** - a successful login from an IP that also failed, the signal
  that matters most.
- **sudo password failures** alongside SSH events.

Parses OpenSSH `Failed password` / `Invalid user` / `Accepted password|publickey` and sudo
failure lines, both syslog and ISO timestamp formats.

## How it counts, and its limits

- **One attempt, one count.** sshd writes two lines for a failed login against an invalid
  user (`Invalid user ...` then `Failed password for invalid user ...`); brutescout pairs
  them on source IP, username and port so they count once. Residual limit: a log source
  that drops, reorders or strips ports from those lines can leave a pair unmatched, and the
  probe then counts as both an invalid-user probe and a failure.
- **sudo failures stay local.** They are reported in their own section with the attempt
  counts sudo itself logged, never mixed into IP offenders or ban suggestions - a local
  account has no source IP to ban. A log with only sudo failures exits 0: the alert gate is
  based on IP offenders and compromise signals, not local password typos.
- **Possible compromise is a heuristic, not proof.** It means one source IP both failed and
  succeeded; investigate before you act on it.
- **Parsed formats only.** Only the line formats above are read: keyboard-interactive,
  PAM, and other auth-method lines are ignored, and a log full of them exits 2 as "no auth
  events" rather than reporting a false all-clear.
- **Timestamps.** syslog lines carry no year: brutescout assumes the current year, or
  `--year`. A log spanning New Year misattributes the older lines unless you split the run
  per year. Archived logs must be decompressed first (`zcat ... | brutescout.py -`).

## Development

```sh
python3 -m unittest discover -s tests   # 26 tests, fixture logs only
python3 scripts/make_demo.py            # regenerate docs/ demo log + captures
```

The screenshot and GIF in `docs/` are renders of a real `brutescout` run against the
synthetic attacked log generated by `scripts/make_demo.py`.

Contributions are welcome: open an issue first for anything bigger than a bug fix, keep the
tool dependency-free, and add a test with each change.

## License

MIT - see [LICENSE](LICENSE).

---

Made by Lumiocraft - https://github.com/lumiocraft
