import os
import re
import sys
import tempfile
import unittest
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import brutescout

LOG_SAMPLE = """Nov 29 03:12:41 web sshd[101]: Failed password for invalid user admin from 203.0.113.7 port 52114 ssh2
Nov 29 03:12:44 web sshd[102]: Failed password for invalid user admin from 203.0.113.7 port 52115 ssh2
Nov 29 03:13:01 web sshd[103]: Invalid user oracle from 203.0.113.7 port 52116
Nov 29 04:00:00 web sshd[104]: Accepted password for deploy from 198.51.100.9 port 51022 ssh2
Nov 29 04:05:00 web sudo[105]: deploy : 2 incorrect password attempts ; TTY=pts/1
2026-11-29T05:00:00+02:00 web sshd[106]: Accepted publickey for deploy from 198.51.100.9 port 51023 ssh2
"""


def attack_log(ip, user, n, day=29, start_h=1):
    lines = []
    for i in range(n):
        lines.append(
            "Nov %d %02d:%02d:%02d web sshd[%d]: Failed password for %s from %s port %d ssh2"
            % (day, start_h, i // 60, i % 60, 200 + i, user, ip, 40000 + i))
    return "\n".join(lines) + "\n"


class TestParsing(unittest.TestCase):
    def test_failed_invalid_accepted(self):
        events = brutescout.parse_log(LOG_SAMPLE, default_year=2026)
        kinds = [e.kind for e in events]
        self.assertEqual(kinds.count("fail"), 2)
        self.assertEqual(kinds.count("invalid"), 1)
        self.assertEqual(kinds.count("success"), 2)
        self.assertEqual(kinds.count("sudo_fail"), 1)

    def test_fields(self):
        ev = brutescout.parse_log(LOG_SAMPLE, default_year=2026)[0]
        self.assertEqual(ev.user, "admin")
        self.assertEqual(ev.ip, "203.0.113.7")
        self.assertEqual(ev.ts, datetime(2026, 11, 29, 3, 12, 41))

    def test_iso_timestamp(self):
        ev = [e for e in brutescout.parse_log(LOG_SAMPLE) if e.kind == "success"][-1]
        self.assertEqual(ev.ts, datetime(2026, 11, 29, 5, 0, 0))

    def test_garbage_lines_ignored(self):
        self.assertEqual(brutescout.parse_log("hello\n-- Reboot --\n"), [])
        self.assertIsNone(brutescout.parse_line("random noise"))

    def test_cgnat_is_not_public(self):
        self.assertFalse(brutescout.is_public_ip("100.64.0.1"))
        self.assertFalse(brutescout.is_public_ip("100.127.255.254"))
        self.assertTrue(brutescout.is_public_ip("100.128.0.1"))

    def test_public_ip_classification(self):
        self.assertTrue(brutescout.is_public_ip("8.8.8.8"))
        self.assertTrue(brutescout.is_public_ip("1.1.1.1"))
        self.assertFalse(brutescout.is_public_ip("192.168.1.5"))   # RFC1918
        self.assertFalse(brutescout.is_public_ip("10.0.0.1"))      # RFC1918
        self.assertFalse(brutescout.is_public_ip("172.16.0.9"))    # RFC1918
        self.assertFalse(brutescout.is_public_ip("127.0.0.1"))     # loopback
        self.assertFalse(brutescout.is_public_ip("169.254.1.1"))   # link-local
        self.assertFalse(brutescout.is_public_ip("224.0.0.1"))     # multicast
        self.assertFalse(brutescout.is_public_ip("0.0.0.0"))       # unspecified
        self.assertFalse(brutescout.is_public_ip("not-an-ip"))


class TestAnalysis(unittest.TestCase):
    def test_offender_threshold(self):
        text = attack_log("8.8.8.8", "root", 12) + attack_log("1.2.3.4", "root", 3)
        report = brutescout.analyze(brutescout.parse_log(text, 2026), flag_after=10)
        self.assertEqual(len(report["offenders"]), 1)
        self.assertEqual(report["offenders"][0].ip, "8.8.8.8")
        self.assertEqual(report["offenders"][0].fails, 12)
        self.assertEqual(report["totals"]["unique_ips"], 2)

    def test_compromise_detection(self):
        text = (attack_log("8.8.8.8", "root", 5)
                + "Nov 29 06:00:00 web sshd[9]: Accepted password for root from 8.8.8.8 port 9 ssh2\n")
        report = brutescout.analyze(brutescout.parse_log(text, 2026), flag_after=10)
        self.assertEqual(len(report["compromised"]), 1)
        self.assertEqual(report["compromised"][0].ip, "8.8.8.8")

    def test_distributed_attack(self):
        text = ""
        for i in range(6):
            text += attack_log("8.8.%d.1" % i, "admin", 2)
        report = brutescout.analyze(brutescout.parse_log(text, 2026), flag_after=100)
        self.assertIn(("admin", 6), report["distributed"])

    def test_private_ips_not_distributed(self):
        text = ""
        for i in range(6):
            text += attack_log("192.168.1.%d" % (i + 1), "admin", 2)
        report = brutescout.analyze(brutescout.parse_log(text, 2026), flag_after=100)
        self.assertEqual(report["distributed"], [])

    def test_seen_range(self):
        report = brutescout.analyze(brutescout.parse_log(attack_log("8.8.8.8", "root", 3), 2026))
        rep = report["by_ip"]["8.8.8.8"]
        self.assertEqual(rep.first_seen, datetime(2026, 11, 29, 1, 0, 0))
        self.assertEqual(rep.last_seen, datetime(2026, 11, 29, 1, 0, 2))

    def test_ban_commands(self):
        cmds = brutescout.ban_commands("8.8.8.8")
        self.assertEqual(len(cmds), 3)
        self.assertTrue(all("8.8.8.8" in c for c in cmds))
        self.assertTrue(all(c.startswith("sudo") for c in cmds))


class TestCli(unittest.TestCase):
    def write(self, text):
        fh = tempfile.NamedTemporaryFile("w", suffix=".log", delete=False)
        fh.write(text)
        fh.close()
        return fh.name

    def test_clean_log_exit_zero(self):
        path = self.write("Nov 29 04:00:00 web sshd[1]: Accepted password for bob from 10.0.0.2 port 5 ssh2\n")
        self.assertEqual(brutescout.main(["--year", "2026", "--no-color", path]), 0)

    def test_offender_exit_one_and_json(self):
        path = self.write(attack_log("8.8.8.8", "root", 15))
        self.assertEqual(brutescout.main(["--year", "2026", "--json", path]), 1)
        self.assertEqual(brutescout.main(["--year", "2026", "--no-color", "--bans", path]), 1)

    def test_missing_file_exit_two(self):
        self.assertEqual(brutescout.main(["/does/not/exist.log"]), 2)

    def test_empty_log_exit_two(self):
        path = self.write("nothing relevant\n")
        self.assertEqual(brutescout.main([path]), 2)

    def test_render_smoke(self):
        report = brutescout.analyze(brutescout.parse_log(attack_log("8.8.8.8", "root", 60), 2026),
                                   flag_after=10)
        text = brutescout.render(report, brutescout.Palette(True), 10, True, 10)
        self.assertIn("\x1b[31m", text)
        self.assertIn("TOP OFFENDERS", text)
        self.assertIn("ufw deny from 8.8.8.8", text)


class NoBlueFamilyColorTest(unittest.TestCase):
    """Blue, purple, magenta and cyan ANSI codes are never used."""

    def test_palette_has_no_cyan_and_source_has_no_blue_family_codes(self):
        self.assertFalse(hasattr(brutescout.Palette, "cyan"))
        with open(brutescout.__file__, encoding="utf-8") as fh:
            src = fh.read()
        self.assertIsNone(re.search(r'_w\("(?:34|35|36|94|95|96)"', src))


if __name__ == "__main__":
    unittest.main()


def invalid_user_pair(ip, user, port, sec=0):
    """The two lines sshd writes for ONE failed attempt against an invalid user."""
    return ("Nov 29 03:12:%02d web sshd[1]: Invalid user %s from %s port %d\n"
            "Nov 29 03:12:%02d web sshd[1]: Failed password for invalid user %s from %s port %d ssh2\n"
            % (sec, user, ip, port, sec + 1, user, ip, port))


class TestAttemptCorrelation(unittest.TestCase):
    """Paired Invalid user + Failed-password-for-invalid-user lines count once."""

    def test_paired_lines_count_as_one_attempt(self):
        text = "".join(invalid_user_pair("8.8.8.8", "oracle", 40000 + i, i * 2 % 50)
                       for i in range(6))
        report = brutescout.analyze(brutescout.parse_log(text, 2026), flag_after=10)
        rep = report["by_ip"]["8.8.8.8"]
        self.assertEqual(rep.fails + rep.invalids, 6)  # not 12
        self.assertEqual(report["offenders"], [])      # 6 < 10: no false flag

    def test_invalid_column_counts_paired_attempts(self):
        text = "".join(invalid_user_pair("8.8.8.8", "oracle", 40000 + i, i * 2 % 50)
                       for i in range(6))
        report = brutescout.analyze(brutescout.parse_log(text, 2026), flag_after=3)
        rep = report["by_ip"]["8.8.8.8"]
        self.assertEqual(rep.invalid_attempts, 6)       # shown in the INVALID column
        self.assertEqual(rep.fails + rep.invalids, 6)   # still counted once for thresholds

    def test_unpaired_invalid_line_still_counts(self):
        text = "Nov 29 03:12:41 web sshd[1]: Invalid user oracle from 8.8.8.8 port 52116\n"
        report = brutescout.analyze(brutescout.parse_log(text, 2026))
        self.assertEqual(report["by_ip"]["8.8.8.8"].invalids, 1)

    def test_pairing_requires_matching_port(self):
        # honest residual limit: same user/ip but different ports are not paired
        text = ("Nov 29 03:12:41 web sshd[1]: Invalid user oracle from 8.8.8.8 port 100\n"
                "Nov 29 03:12:43 web sshd[1]: Failed password for invalid user oracle from 8.8.8.8 port 200 ssh2\n")
        report = brutescout.analyze(brutescout.parse_log(text, 2026))
        rep = report["by_ip"]["8.8.8.8"]
        self.assertEqual((rep.fails, rep.invalids), (1, 1))

    def test_each_fail_consumes_at_most_one_invalid_line(self):
        text = ("Nov 29 03:12:41 web sshd[1]: Invalid user oracle from 8.8.8.8 port 100\n"
                "Nov 29 03:12:42 web sshd[1]: Invalid user oracle from 8.8.8.8 port 100\n"
                "Nov 29 03:12:43 web sshd[1]: Failed password for invalid user oracle from 8.8.8.8 port 100 ssh2\n")
        report = brutescout.analyze(brutescout.parse_log(text, 2026))
        rep = report["by_ip"]["8.8.8.8"]
        self.assertEqual((rep.fails, rep.invalids), (1, 1))


class TestSudoSeparation(unittest.TestCase):
    """sudo failures are local: never IP offenders, never ban suggestions."""

    def sudo_log(self, user="deploy", n=3):
        return ("Nov 29 04:05:00 web sudo[9]: %s : %d incorrect password attempts ; TTY=pts/1\n"
                % (user, n))

    def test_sudo_never_creates_an_ip_offender(self):
        text = "".join(self.sudo_log() for _ in range(20))
        report = brutescout.analyze(brutescout.parse_log(text, 2026), flag_after=10)
        self.assertEqual(report["offenders"], [])
        self.assertEqual(report["totals"]["unique_ips"], 0)

    def test_reported_attempt_counts_are_honored(self):
        report = brutescout.analyze(brutescout.parse_log(self.sudo_log(n=3), 2026))
        self.assertEqual(report["totals"]["sudo_events"], 1)
        self.assertEqual(report["totals"]["sudo_attempts"], 3)
        self.assertEqual(report["sudo"][0]["attempts"], 3)

    def test_bans_never_target_local(self):
        import io
        import json as j
        from contextlib import redirect_stdout
        fh = tempfile.NamedTemporaryFile("w", suffix=".log", delete=False)
        fh.write("".join(self.sudo_log() for _ in range(15)))
        fh.close()
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = brutescout.main(["--year", "2026", "--no-color", "--bans", fh.name])
        self.assertEqual(rc, 0)  # sudo alone does not raise the alarm
        text = buf.getvalue()
        self.assertNotIn("ufw deny", text)          # no firewall suggestion without an IP
        self.assertIn("SUDO FAILURES", text)
        buf = io.StringIO()
        with redirect_stdout(buf):
            brutescout.main(["--year", "2026", "--json", fh.name])
        data = j.loads(buf.getvalue())
        self.assertEqual(data["offenders"], [])     # and no pseudo-IP offender
        self.assertNotIn("local", j.dumps(data["totals"]))
