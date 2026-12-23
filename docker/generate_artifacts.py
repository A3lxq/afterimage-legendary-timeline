#!/usr/bin/env python3
"""
Generates timeline_case.zip -- three real, plain-text artifacts
(access.log, auth.log, filesystem_listing.txt) for
afterimage-legendary-timeline. These are genuinely real formats
(standard nginx combined-log-format access log, standard syslog-style
auth.log, a real `find -printf`-style filesystem listing) describing
ONE incident from three different angles. No single file tells the
whole story -- each flag's exact location is only identifiable by
cross-referencing a timestamp or IP address against one of the other
two files; every "coincidence" that doesn't actually match under
cross-reference is a deliberate decoy.

Ten flags, each requiring at least one piece of cross-source context
to pin down exactly which line/entry is the real one:
  1  access.log: attacker's first recon request (identified by the
     scanner-style user agent, the same one seen again at #2 and #3).
  2  access.log: the SQLi probe request immediately following recon
     from the SAME IP.
  3  access.log: the successful file-upload POST that drops the
     webshell -- its timestamp is the one that matters for #4.
  4  filesystem_listing.txt: the webshell file entry whose mtime
     EXACTLY matches #3's request timestamp (two decoy files sit a
     few seconds off in either direction).
  5  access.log: the first webshell command-execution GET request
     against the file identified in #4.
  6  auth.log: the first SSH brute-force attempt from the SAME IP as
     the web attack (several decoy IPs also brute-force around the
     same time).
  7  auth.log: the successful login ending that specific IP's burst.
  8  auth.log: the sudo privilege-escalation line right after #7.
  9  auth.log: a persistence note (new SSH key) after #8.
 10  filesystem_listing.txt: a second suspicious file (a modified
     crontab) whose ctime EXACTLY matches #7's login timestamp (one
     decoy file sits a few seconds off).
"""
import os
import random
import sys
import zipfile
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(__file__))
from generate_flags import flag_for  # noqa: E402

ATTACKER_IP = "203.0.113.90"
DECOY_IPS = ["198.51.100.23", "192.0.2.44", "203.0.113.17"]
SCANNER_UA = "Mozilla/5.0 (compatible; lk-scan/2.1; +sweep)"
NORMAL_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"


def nginx_time(dt: datetime) -> str:
    return dt.strftime("%d/%b/%Y:%H:%M:%S +0000")


def build_access_log(secret: str, base: datetime) -> tuple[str, datetime, datetime]:
    lines = []
    t = base

    def add(ip, method, path, status, size, ua, ts=None):
        nonlocal t
        tt = ts if ts is not None else t
        lines.append(
            f'{ip} - - [{nginx_time(tt)}] "{method} {path} HTTP/1.1" {status} {size} "-" "{ua}"'
        )

    # Decoy normal traffic.
    for i in range(4):
        add("198.51.100.5", "GET", f"/index.html", 200, 1024 + i, NORMAL_UA)
        t += timedelta(seconds=random.randint(3, 9))

    # Flag 1: recon from the attacker, scanner UA.
    add(ATTACKER_IP, "GET", f"/admin/config.php?probe={flag_for(secret, 1)}", 404, 0, SCANNER_UA)
    recon_t = t
    t += timedelta(seconds=random.randint(4, 8))

    # Decoy: unrelated 404 from a different IP around the same time.
    add("192.0.2.44", "GET", "/old-admin/", 404, 0, SCANNER_UA)
    t += timedelta(seconds=random.randint(4, 8))

    # Flag 2: SQLi probe, same attacker IP.
    add(
        ATTACKER_IP, "GET",
        f"/products.php?id=1%20UNION%20SELECT%20'{flag_for(secret, 2)}'--",
        200, 512, SCANNER_UA,
    )
    t += timedelta(seconds=random.randint(20, 40))

    # Flag 3: the upload that drops the webshell. This exact timestamp
    # is what #4 (filesystem_listing.txt) must match.
    add(
        ATTACKER_IP, "POST",
        f"/upload.php?fname=cache_{flag_for(secret, 3)}.php",
        200, 128, SCANNER_UA,
    )
    upload_t = t
    t += timedelta(seconds=random.randint(10, 25))

    # Decoy: a second, harmless upload a little later (its filename
    # looks similar but isn't flag-bearing, and its timestamp is NOT
    # what #4 keys off of).
    add(ATTACKER_IP, "POST", "/upload.php?fname=report_final.pdf", 200, 256, SCANNER_UA)
    t += timedelta(seconds=random.randint(15, 30))

    # Flag 5: first webshell command execution against the dropped file.
    add(
        ATTACKER_IP, "GET",
        f"/uploads/cache_{flag_for(secret, 3)}.php?cmd=whoami&tok={flag_for(secret, 5)}",
        200, 64, SCANNER_UA,
    )
    t += timedelta(seconds=random.randint(5, 15))

    # Decoy traffic tail.
    for i in range(3):
        add("198.51.100.5", "GET", "/about.html", 200, 2048, NORMAL_UA)
        t += timedelta(seconds=random.randint(5, 12))

    return "\n".join(lines) + "\n", recon_t, upload_t


def build_auth_log(secret: str, base: datetime) -> tuple[str, datetime]:
    lines = []
    t = base
    host = "web02"

    def add(ip, msg, ts=None, pid=31337):
        nonlocal t
        tt = ts if ts is not None else t
        lines.append(f"{tt.strftime('%b %d %H:%M:%S')} {host} sshd[{pid}]: {msg}")

    # Decoy legit login elsewhere in the window.
    add("198.51.100.5", "Accepted password for bob from 198.51.100.5 port 51000 ssh2")
    t += timedelta(seconds=40)

    # Decoy brute-force bursts from OTHER IPs (not the web attacker).
    for ip in DECOY_IPS:
        for _ in range(3):
            add(ip, f"Failed password for deploy from {ip} port {random.randint(40000,60000)} ssh2")
            t += timedelta(seconds=random.randint(2, 5))
        t += timedelta(seconds=10)

    # Flag 6: first brute-force attempt from the SAME IP as the web attack.
    add(ATTACKER_IP, f"Failed password for deploy from {ATTACKER_IP} port 52201 ssh2 note={flag_for(secret, 6)}")
    t += timedelta(seconds=3)
    for _ in range(5):
        add(ATTACKER_IP, f"Failed password for deploy from {ATTACKER_IP} port {random.randint(52202,52300)} ssh2")
        t += timedelta(seconds=random.randint(2, 4))

    # Flag 7: successful login ending that IP's burst.
    add(ATTACKER_IP, f"Accepted password for deploy from {ATTACKER_IP} port 52310 ssh2 ok={flag_for(secret, 7)}")
    login_t = t
    t += timedelta(seconds=2)

    # Flag 8: sudo privilege escalation right after.
    lines.append(f"{t.strftime('%b %d %H:%M:%S')} {host} sudo: deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/bin/bash -- cap={flag_for(secret, 8)}")
    t += timedelta(seconds=600)

    # Flag 9: persistence -- new SSH key added.
    add(ATTACKER_IP, f"new key added to authorized_keys for deploy -- persist={flag_for(secret, 9)}")
    t += timedelta(seconds=30)

    add(ATTACKER_IP, f"Disconnected from {ATTACKER_IP} port 52310")

    return "\n".join(lines) + "\n", login_t


def build_filesystem_listing(secret: str, upload_t: datetime, login_t: datetime) -> str:
    lines = [
        "# find /var/www/html /home/deploy -printf '%p\\t%TY-%Tm-%Td %TH:%TM:%TS\\t%CY-%Cm-%Cd %CH:%CM:%CS\\t%s\\n'",
        "# path\tmtime\tctime\tsize_bytes",
    ]

    def fmt(dt: datetime) -> str:
        return dt.strftime("%Y-%m-%d %H:%M:%S.0000000000")

    base_old = upload_t - timedelta(days=400)
    normal_files = [
        "/var/www/html/index.php", "/var/www/html/products.php",
        "/var/www/html/style.css", "/var/www/html/footer.php",
    ]
    for p in normal_files:
        lines.append(f"{p}\t{fmt(base_old)}\t{fmt(base_old)}\t{random.randint(900,4000)}")

    # Flag 4: the webshell file whose mtime EXACTLY matches upload_t.
    lines.append(
        f"/var/www/html/uploads/cache_{flag_for(secret, 3)}.php\t{fmt(upload_t)}\t{fmt(upload_t)}\t"
        f"{len(flag_for(secret, 3)) + 40}\tnote={flag_for(secret, 4)}"
    )
    # Decoys: files a few seconds off from upload_t.
    lines.append(
        f"/var/www/html/uploads/report_final.pdf\t{fmt(upload_t + timedelta(seconds=37))}\t"
        f"{fmt(upload_t + timedelta(seconds=37))}\t20480"
    )
    lines.append(
        f"/var/www/html/uploads/old_cache.php\t{fmt(upload_t - timedelta(seconds=52))}\t"
        f"{fmt(upload_t - timedelta(seconds=52))}\t310"
    )

    # Flag 10: modified crontab whose ctime EXACTLY matches login_t.
    lines.append(
        f"/home/deploy/.crontab_bak\t{fmt(base_old)}\t{fmt(login_t)}\t212\tnote={flag_for(secret, 10)}"
    )
    # Decoy: a file a few seconds off from login_t.
    lines.append(
        f"/home/deploy/.bash_profile\t{fmt(base_old)}\t{fmt(login_t + timedelta(seconds=19))}\t176"
    )

    return "\n".join(lines) + "\n"


def main(out_dir: str) -> None:
    secret = os.environ.get("CTF_SECRET")
    if not secret:
        print("CTF_SECRET not set", file=sys.stderr)
        sys.exit(1)

    random.seed(secret)  # deterministic per-deployment jitter, not security-relevant
    base = datetime(2026, 3, 11, 2, 0, 0, tzinfo=timezone.utc).replace(tzinfo=None)

    access_log, recon_t, upload_t = build_access_log(secret, base)
    auth_log, login_t = build_auth_log(secret, base + timedelta(minutes=2))
    fs_listing = build_filesystem_listing(secret, upload_t, login_t)

    os.makedirs(out_dir, exist_ok=True)
    out_path = os.path.join(out_dir, "timeline_case.zip")
    with zipfile.ZipFile(out_path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("access.log", access_log)
        zf.writestr("auth.log", auth_log)
        zf.writestr("filesystem_listing.txt", fs_listing)
    print(f"Wrote {out_path}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("usage: generate_artifacts.py <output_dir>", file=sys.stderr)
        sys.exit(1)
    main(sys.argv[1])
