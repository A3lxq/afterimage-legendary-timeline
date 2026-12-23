# Afterimage -- Three Clocks

![banner](banner.jpeg)

**Difficulty: Legendary tier.** The seventh of eight tiers in
**Afterimage**, a digital-forensics-and-incident-response game --
following Latchkey Forensics' consultants through one case file per
tier. Each box hands you artifacts to analyse, never a service to
break into.

**This box is forensics only -- there is no live target.** Download
`timeline_case.zip` -- a real nginx-style `access.log`, a real
syslog-style `auth.log`, and a real `find`-style
`filesystem_listing.txt` -- all covering the same incident from three
different systems' points of view. No single file is enough on its
own.

> See [`STORY.md`](STORY.md) for the case file.

## The flag chain

All 10 flags are genuinely recoverable from the three shipped files --
no decoys are shaped like the flag format, so anything matching
`HLC{xxxxxxxxxx}` is real and counts. The hard part isn't finding
strings that look like flags; several log lines and file entries look
plausible and aren't real. Cross-reference timestamps and IP addresses
across all three files -- only entries that line up **exactly** across
sources are genuine.

1. **Recon** -- `access.log`, the attacker's first request (scanner user agent).
2. **SQLi probe** -- `access.log`, same IP, right after recon.
3. **Webshell upload** -- `access.log`, the POST that drops the file; its *exact* timestamp is the key to #4.
4. **Webshell file** -- `filesystem_listing.txt`, the one entry whose mtime matches #3's timestamp exactly (two decoys sit a few seconds off).
5. **Webshell execution** -- `access.log`, the first command run against the dropped file.
6. **Brute-force start** -- `auth.log`, the first SSH attempt from the *same* IP as the web attack (several decoy IPs are also brute-forcing around the same time).
7. **Compromise** -- `auth.log`, the successful login ending that IP's burst; its *exact* timestamp is the key to #10.
8. **Privilege escalation** -- `auth.log`, the sudo line right after #7.
9. **Persistence** -- `auth.log`, a new SSH key added afterward.
10. **Second persistence artifact** -- `filesystem_listing.txt`, a modified crontab whose ctime matches #7's timestamp exactly (one decoy sits a few seconds off).

## Running it

This box is built and provisioned per-team by
[ctf-orchestrator](https://github.com/A3lxq/CTF-orchestrator) (Docker
or Kubernetes backend) -- this repo holds the box's own source, which
the orchestrator pulls in as a git submodule under its own
`boxes-src/afterimage-legendary-timeline/`.

To build and run it standalone for testing:
```bash
cd docker
docker build -t ctf-boxes/afterimage-legendary-timeline:latest -f Dockerfile ..
docker run -d -e CTF_SECRET=<any-string> -p 5000:5000 \
    ctf-boxes/afterimage-legendary-timeline:latest
```

Then download and cross-reference:
```bash
curl -O http://<host>:5000/artifacts/timeline_case.zip
unzip timeline_case.zip
grep HLC *.log *.txt
```

## Flag format

`HLC{xxxxxxxxxx}` -- submit exactly as found.

## Rules

- No decoy flags: everything matching the flag format is real and counts.
- There is no live target in this box. Nothing here needs to be scanned,
  logged into, or attacked -- analyse the three files in
  `timeline_case.zip` together.

## More

- [`STORY.md`](STORY.md) -- the in-universe case file
- [`vm/README.md`](vm/README.md) -- native VM/OVA build details
