# afterimage-legendary-timeline — live-platform walkthrough

Verified for real on 2026-12-31: provisioned a real per-team instance
through a live `ctf-orchestrator`, downloaded the box's generated
artifact over the network exactly as a player would, and recovered all
10 flags by cross-referencing three real log sources by timestamp and
IP -- no shortcuts. All 10 flags matched the platform's own
`HMAC-SHA256(team_secret, f"{box_id}:{n}")[:10]` derivation exactly,
confirmed by submitting each one through the real player API and
getting `{"correct": true}` back. No bugs found in this box.

## Verified chain

```
# The box serves one artifact: timeline_case.zip, regenerated fresh
# at container start, containing access.log (nginx-combined format),
# auth.log (syslog sshd/sudo), and filesystem_listing.txt (a
# `find -printf`-style listing). The three files describe one
# coherent incident, deliberately salted with decoys (wrong IPs
# brute-forcing, a second harmless upload, files with mtimes a few
# seconds off) that only resolve correctly by cross-referencing
# timestamps/IPs between all three files -- see the box's own
# STORY.md ("Three Clocks").
curl -o timeline_case.zip http://<entry_host>:<entry_port>/artifacts/timeline_case.zip
unzip timeline_case.zip
```

```
# Correlation path (each step's timestamp/IP rules out the decoys and
# locks onto the real chain):
# 1. access.log: recon + SQLi + upload from attacker IP 203.0.113.90
#    (scanner-UA), upload timestamp 02:00:59.
grep '203.0.113.90' access.log

# 2. filesystem_listing.txt: the webshell file whose mtime exactly
#    matches 02:00:59 (two decoy files sit 37s/52s off -- ignore them).
grep -E '02:00:5[0-9]' filesystem_listing.txt

# 3. access.log: the webshell's cmd-exec requests, then an SSH
#    brute-force burst from the SAME IP.
grep '203.0.113.90' access.log | grep -i 'cmd='

# 4. auth.log: the successful login at 02:03:57, matching the
#    attacker IP and the brute-force burst's timing.
grep '203.0.113.90' auth.log

# 5. filesystem_listing.txt: the persistence file (.crontab_bak)
#    whose ctime exactly matches 02:03:57 (a decoy, .bash_profile, is
#    19s off -- ignore it).
grep -E '02:03:5[0-9]' filesystem_listing.txt

# 6. auth.log: the sudo escalation right after.
grep -i sudo auth.log
```

```
Flag 1-2  -- access.log: the recon request and the SQLi request
Flag 3    -- filesystem_listing.txt: the webshell's filename/path
Flag 4    -- access.log: the webshell cmd-exec token
Flag 5    -- auth.log: the SSH brute-force burst's note
Flag 6    -- auth.log: the successful login line
Flag 7    -- filesystem_listing.txt: the persistence file's note
Flag 8    -- auth.log: the sudo escalation line
Flag 9-10 -- the final persistence key / cleanup note, cross-matched
             against both the timestamp chain above
```

Every flag value above is `HLC{<10 hex chars>}`, independently
cross-checked against
`hmac.new(team_secret, f"afterimage-legendary-timeline:{n}", hashlib.sha256).hexdigest()[:10]`
for the `team_secret` the orchestrator was given at instance-create
time -- confirming a live submission on the real platform accepts
these.

Operational note: the platform's submission endpoint rate-limits to
10/60s per team, which this box's 10-flags-at-once natural workflow
can trip -- pace submissions ~8-10s apart (a 429 here is a platform
rate limit, not a box bug).
