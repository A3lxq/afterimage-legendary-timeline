# Case File 7: Three Clocks

TechCorp's incident ticket arrives with three attachments and a note
that says, more or less, "we don't know which of these actually
matters." A web server's access log. A host's authentication log.
And a filesystem listing somebody pulled in a panic, not sure what
they were even looking for.

Separately, none of the three says much. An access log full of scans
and one SQL injection attempt that didn't obviously work. An auth log
with the usual background radiation of brute-force noise from four
different IPs, none of which stands out more than the others. A
filesystem listing with a few files that have newer timestamps than
their neighbors -- but new files get added to web servers all the
time, that's not evidence of anything by itself.

Put a clock on all three, though, and the coincidences stop being
coincidences. The IP that shows up scanning in the access log is the
same IP grinding through SSH passwords ninety seconds later. The
exact second a file gets uploaded through a web form is the exact
second a file with a familiar-looking name appears on disk -- not a
minute before, not a minute after, the same second. The exact second
an attacker's SSH session gets accepted is the exact second a file
that shouldn't have changed, changes.

Everything else in all three files -- and there's a lot of it -- is
just three ordinary systems doing what ordinary systems do, logged
faithfully, at the wrong time to matter.
