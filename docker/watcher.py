#!/usr/bin/env python3
"""
File-Check Validator -- the box's "coerced client". Simulates an
internal automation that polls a dropbox for maintenance tickets and,
for each one, blindly opens whatever UNC path the ticket names --
authenticating as FATHOMLINE\\svc_filecheck wherever that path points.

This is the box's forced-authentication primitive: point a ticket's
PATH at a listener you control and this process will hand you a live
NTLM authentication attempt as svc_filecheck, which you can relay or
crack. It never trusts the destination, which is the whole bug.
"""
import os
import re
import subprocess
import time

QUEUE = "/srv/shares/dropbox/queue"
PROCESSED = "/srv/shares/dropbox/processed"
SVC_PASSWORD = os.environ.get("SVC_PASSWORD", "")
FLAG5 = os.environ.get("FLAG5", "")

PATH_RE = re.compile(r"PATH:\s*\\\\([^\\]+)\\([^\\]+)\\(.+)")


def process_ticket(path):
    name = os.path.basename(path)
    try:
        with open(path, "r", errors="ignore") as f:
            content = f.read()
    except OSError:
        return

    m = PATH_RE.search(content)
    if m:
        hostport, share, filename = m.group(1), m.group(2), m.group(3).strip()
        if ":" in hostport:
            host, port = hostport.split(":", 1)
        else:
            host, port = hostport, "445"
        unc_display = f"\\\\{hostport}\\{share}\\{filename}"
        # The trailing "!sleep 10" keeps this SMB session (and the NTLM
        # authentication it just performed) alive for a few seconds after
        # the file operation itself finishes -- long enough for whoever
        # is listening at the other end to relay the just-captured
        # authentication onward before the connection tears down. A real
        # misconfigured validator wouldn't need this; it's here purely so
        # the attack window isn't a race against this process's own
        # eagerness to hang up.
        cmd = [
            "timeout", "15", "smbclient",
            f"//{host}/{share}", "-p", port,
            "-U", f"FATHOMLINE\\svc_filecheck%{SVC_PASSWORD}",
            "-c", f"get {filename} /tmp/.validator-fetch;!sleep 10",
        ]
        try:
            subprocess.run(cmd, capture_output=True, timeout=17)
        except Exception:
            pass
        result_line = (
            f"ticket {name}: validator (FATHOMLINE\\svc_filecheck) "
            f"attempted to open {unc_display}"
        )
    else:
        result_line = f"ticket {name}: no PATH line found, nothing to validate"

    os.makedirs(PROCESSED, exist_ok=True)
    try:
        os.replace(path, os.path.join(PROCESSED, name))
    except OSError:
        pass
    with open(os.path.join(PROCESSED, "confirmation.txt"), "w") as f:
        f.write(
            "File-Check Validator -- last run\n"
            "=================================\n"
            f"{result_line}\n\n"
            f"flag5={FLAG5}\n"
        )


def main():
    os.makedirs(QUEUE, exist_ok=True)
    os.makedirs(PROCESSED, exist_ok=True)
    while True:
        try:
            for name in sorted(os.listdir(QUEUE)):
                if name.endswith(".ticket"):
                    process_ticket(os.path.join(QUEUE, name))
        except Exception:
            pass
        time.sleep(4)


if __name__ == "__main__":
    main()
