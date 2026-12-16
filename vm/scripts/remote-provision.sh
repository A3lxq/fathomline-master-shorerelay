#!/usr/bin/env bash
# remote-provision.sh — runs INSIDE the guest (invoked by provision.sh
# over SSH as ctfbuilder, with sudo). Native build: a real bind9
# authoritative name server with an unauthenticated AXFR zone transfer,
# and a real Samba server fronting a forced-NTLM-authentication chain
# (the "File-Check Validator" watcher) that is genuinely relayable and
# crackable -- see README.md for why both builds use forced
# authentication via a UNC-path ticket rather than literal LLMNR/NBT-NS
# broadcast poisoning (multicast doesn't survive this box's network
# boundary either way, in Docker or under the qemu NAT this VM is
# verified through). Idempotent.
#
# Flags are STATIC (same convention as every other box's VM on this
# platform): derived once from a fixed release secret at provisioning
# time, baked into this image -- not per-deployment-secret like the
# Docker build. Reuses the box's own real flags/generate_flags.py and
# docker/watcher.py verbatim (scp'd in by provision.sh), so there's
# exactly one place each piece of logic lives.
set -euo pipefail

: "${RELEASE_SECRET:?RELEASE_SECRET must be passed in (never hardcode it here -- this script is public)}"
export CTF_SECRET="$RELEASE_SECRET"
SVC_PASSWORD="Harbor2024!"  # weak/dictionary password, never leaked in-band -- same as the Docker build

flag() { python3 /tmp/generate_flags.py "$1"; }

echo "[*] Initializing Fathomline Shore Relay server..."

echo "== svc_filecheck account (SMB, the coerced-client identity, and the SSH foothold once cracked) =="
sudo id -u svc_filecheck >/dev/null 2>&1 || sudo useradd -m -s /bin/bash svc_filecheck
echo "svc_filecheck:${SVC_PASSWORD}" | sudo chpasswd
echo -e "${SVC_PASSWORD}\n${SVC_PASSWORD}" | sudo smbpasswd -s -a svc_filecheck

echo "== bind9: authoritative zone with AXFR wide open (flags 1-3) =="
sudo mkdir -p /etc/bind
sudo tee /etc/bind/named.conf.options >/dev/null <<'EOF'
options {
    directory "/var/cache/bind";
    recursion no;
    allow-query { any; };
    listen-on { any; };
    listen-on-v6 { any; };
    dnssec-validation no;
};
EOF
sudo tee /etc/bind/named.conf.local >/dev/null <<'EOF'
zone "fathomline.internal" {
    type master;
    file "/etc/bind/db.fathomline.internal";
    allow-transfer { any; };
    also-notify { };
};
EOF
sudo tee /etc/bind/db.fathomline.internal >/dev/null <<EOF
\$TTL 3600
@       IN      SOA     ns1.fathomline.internal. hostmaster.fathomline.internal. (
                        2026121500 ; serial
                        3600       ; refresh
                        900        ; retry
                        604800     ; expire
                        3600 )     ; minimum
        IN      NS      ns1.fathomline.internal.
        IN      NS      ns2.fathomline.internal.

ns1     IN      A       10.60.14.5
ns2     IN      A       10.60.14.6
www     IN      A       10.60.14.10
mail    IN      A       10.60.14.15
vpn     IN      A       10.60.14.12
shorerelay IN   A       10.60.14.20
dropbox IN      A       10.60.14.20
filecheck IN    A       10.60.14.20

_ctf-check      IN      TXT     "AXFR reachable without any key or ACL. flag1=$(flag 1)"

filecheck       IN      TXT     "Automated UNC-path validator service for maintenance tickets. Runs as FATHOMLINE\\\\svc_filecheck on host SHORERELAY. flag2=$(flag 2)"

_validator-notice IN    TXT     "NOTICE: validator blindly opens any UNC path in a ticket, authenticating as FATHOMLINE\\\\svc_filecheck. Ticket queue is the dropbox SMB share (anon write). flag3=$(flag 3)"
EOF
sudo chown root:bind /etc/bind/db.fathomline.internal 2>/dev/null || sudo chown root:root /etc/bind/db.fathomline.internal

# Observed while building the Docker image: named's file capability to
# bind port 53 as the unprivileged "bind" user doesn't always survive
# packaging/layering, and it silently never binds :53 at all when
# missing (no error -- it just never listens). Set it explicitly
# rather than trust the package's own postinst did.
sudo setcap 'cap_net_bind_service=+ep' /usr/sbin/named || true

echo "== Samba: dropbox (anon write, flag 4) + svc-private (valid users only, flag 6) =="
sudo mkdir -p /srv/shares/dropbox/queue /srv/shares/dropbox/processed /srv/shares/svc-private
sudo tee /etc/samba/smb.conf >/dev/null <<'EOF'
[global]
    workgroup = FATHOMLINE
    server string = Fathomline Shore Relay
    netbios name = SHORERELAY
    security = user
    map to guest = Bad User
    guest account = nobody
    log level = 0
    server signing = disabled
    client signing = disabled
    ntlm auth = ntlmv2-only

[dropbox]
    path = /srv/shares/dropbox
    guest ok = yes
    browseable = yes
    read only = no
    writable = yes
    force user = svc_filecheck
    create mask = 0644
    directory mask = 0755

[svc-private]
    path = /srv/shares/svc-private
    guest ok = no
    browseable = no
    read only = yes
    valid users = svc_filecheck
EOF

sudo tee /srv/shares/dropbox/readme.txt >/dev/null <<EOF
Maintenance Ticket Dropbox
==========================
Drop a *.ticket file in queue/ to ask the File-Check Validator to
confirm a path exists before a maintenance job runs. The validator
polls this queue every few seconds, running as FATHOMLINE\\svc_filecheck.

Ticket format (plain text, one line):
    PATH: \\\\<host>[:<port>]\\<share>\\<file>

The validator opens whatever UNC path you give it. Processed tickets
move to processed/, and processed/confirmation.txt gets updated with
the result of the most recent run.

flag4=$(flag 4)
EOF

sudo tee /srv/shares/svc-private/engineering_notes.txt >/dev/null <<EOF
Engineering Notes -- svc_filecheck private drop
================================================
If you can read this, you authenticated as FATHOMLINE\\svc_filecheck --
either by cracking its NTLMv2 response, or by relaying a live
authentication attempt onto this share without ever knowing the
password at all.

flag6=$(flag 6)
EOF

sudo chmod -R a+rX /srv/shares/dropbox
sudo chmod 1777 /srv/shares/dropbox/queue /srv/shares/dropbox/processed
sudo chown -R svc_filecheck:svc_filecheck /srv/shares/svc-private
sudo chmod 750 /srv/shares/svc-private

echo "== svc_filecheck's home: SSH foothold (flag 7) + GTFOBins hint (flag 8) =="
HOME_DIR="/home/svc_filecheck"
flag 7 | sudo tee "$HOME_DIR/user.txt" >/dev/null
sudo tee "$HOME_DIR/notes.txt" >/dev/null <<EOF
To-do:
- Ask IT why this account's password has never rotated. (It won't.)
- IT gave this account passwordless sudo on 'tar' years ago for
  log-rotation jobs and never got around to narrowing it.

Flag 8: $(flag 8)
EOF
sudo chown -R svc_filecheck:svc_filecheck "$HOME_DIR"
sudo chmod 755 "$HOME_DIR"
sudo chmod 600 "$HOME_DIR/user.txt"
sudo chmod 644 "$HOME_DIR/notes.txt"

echo "== sudoers: svc_filecheck may run 'tar' as root, no password =="
sudo tee /etc/sudoers.d/svc_filecheck >/dev/null <<'EOF'
svc_filecheck ALL=(ALL) NOPASSWD: /usr/bin/tar
EOF
sudo chmod 440 /etc/sudoers.d/svc_filecheck

echo "== Root-only content, reachable ONLY via the real tar GTFOBins escalation (flags 9-10) =="
sudo tee /var/log/shorerelay_ops.log >/dev/null <<EOF
[ops] DNS AXFR left wide open since the last re-cabling, never revisited
[ops] svc_filecheck password unchanged since onboarding, never rotated
[ops] File-Check Validator still blindly follows ticket UNC paths

Flag 9: $(flag 9)
EOF
sudo chown root:root /var/log/shorerelay_ops.log
sudo chmod 600 /var/log/shorerelay_ops.log

flag 10 | sudo tee /root/root.txt >/dev/null
sudo chmod 600 /root/root.txt

echo "== Installing the File-Check Validator (forced-auth watcher) as a systemd service =="
sudo cp /tmp/watcher.py /opt/watcher.py
sudo chmod +x /opt/watcher.py
sudo tee /etc/systemd/system/filecheck-validator.service >/dev/null <<EOF
[Unit]
Description=Fathomline File-Check Validator
After=network.target smbd.service

[Service]
Type=simple
Environment=SVC_PASSWORD=${SVC_PASSWORD}
Environment=FLAG5=$(flag 5)
ExecStart=/usr/bin/python3 /opt/watcher.py
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload
sudo systemctl enable filecheck-validator
sudo systemctl restart filecheck-validator

echo "== Enabling SSH password auth for svc_filecheck only (everyone else stays key-only) =="
sudo tee /etc/ssh/sshd_config.d/90-svc-filecheck-password-auth.conf >/dev/null <<'EOF'
Match User svc_filecheck
    PasswordAuthentication yes
EOF
sudo chmod 644 /etc/ssh/sshd_config.d/90-svc-filecheck-password-auth.conf
sudo sshd -t

echo "== Restarting services =="
sudo systemctl restart named || sudo systemctl restart bind9
sudo systemctl enable named || sudo systemctl enable bind9
sudo systemctl restart smbd nmbd
sudo systemctl enable smbd nmbd

# Same sshd socket-activation gotcha seen on other boxes' VM builds:
# kill any stray listener before restarting, or roughly half of new
# connections can be served by a stale process running an old sshd_config.
sudo pkill -9 -f 'sshd: /usr/sbin/sshd -D \[listener\]' 2>/dev/null || true
sleep 1
sudo systemctl restart ssh
sudo systemctl enable ssh

echo "Done."
