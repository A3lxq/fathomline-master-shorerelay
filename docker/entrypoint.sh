#!/bin/bash
set -e

: "${CTF_SECRET:?CTF_SECRET must be set}"
export CTF_SECRET

flag() { python3 /opt/generate_flags.py "$1"; }

# Weak/dictionary password, intentionally never leaked anywhere in-band
# (not in DNS, not in any SMB share) -- the only ways to learn it are to
# capture svc_filecheck's NTLM authentication (forced via the dropbox
# ticket queue) and either relay it live or crack it offline.
SVC_PASSWORD="Harbor2024!"

echo "[*] Initializing Fathomline Shore Relay server..."

# --- svc_filecheck account (SMB, the coerced-client identity, and the --
# --- SSH foothold once you have the real password) ---------------------
if ! id svc_filecheck &>/dev/null; then
    useradd -m -s /bin/bash svc_filecheck
fi
echo "svc_filecheck:${SVC_PASSWORD}" | chpasswd
mkdir -p /var/lib/samba/private
printf '%s\n%s\n' "${SVC_PASSWORD}" "${SVC_PASSWORD}" | smbpasswd -s -a svc_filecheck

mkdir -p /run/sshd

# --- DNS zone: flags 1-3 substituted into TXT records --------------------
sed -e "s/FLAG1_PLACEHOLDER/$(flag 1)/" \
    -e "s/FLAG2_PLACEHOLDER/$(flag 2)/" \
    -e "s/FLAG3_PLACEHOLDER/$(flag 3)/" \
    /etc/bind/db.fathomline.internal.template > /etc/bind/db.fathomline.internal
chown root:bind /etc/bind/db.fathomline.internal 2>/dev/null || chown root:root /etc/bind/db.fathomline.internal

# --- Dropbox share (flag 4) + svc-private share (flag 6) -----------------
mkdir -p /srv/shares/dropbox/queue /srv/shares/dropbox/processed /srv/shares/svc-private
sed -i "s/FLAG4_PLACEHOLDER/$(flag 4)/" /srv/shares/dropbox/readme.txt
sed -i "s/FLAG6_PLACEHOLDER/$(flag 6)/" /srv/shares/svc-private/engineering_notes.txt
chmod -R a+rX /srv/shares/dropbox
chmod 1777 /srv/shares/dropbox/queue /srv/shares/dropbox/processed
chown -R svc_filecheck:svc_filecheck /srv/shares/svc-private
chmod 750 /srv/shares/svc-private

# --- svc_filecheck's home: SSH foothold (flag 7) + GTFOBins hint (flag 8) -
HOME_DIR="/home/svc_filecheck"
echo "$(flag 7)" > "$HOME_DIR/user.txt"
cat << EOF > "$HOME_DIR/notes.txt"
To-do:
- Ask IT why this account's password has never rotated. (It won't.)
- IT gave this account passwordless sudo on 'tar' years ago for
  log-rotation jobs and never got around to narrowing it.

Flag 8: $(flag 8)
EOF
chown -R svc_filecheck:svc_filecheck "$HOME_DIR"
chmod 600 "$HOME_DIR/user.txt"
chmod 644 "$HOME_DIR/notes.txt"

# --- sudoers: svc_filecheck may run 'tar' as root, no password -----------
cat << 'EOF' > /etc/sudoers.d/svc_filecheck
svc_filecheck ALL=(ALL) NOPASSWD: /usr/bin/tar
EOF
chmod 440 /etc/sudoers.d/svc_filecheck

# --- Root-only log, reachable via the 'tar' GTFOBins escape (flag 9) -----
mkdir -p /var/log
cat << EOF > /var/log/shorerelay_ops.log
[ops] DNS AXFR left wide open since the last re-cabling, never revisited
[ops] svc_filecheck password unchanged since onboarding, never rotated
[ops] File-Check Validator still blindly follows ticket UNC paths

Flag 9: $(flag 9)
EOF
chown root:root /var/log/shorerelay_ops.log
chmod 600 /var/log/shorerelay_ops.log

# --- Final root flag -------------------------------------------------------
echo "$(flag 10)" > /root/root.txt
chmod 600 /root/root.txt

ssh-keygen -A

echo "[*] Configuring bind9..."
service named start || /usr/sbin/named -u bind -c /etc/bind/named.conf &

echo "[*] Starting the File-Check Validator (forced-auth watcher)..."
SVC_PASSWORD="$SVC_PASSWORD" FLAG5="$(flag 5)" python3 /opt/watcher.py &

echo "[*] Starting Samba..."
service smbd start
service nmbd start

exec /usr/sbin/sshd -D -e
