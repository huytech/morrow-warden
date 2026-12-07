#!/usr/bin/env bash
set -Eeuo pipefail
[[ $EUID -eq 0 ]] || { echo "Run as root." >&2; exit 1; }
ENV_FILE=/etc/morrow-warden/web.env
[[ -f "$ENV_FILE" ]] || { echo "Morrow Warden web configuration was not found." >&2; exit 1; }
read -r -s -p "New admin password: " PASSWORD
echo
read -r -s -p "Confirm password: " CONFIRM
echo
[[ "$PASSWORD" == "$CONFIRM" ]] || { echo "Passwords do not match." >&2; exit 1; }
(( ${#PASSWORD} >= 10 )) || { echo "Password must contain at least 10 characters." >&2; exit 1; }
HASH="$(python3 - "$PASSWORD" <<'PY'
import base64, hashlib, os, sys
salt = os.urandom(16)
key = hashlib.scrypt(sys.argv[1].encode(), salt=salt, n=131072, r=8, p=1, dklen=32, maxmem=256 * 1024 * 1024)
b64 = lambda value: base64.urlsafe_b64encode(value).decode().rstrip('=')
print(f"scrypt$131072$8$1${b64(salt)}$32${b64(key)}")
PY
)"
SESSION_SECRET="$(openssl rand -hex 32)"
python3 - "$ENV_FILE" "$HASH" "$SESSION_SECRET" <<'PY'
from pathlib import Path
import sys
path = Path(sys.argv[1])
password_hash = sys.argv[2]
session_secret = sys.argv[3]
lines = path.read_text().splitlines()
replacements = {
    "WARDEN_ADMIN_PASSWORD_HASH": password_hash,
    "WARDEN_SESSION_SECRET": session_secret,
}
updated = []
for line in lines:
    key = line.split("=", 1)[0]
    updated.append(f"{key}={replacements[key]}" if key in replacements else line)
path.write_text("\n".join(updated) + "\n")
PY
chmod 0600 "$ENV_FILE"
systemctl restart morrow-warden-web.service
echo "Admin password updated. Existing browser sessions were revoked."
