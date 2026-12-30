#!/bin/bash
# Linux Hardening Script — synthetic lab only
# Run as root or with sudo.
# Free tools only: UFW, OpenSSH, standard Linux utilities.

set -euo pipefail

echo "[harden] Starting system hardening..."

# 1. Update package lists
apt-get update -y

# 2. Install UFW if not present
if ! command -v ufw >/dev/null 2>&1; then
  apt-get install -y ufw
fi

# 3. Configure UFW: deny incoming, allow essential ports only
ufw default deny incoming
ufw default allow outgoing
ufw allow 22/tcp   comment 'SSH'
ufw allow 80/tcp   comment 'HTTP'
ufw allow 443/tcp  comment 'HTTPS'
ufw --force enable

# 4. Harden SSH configuration
SSH_CONFIG="/etc/ssh/sshd_config"

if [ -f "$SSH_CONFIG" ]; then
  # Backup original
  cp "$SSH_CONFIG" "${SSH_CONFIG}.bak.$(date +%s)" 2>/dev/null || true

  # Disable root login
  if grep -q "^PermitRootLogin" "$SSH_CONFIG"; then
    sed -i 's/^PermitRootLogin.*/PermitRootLogin no/' "$SSH_CONFIG"
  else
    echo "PermitRootLogin no" >> "$SSH_CONFIG"
  fi

  # SECURITY CHECK: Verify SSH public key exists before disabling password auth
  # This prevents locking out the user if no key-based auth is configured.
  SSH_KEY_FOUND=false
  for key_path in /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys; do
    if [ -f "$key_path" ] && [ -s "$key_path" ]; then
      SSH_KEY_FOUND=true
      break
    fi
  done

  if [ "$SSH_KEY_FOUND" = false ]; then
    echo "[WARN] No SSH public key found in authorized_keys. Skipping PasswordAuthentication=no to avoid lockout." >&2
  else
    # Disable password authentication (safe: key-based auth is available)
    if grep -q "^PasswordAuthentication" "$SSH_CONFIG"; then
      sed -i 's/^PasswordAuthentication.*/PasswordAuthentication no/' "$SSH_CONFIG"
    else
      echo "PasswordAuthentication no" >> "$SSH_CONFIG"
    fi
  fi

  # Restart SSH service if available
  if systemctl list-unit-files 2>/dev/null | grep -q ssh; then
    systemctl restart ssh || systemctl restart sshd || true
  fi
fi

# 5. Set restrictive permissions on sensitive files
chmod 600 /etc/ssh/sshd_config 2>/dev/null || true
chmod 600 /etc/ufw/ufw.conf 2>/dev/null || true

echo "[harden] Hardening complete."