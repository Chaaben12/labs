#!/bin/bash
# Verification script — prints system state before/after hardening.
# Free tools only: df, free, ss, ip, ufw, grep, sshd_config.

set -euo pipefail

MODE="${1:-current}"

echo "=== $MODE ==="

# Disk usage
echo "Disk:"
df -h / | tail -1 | awk '{print "  ", $1, $2, $3, $4, $5, $6}'

# Memory usage
echo "Memory:"
free -h | awk '/Mem:/ {print "  total:", $2, " used:", $3, " free:", $4}'

# SSH configuration
echo "SSH:"
if [ -f /etc/ssh/sshd_config ]; then
  ROOT_LOGIN=$(grep "^PermitRootLogin" /etc/ssh/sshd_config 2>/dev/null | awk '{print $2}' || echo "not set")
  PASS_AUTH=$(grep "^PasswordAuthentication" /etc/ssh/sshd_config 2>/dev/null | awk '{print $2}' || echo "not set")
  echo "  PermitRootLogin: $ROOT_LOGIN"
  echo "  PasswordAuthentication: $PASS_AUTH"
else
  echo "  sshd_config not found"
fi

# UFW status
echo "Firewall:"
if command -v ufw >/dev/null 2>&1; then
  ufw status 2>/dev/null | sed 's/^/  /' || echo "  UFW not active"
else
  echo "  UFW not installed"
fi

# Listening ports
echo "Listening ports:"
if command -v ss >/dev/null 2>&1; then
  ss -tlnp 2>/dev/null | awk 'NR>1 {print "  ", $4}' || echo "  none"
elif command -v netstat >/dev/null 2>&1; then
  netstat -tlnp 2>/dev/null | awk 'NR>2 {print "  ", $4}' || echo "  none"
else
  echo "  no port tool available"
fi

echo "=== end ==="