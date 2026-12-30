# Linux Hardening Lab

**Goal:** Practise Linux CLI, troubleshooting, and hardening (P1 skill: Linux CLI, troubleshooting, hardening).
**Environment:** WSL2 Ubuntu or GitHub Actions `ubuntu-latest` — free tools only.
**Data:** Synthetic only. No real personal data.

## What this lab does

1. `harden.sh` — applies basic hardening:
   - Updates package lists
   - Installs and configures UFW (deny incoming, allow SSH/HTTP/HTTPS only)
   - Hardens SSH: key-only authentication, disable root login, disable password auth
   - Sets restrictive file permissions on sensitive files
2. `verify.sh` — runs before/after checks and prints:
   - Disk and memory usage (`df`, `free`)
   - Listening ports (`ss`, `ip`)
   - SSH config status (`PermitRootLogin`, `PasswordAuthentication`)
   - UFW status (`ufw status`)

## Files

| File | Purpose |
|------|---------|
| `harden.sh` | Hardening script (run as root/sudo) |
| `verify.sh` | Before/after verification script |
| `README.md` | This file |

## How to run

```bash
# 1. Run verification BEFORE hardening (baseline)
sudo bash verify.sh --before

# 2. Apply hardening
sudo bash harden.sh

# 3. Run verification AFTER hardening
sudo bash verify.sh --after
```

## Expected output

`verify.sh` prints sections like:

```
=== BEFORE HARDENING ===
Disk: /dev/sda1  50G  20G  30G  40% /
Memory: 1024M total, 512M used, 256M free
SSH PermitRootLogin: yes
SSH PasswordAuthentication: yes
UFW Status: inactive
Listening ports: 22/tcp, 80/tcp

=== AFTER HARDENING ===
Disk: /dev/sda1  50G  20G  30G  40% /
Memory: 1024M total, 512M used, 256M free
SSH PermitRootLogin: no
SSH PasswordAuthentication: no
UFW Status: active
Listening ports: 22/tcp, 80/tcp, 443/tcp
```

## Security notes

- Never hardcode real SSH keys or passwords in this repo.
- All examples use synthetic data only.
- Run `harden.sh` only on systems you own or have permission to modify.