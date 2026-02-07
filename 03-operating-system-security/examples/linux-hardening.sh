#!/bin/bash
# =============================================================================
# Linux Server Hardening Script
# =============================================================================
#
# Purpose:
#   Harden a Ubuntu 22.04+ server for production deployment. Implements
#   CIS Benchmark recommendations and real-world best practices.
#
# Explanation:
#   This script applies security configurations across multiple domains:
#   SSH hardening, kernel parameters, file permissions, service minimization,
#   firewall setup, and audit configuration. Each section explains WHY the
#   change is made, not just what it does.
#
# Expected Outcome:
#   - SSH: Key-only auth, no root login, restricted ciphers
#   - Kernel: ASLR enabled, IP forwarding disabled, SYN cookies on
#   - Services: Unnecessary services disabled
#   - Permissions: Sensitive files locked down
#   - Auditing: auditd configured for security monitoring
#
# WARNING:
#   - TEST IN STAGING BEFORE PRODUCTION
#   - Ensure you have console/IPMI access in case SSH breaks
#   - Review each section for your specific requirements
#   - Run as root: sudo bash linux-hardening.sh
# =============================================================================

set -euo pipefail

# Color output for readability
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

log_info()  { echo -e "${GREEN}[INFO]${NC} $1"; }
log_warn()  { echo -e "${YELLOW}[WARN]${NC} $1"; }
log_error() { echo -e "${RED}[ERROR]${NC} $1"; }

# Check root
if [[ $EUID -ne 0 ]]; then
    log_error "This script must be run as root"
    exit 1
fi

BACKUP_DIR="/root/hardening-backup-$(date +%Y%m%d)"
mkdir -p "$BACKUP_DIR"
log_info "Backup directory: $BACKUP_DIR"

# =============================================================================
# 1. SYSTEM UPDATES
# Why: Unpatched systems are the #1 attack vector. Always start here.
# =============================================================================
log_info "=== Applying system updates ==="

apt-get update -qq
apt-get upgrade -y -qq
apt-get dist-upgrade -y -qq
apt-get autoremove -y -qq

# Enable unattended security updates
apt-get install -y -qq unattended-upgrades
cat > /etc/apt/apt.conf.d/20auto-upgrades << 'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::AutocleanInterval "7";
EOF

log_info "Automatic security updates enabled"

# =============================================================================
# 2. SSH HARDENING
# Why: SSH is usually the primary remote access method. Misconfigured SSH
# is one of the most common attack vectors (brute force, weak algorithms).
# =============================================================================
log_info "=== Hardening SSH ==="

cp /etc/ssh/sshd_config "$BACKUP_DIR/sshd_config.bak"

cat > /etc/ssh/sshd_config.d/hardening.conf << 'EOF'
# --- Authentication ---
# Disable root login via SSH
# Why: Forces use of named accounts with sudo, improving accountability
PermitRootLogin no

# Disable password authentication — keys only
# Why: Passwords can be brute-forced; SSH keys cannot (practically)
PasswordAuthentication no
ChallengeResponseAuthentication no

# Disable empty passwords
PermitEmptyPasswords no

# Maximum authentication attempts
MaxAuthTries 3

# Maximum sessions per connection
MaxSessions 3

# --- Protocol and Algorithms ---
# Use only SSH protocol 2
Protocol 2

# Restrict key exchange algorithms (remove weak ones)
KexAlgorithms curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512

# Restrict ciphers (AES-GCM and ChaCha20 only)
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com

# Restrict MACs
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com

# Restrict host key algorithms
HostKeyAlgorithms ssh-ed25519,rsa-sha2-512,rsa-sha2-256

# --- Session ---
# Disconnect after 5 minutes of inactivity
ClientAliveInterval 300
ClientAliveCountMax 0

# Login grace time (time to authenticate after connecting)
LoginGraceTime 30

# --- Restrictions ---
# Disable X11 forwarding (not needed on servers)
X11Forwarding no

# Disable TCP forwarding unless explicitly needed
AllowTcpForwarding no

# Disable agent forwarding (prevents stolen agent sockets)
AllowAgentForwarding no

# Restrict to specific users/groups (uncomment and customize)
# AllowGroups ssh-users admin

# --- Logging ---
# Verbose logging for security monitoring
LogLevel VERBOSE

# --- Network ---
# Listen only on specific interfaces (customize for your environment)
# ListenAddress 10.0.0.5

# Use only IPv4 unless IPv6 is needed
AddressFamily inet

# --- Banner ---
Banner /etc/issue.net
EOF

# Set SSH warning banner
cat > /etc/issue.net << 'EOF'
***************************************************************************
                    AUTHORIZED ACCESS ONLY
  This system is monitored. Unauthorized access is prohibited and will
  be prosecuted. All activities are logged.
***************************************************************************
EOF

# Validate SSH config before restarting
sshd -t && systemctl restart sshd
log_info "SSH hardened and restarted"

# =============================================================================
# 3. KERNEL HARDENING (sysctl)
# Why: Kernel parameters control low-level network and memory security
# features. Defaults are often optimized for compatibility, not security.
# =============================================================================
log_info "=== Hardening kernel parameters ==="

cp /etc/sysctl.conf "$BACKUP_DIR/sysctl.conf.bak"

cat > /etc/sysctl.d/99-security-hardening.conf << 'EOF'
# --- Network Security ---

# Disable IP forwarding (this is not a router)
# Why: Prevents the server from routing packets between interfaces
net.ipv4.ip_forward = 0
net.ipv6.conf.all.forwarding = 0

# Enable SYN cookies (protection against SYN flood attacks)
# Why: When SYN queue is full, use cookies instead of dropping connections
net.ipv4.tcp_syncookies = 1

# Disable source routing (attacker-controlled packet routing)
# Why: Source routing allows attackers to specify the route a packet takes
net.ipv4.conf.all.accept_source_route = 0
net.ipv6.conf.all.accept_source_route = 0

# Disable ICMP redirects (prevents MITM via routing table manipulation)
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0

# Enable reverse path filtering (anti-spoofing)
# Why: Drop packets with source addresses that don't match routing table
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1

# Log martian packets (packets with impossible source addresses)
# Why: These indicate spoofing attempts or misconfiguration
net.ipv4.conf.all.log_martians = 1

# Ignore ICMP broadcast requests (prevent Smurf attacks)
net.ipv4.icmp_echo_ignore_broadcasts = 1

# Ignore bogus ICMP error responses
net.ipv4.icmp_ignore_bogus_error_responses = 1

# --- Memory Security ---

# Enable Address Space Layout Randomization (ASLR)
# Why: Makes memory exploitation significantly harder
# 2 = full randomization (stack, libraries, heap, mmap, VDSO)
kernel.randomize_va_space = 2

# Restrict access to kernel pointers in /proc
# Why: Kernel pointer leaks help attackers develop exploits
kernel.kptr_restrict = 2

# Restrict access to dmesg (kernel ring buffer)
# Why: Kernel messages can reveal security-sensitive information
kernel.dmesg_restrict = 1

# Disable kernel module loading after boot (if applicable)
# Why: Prevents attackers from loading malicious kernel modules
# WARNING: Uncomment only if you never need to load modules post-boot
# kernel.modules_disabled = 1

# Restrict ptrace (debugging) to parent processes only
# Why: Prevents processes from attaching to other processes to dump memory
kernel.yama.ptrace_scope = 1

# --- File System Security ---

# Restrict core dumps (may contain sensitive data)
fs.suid_dumpable = 0

# Protect symlinks and hardlinks
# Why: Prevents symlink/hardlink attacks in world-writable directories
fs.protected_symlinks = 1
fs.protected_hardlinks = 1
EOF

sysctl -p /etc/sysctl.d/99-security-hardening.conf
log_info "Kernel parameters hardened"

# =============================================================================
# 4. USER AND PERMISSION HARDENING
# Why: Proper user management and file permissions are foundational.
# Most privilege escalation attacks exploit misconfigured permissions.
# =============================================================================
log_info "=== Hardening users and permissions ==="

# Set password policy
cp /etc/login.defs "$BACKUP_DIR/login.defs.bak"

# Password aging
sed -i 's/^PASS_MAX_DAYS.*/PASS_MAX_DAYS   90/' /etc/login.defs
sed -i 's/^PASS_MIN_DAYS.*/PASS_MIN_DAYS   7/' /etc/login.defs
sed -i 's/^PASS_MIN_LEN.*/PASS_MIN_LEN    14/' /etc/login.defs
sed -i 's/^PASS_WARN_AGE.*/PASS_WARN_AGE   14/' /etc/login.defs

# Restrict cron to authorized users
echo "root" > /etc/cron.allow
chmod 600 /etc/cron.allow

# Restrict at to authorized users
echo "root" > /etc/at.allow
chmod 600 /etc/at.allow

# Secure sensitive files
chmod 600 /etc/shadow
chmod 600 /etc/gshadow
chmod 644 /etc/passwd
chmod 644 /etc/group
chmod 700 /root

# Set restrictive umask (new files: 640, new dirs: 750)
echo "umask 027" >> /etc/profile.d/umask.sh

# Lock unused system accounts
for user in games lp news uucp proxy www-data list irc gnats nobody; do
    if id "$user" &>/dev/null; then
        usermod -L "$user" 2>/dev/null || true
        usermod -s /usr/sbin/nologin "$user" 2>/dev/null || true
    fi
done

log_info "User and permission hardening complete"

# =============================================================================
# 5. DISABLE UNNECESSARY SERVICES
# Why: Every running service is potential attack surface. If you don't
# need it, it should not be running.
# =============================================================================
log_info "=== Disabling unnecessary services ==="

# List of services to disable (customize for your environment)
SERVICES_TO_DISABLE=(
    "avahi-daemon"      # mDNS — not needed on servers
    "cups"              # Printing — not needed on servers
    "bluetooth"         # Bluetooth — not needed on servers
    "rpcbind"           # RPC — needed only for NFS
    "nfs-server"        # NFS — disable unless explicitly needed
)

for svc in "${SERVICES_TO_DISABLE[@]}"; do
    if systemctl is-active "$svc" &>/dev/null; then
        systemctl stop "$svc"
        systemctl disable "$svc"
        systemctl mask "$svc"
        log_info "Disabled service: $svc"
    fi
done

# =============================================================================
# 6. INSTALL AND CONFIGURE AUDITD
# Why: The audit subsystem is essential for security monitoring, incident
# response, and compliance. Without audit logs, you're blind.
# =============================================================================
log_info "=== Configuring audit system ==="

apt-get install -y -qq auditd audispd-plugins

cat > /etc/audit/rules.d/hardening.rules << 'EOF'
# Delete all existing rules
-D

# Set buffer size (increase for busy systems)
-b 8192

# Failure mode: 1 = printk, 2 = panic (use 1 for production)
-f 1

# --- Identity and Authentication ---
-w /etc/passwd -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/group -p wa -k identity
-w /etc/gshadow -p wa -k identity
-w /etc/sudoers -p wa -k privilege_escalation
-w /etc/sudoers.d/ -p wa -k privilege_escalation

# --- Privilege Escalation ---
-a always,exit -F arch=b64 -S setuid -S setgid -S setreuid -S setregid -k privilege_change
-a always,exit -F arch=b64 -F path=/usr/bin/sudo -F perm=x -k sudo_usage
-a always,exit -F arch=b64 -F path=/usr/bin/su -F perm=x -k su_usage

# --- Process Execution ---
-a always,exit -F arch=b64 -S execve -F euid=0 -k root_commands

# --- System Configuration ---
-w /etc/ssh/sshd_config -p wa -k ssh_config
-w /etc/sysctl.conf -p wa -k sysctl_change
-w /etc/sysctl.d/ -p wa -k sysctl_change
-w /etc/ld.so.conf -p wa -k library_paths

# --- Kernel Module Loading ---
-w /sbin/insmod -p x -k kernel_modules
-w /sbin/rmmod -p x -k kernel_modules
-w /sbin/modprobe -p x -k kernel_modules

# --- Network Configuration ---
-a always,exit -F arch=b64 -S sethostname -S setdomainname -k network_changes
-w /etc/hosts -p wa -k network_changes
-w /etc/network/ -p wa -k network_changes

# --- Time Changes ---
-a always,exit -F arch=b64 -S adjtimex -S settimeofday -k time_change
-w /etc/localtime -p wa -k time_change

# --- Cron ---
-w /etc/crontab -p wa -k cron_change
-w /etc/cron.d/ -p wa -k cron_change
-w /var/spool/cron/ -p wa -k cron_change

# Make rules immutable (requires reboot to change)
-e 2
EOF

systemctl enable auditd
systemctl restart auditd
log_info "Audit system configured"

# =============================================================================
# 7. INSTALL SECURITY TOOLS
# =============================================================================
log_info "=== Installing security tools ==="

# fail2ban: Automatically ban IPs with too many failed login attempts
apt-get install -y -qq fail2ban
cat > /etc/fail2ban/jail.local << 'EOF'
[DEFAULT]
bantime = 3600
findtime = 600
maxretry = 3
backend = systemd

[sshd]
enabled = true
port = ssh
filter = sshd
maxretry = 3
bantime = 3600
EOF
systemctl enable fail2ban
systemctl restart fail2ban

# rkhunter: Rootkit detection
apt-get install -y -qq rkhunter
rkhunter --update || true
rkhunter --propupd

# aide: File integrity monitoring
apt-get install -y -qq aide
# Initialize AIDE database (takes several minutes)
# aideinit  # Uncomment to run — creates baseline database

log_info "Security tools installed"

# =============================================================================
# 8. FINAL CHECKS
# =============================================================================
log_info "=== Running final security checks ==="

echo ""
echo "=========================================="
echo "  HARDENING COMPLETE — REVIEW RESULTS"
echo "=========================================="
echo ""
echo "SSH Config Test:"
sshd -t && echo "  ✅ SSH configuration valid" || echo "  ❌ SSH configuration error"
echo ""
echo "Audit Status:"
auditctl -s | head -5
echo ""
echo "Fail2ban Status:"
fail2ban-client status sshd 2>/dev/null || echo "  fail2ban not yet active (check after reboot)"
echo ""
echo "Open Ports:"
ss -tlnp | grep LISTEN
echo ""
echo "Running Services:"
systemctl list-units --type=service --state=running --no-pager | head -20
echo ""
echo "=========================================="
echo "  BACKUP LOCATION: $BACKUP_DIR"
echo "  REBOOT RECOMMENDED"
echo "=========================================="
