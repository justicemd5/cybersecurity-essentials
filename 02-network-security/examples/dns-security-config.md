# Example: DNS Security Hardening Guide

## Purpose

Provide a comprehensive DNS security hardening configuration for both recursive resolvers and authoritative servers, covering DNSSEC, DNS-over-TLS, response rate limiting, and monitoring.

## Explanation

DNS is foundational infrastructure — almost every network action begins with a DNS query. A compromised DNS resolver can redirect users to malicious sites, exfiltrate data via DNS tunneling, or enable man-in-the-middle attacks. This guide hardens both the resolver and authoritative server sides.

---

## Threat Model for DNS

```mermaid
flowchart TD
    A[DNS Threats] --> B[Cache Poisoning]
    A --> C[DNS Tunneling / Exfiltration]
    A --> D[DDoS Amplification]
    A --> E[Zone Transfer Leakage]
    A --> F[Typosquatting / Homograph]
    A --> G[DNS Hijacking]

    B --> B1["Inject false A/AAAA records<br/>Redirect users to attacker IP"]
    C --> C1["Encode data in DNS queries<br/>Bypass firewall via port 53"]
    D --> D1["Abuse open resolvers for<br/>reflection/amplification attacks"]
    E --> E1["Attacker enumerates all<br/>hostnames in a zone"]
    F --> F1["Register lookalike domains<br/>for phishing campaigns"]
    G --> G1["Modify registrar settings<br/>or compromise resolver"]
```

---

## 1. Recursive Resolver Hardening (BIND 9)

### /etc/bind/named.conf.options

```
// Purpose: Harden BIND 9 recursive resolver
// This configuration restricts who can query, enables DNSSEC validation,
// limits zone transfers, and implements response rate limiting.

options {
    directory "/var/cache/bind";

    // --- Access Control ---
    // Only allow queries from internal networks
    // An open resolver is a DDoS amplification weapon
    allow-query { 
        10.0.0.0/8;
        172.16.0.0/12;
        192.168.0.0/16;
        localhost;
    };

    // Disable recursion for external queries
    // Recursive resolvers should never be internet-facing
    allow-recursion {
        10.0.0.0/8;
        172.16.0.0/12;
        192.168.0.0/16;
        localhost;
    };

    // --- DNSSEC Validation ---
    // Validate DNSSEC signatures on all responses
    // Rejects responses with invalid or missing signatures for signed zones
    dnssec-validation auto;

    // --- Zone Transfer Restrictions ---
    // Never allow zone transfers by default
    // Override per-zone for legitimate secondary servers
    allow-transfer { none; };

    // --- Version Hiding ---
    // Don't reveal BIND version (used in targeted exploits)
    version "not disclosed";

    // --- Response Rate Limiting ---
    // Mitigate DNS amplification attacks
    rate-limit {
        responses-per-second 10;    // Max 10 identical responses/sec to same client
        window 5;                   // 5-second sliding window
        slip 2;                     // Send truncated response every 2nd dropped query
        // slip causes legitimate clients to retry over TCP
    };

    // --- Query Logging ---
    // Enable for security monitoring (disable in high-traffic environments
    // or send to dedicated log infrastructure)
    querylog yes;

    // --- Minimize Information Leakage ---
    // Don't send additional section data that wasn't requested
    minimal-responses yes;

    // --- Forwarding (if using upstream resolvers) ---
    // Forward to trusted upstream resolvers over TLS
    // forwarders {
    //     1.1.1.1;        // Cloudflare
    //     8.8.8.8;        // Google
    // };
    // forward only;

    // --- Disable Unused Features ---
    // No dynamic updates unless explicitly needed
    allow-update { none; };

    // Listen only on internal interfaces
    listen-on { 10.0.0.2; 127.0.0.1; };
    listen-on-v6 { none; };
};

// --- Logging Configuration ---
logging {
    channel security_log {
        file "/var/log/bind/security.log" versions 10 size 50m;
        severity info;
        print-time yes;
        print-category yes;
    };

    channel query_log {
        file "/var/log/bind/queries.log" versions 5 size 100m;
        severity info;
        print-time yes;
    };

    category security { security_log; };
    category queries { query_log; };
};
```

---

## 2. Response Policy Zones (RPZ) — Blocking Malicious Domains

RPZ allows your resolver to block queries to known-malicious domains:

```
// In named.conf — add RPZ zone
zone "rpz.local" {
    type master;
    file "/etc/bind/rpz.local.zone";
    allow-query { none; };    // RPZ data is internal
    allow-transfer { none; };
};

// Enable RPZ in options
options {
    response-policy {
        zone "rpz.local";
    };
};
```

### RPZ Zone File (/etc/bind/rpz.local.zone)

```
; Purpose: Block known malicious domains at the DNS level
; Update this zone with threat intelligence feeds
; Sources: abuse.ch, PhishTank, AlienVault OTX

$TTL 300
@   IN  SOA localhost. admin.localhost. (
        2026020701  ; Serial (YYYYMMDDNN)
        3600        ; Refresh
        600         ; Retry
        86400       ; Expire
        300         ; Minimum TTL
    )
    IN  NS  localhost.

; Block known malware C2 domains — returns NXDOMAIN
malware-c2-example.com          CNAME .
evil-phishing-site.net          CNAME .
cryptominer-pool.xyz            CNAME .

; Redirect suspicious domains to internal warning page
; (sinkhole approach — useful for detecting infected hosts)
suspicious-domain.com           A       10.0.0.100
; 10.0.0.100 serves a "This domain was blocked" page
; and logs the requesting client IP for investigation

; Block entire TLDs known for abuse (use sparingly)
; *.tk                           CNAME .
; *.ml                           CNAME .
```

---

## 3. DNS-over-TLS (DoT) Configuration

Encrypt DNS queries between clients and resolver to prevent eavesdropping:

### Using Unbound as a DoT Forwarder

```yaml
# /etc/unbound/unbound.conf
# Purpose: Configure Unbound as a DNS-over-TLS forwarding resolver
# This encrypts all DNS queries leaving your network

server:
    interface: 10.0.0.2
    port: 53
    access-control: 10.0.0.0/8 allow
    access-control: 0.0.0.0/0 refuse

    # DNSSEC validation
    auto-trust-anchor-file: "/var/lib/unbound/root.key"
    val-clean-additional: yes

    # Privacy: minimize query name sent to authoritative servers
    qname-minimisation: yes

    # Hardening
    hide-identity: yes
    hide-version: yes
    harden-glue: yes
    harden-dnssec-stripped: yes
    harden-referral-path: yes

    # Rate limiting
    ip-ratelimit: 100

    # Logging
    log-queries: yes
    logfile: "/var/log/unbound/queries.log"

# Forward all queries over TLS to trusted upstream
forward-zone:
    name: "."
    forward-tls-upstream: yes
    # Cloudflare DNS over TLS
    forward-addr: 1.1.1.1@853#cloudflare-dns.com
    forward-addr: 1.0.0.1@853#cloudflare-dns.com
    # Google DNS over TLS
    forward-addr: 8.8.8.8@853#dns.google
    forward-addr: 8.8.4.4@853#dns.google
```

---

## 4. DNS Monitoring Queries

### Detect DNS Tunneling

```bash
# Find domains with unusually high query volume
# DNS tunneling generates many queries to the same domain

# Using tcpdump to capture DNS traffic
tcpdump -i eth0 -nn port 53 -w /tmp/dns_capture.pcap

# Analyze with tshark — find top queried domains
tshark -r /tmp/dns_capture.pcap -T fields \
    -e dns.qry.name -Y "dns.flags.response == 0" | \
    awk -F. '{print $(NF-1)"."$NF}' | \
    sort | uniq -c | sort -rn | head -20

# Look for:
# - Single domain with thousands of queries
# - Long subdomain names (>50 chars) — data encoded in labels
# - High ratio of TXT record queries

# Detect long DNS queries (potential tunneling)
tshark -r /tmp/dns_capture.pcap -T fields \
    -e dns.qry.name -Y "dns.flags.response == 0" | \
    awk '{if (length($0) > 60) print length($0), $0}' | \
    sort -rn | head -20
```

### Monitor for Zone Transfer Attempts

```bash
# Alert on AXFR (zone transfer) queries from unauthorized sources
# These should only come from legitimate secondary DNS servers
tcpdump -i eth0 -nn 'tcp dst port 53' -A | grep -i 'AXFR'
```

---

## 5. DNSSEC Validation Testing

```bash
# Verify DNSSEC is working on your resolver
dig @10.0.0.2 example.com +dnssec +short

# Test with a known DNSSEC-signed domain
dig @10.0.0.2 dnssec-tools.org +dnssec

# Look for 'ad' flag in response (Authenticated Data)
dig @10.0.0.2 example.com +dnssec | grep flags
# Expected: flags: qr rd ra ad;  (ad = DNSSEC validated)

# Test with a deliberately broken DNSSEC domain
dig @10.0.0.2 dnssec-failed.org
# Expected: SERVFAIL (resolver rejects invalid DNSSEC)
```

---

## Expected Outcome

After implementing this DNS security configuration:

1. **Cache poisoning mitigated** — DNSSEC validates all responses from signed zones
2. **Amplification attacks prevented** — Resolver only serves internal clients; rate limiting in place
3. **DNS tunneling detectable** — Query logging and monitoring identify anomalous patterns
4. **Malicious domains blocked** — RPZ prevents resolution of known-bad domains
5. **Query privacy improved** — DNS-over-TLS encrypts queries to upstream resolvers
6. **Zone enumeration prevented** — Zone transfers restricted to authorized secondaries

## Common Pitfalls

- **Open resolver** — A DNS resolver accessible from the internet is a DDoS weapon. Never expose port 53 to the internet unless you're running an authoritative server.
- **Ignoring DNS logs** — DNS logs are a gold mine for threat detection. Forward them to your SIEM.
- **Stale RPZ data** — Threat intelligence feeds must be updated regularly (daily minimum).
- **Breaking DNSSEC** — Misconfigured DNSSEC can cause resolution failures. Test thoroughly before enabling validation.
