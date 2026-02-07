# 02 — Network Security

> Networks are the circulatory system of every organization. If you don't control what flows through them, you don't control your security posture.

---

## Learning Objectives

After completing this section, you will be able to:

- Explain TCP/IP fundamentals from a security perspective
- Design network segmentation that limits lateral movement
- Configure and interpret firewall rules
- Understand IDS/IPS operation and their limitations
- Identify and defend against common network attacks
- Secure DNS and VPN infrastructure

---

## 2.1 — TCP/IP Security Review

### The TCP/IP Model Through a Security Lens

Every layer of the TCP/IP stack has security implications:

```mermaid
graph TB
    subgraph "TCP/IP Layers — Security View"
        L4[Application Layer<br/>HTTP, DNS, SMTP, SSH]
        L3[Transport Layer<br/>TCP, UDP]
        L2[Network Layer<br/>IP, ICMP]
        L1[Link Layer<br/>Ethernet, ARP, Wi-Fi]
    end

    subgraph "Attacks Per Layer"
        A4[XSS, SQLi, DNS poisoning, SMTP relay abuse]
        A3[SYN flood, session hijacking, port scanning]
        A2[IP spoofing, ICMP tunneling, route injection]
        A1[ARP spoofing, MAC flooding, VLAN hopping]
    end

    subgraph "Defenses Per Layer"
        D4[WAF, TLS, DNSSEC, application firewalls]
        D3[SYN cookies, session encryption, port filtering]
        D2[Ingress/egress filtering, IPsec, ACLs]
        D1[802.1X, port security, private VLANs]
    end

    L4 --- A4 --- D4
    L3 --- A3 --- D3
    L2 --- A2 --- D2
    L1 --- A1 --- D1
```

### Key Protocol Vulnerabilities

| Protocol | Vulnerability | Impact | Mitigation |
|----------|-------------|--------|-----------|
| ARP | No authentication; ARP spoofing | MITM on local network | Dynamic ARP inspection, static ARP entries |
| TCP | Predictable sequence numbers; SYN floods | Session hijacking, DoS | SYN cookies, randomized ISN, rate limiting |
| DNS | Plaintext queries; cache poisoning | Traffic redirection, surveillance | DNSSEC, DNS-over-HTTPS/TLS, response validation |
| BGP | No built-in authentication | Route hijacking | RPKI, BGP session authentication |
| ICMP | Information disclosure; tunneling | Network reconnaissance, covert channels | Rate-limit ICMP; block unnecessary types |

---

## 2.2 — Network Segmentation

Segmentation divides a network into isolated zones, limiting what an attacker can reach after initial compromise.

### Segmentation Architecture

```mermaid
flowchart TB
    INET[Internet]

    subgraph "DMZ"
        WEB[Web Servers]
        PROXY[Reverse Proxy]
    end

    subgraph "Application Zone"
        APP[App Servers]
        API[API Services]
    end

    subgraph "Data Zone"
        DB[(Databases)]
        CACHE[Cache Layer]
    end

    subgraph "Management Zone"
        JUMP[Jump Box / Bastion]
        LOG[Log Collectors]
        MON[Monitoring]
    end

    subgraph "Corporate Zone"
        WS[Workstations]
        MAIL[Email Servers]
    end

    INET -->|443 only| PROXY
    PROXY --> WEB
    WEB -->|8080| APP
    APP -->|5432| DB
    APP -->|6379| CACHE
    JUMP -->|SSH 22| APP
    JUMP -->|SSH 22| DB
    APP -.->|syslog| LOG
    DB -.->|syslog| LOG
    WS -->|HTTPS| INET
    WS -->|HTTPS| APP
    MAIL --> INET

    style DB fill:#8B0000,color:#fff
    style CACHE fill:#8B0000,color:#fff
```

### Segmentation Rules

| Source Zone | Destination Zone | Allowed | Protocol/Port | Justification |
|------------|-----------------|:-------:|--------------|--------------|
| Internet | DMZ | ✅ | HTTPS/443 | Public web traffic |
| DMZ | Application | ✅ | HTTP/8080 | Reverse proxy to app |
| Application | Data | ✅ | PostgreSQL/5432, Redis/6379 | App-to-database |
| Management | All Internal | ✅ | SSH/22 | Admin access via bastion |
| Corporate | Application | ✅ | HTTPS/443 | Internal tools access |
| Data | Internet | ❌ | — | Database must never reach internet |
| DMZ | Data | ❌ | — | Web servers cannot directly access database |
| Corporate | Data | ❌ | — | Workstations cannot directly query databases |

---

## 2.3 — Firewalls

Firewalls filter traffic based on rules. They operate at different levels:

| Type | Layer | Inspects | Use Case |
|------|:-----:|---------|---------|
| Packet filter | 3-4 | IP, port, protocol | Basic perimeter filtering |
| Stateful firewall | 3-4 | Connection state + packet headers | Track established connections |
| Application firewall (WAF) | 7 | HTTP request content | SQL injection, XSS protection |
| Next-gen firewall (NGFW) | 3-7 | Deep packet inspection, user identity | Enterprise perimeter |

### Firewall Rule Design Principles

1. **Default deny** — Block everything, then allow specific traffic
2. **Least privilege** — Allow only required protocols/ports/sources
3. **Order matters** — Rules are evaluated top-to-bottom; first match wins
4. **Log denied traffic** — Essential for incident detection and troubleshooting
5. **Regular review** — Remove obsolete rules; rules accumulate like technical debt

---

## 2.4 — Intrusion Detection and Prevention Systems (IDS/IPS)

| Feature | IDS | IPS |
|---------|-----|-----|
| Mode | Passive (tap/mirror) | Inline |
| Action | Alert only | Alert + block |
| Risk | No availability impact | Can block legitimate traffic (false positives) |
| Placement | Network tap or SPAN port | Inline between segments |

### Detection Methods

- **Signature-based** — Match known attack patterns (fast, but blind to zero-days)
- **Anomaly-based** — Detect deviations from baseline behavior (catches unknowns, but noisy)
- **Protocol analysis** — Detect protocol violations (e.g., HTTP request that isn't valid HTTP)

### Limitations

IDS/IPS cannot protect against:
- Encrypted traffic (unless TLS is terminated before the sensor)
- Attacks that look like normal traffic (low-and-slow, living-off-the-land)
- Insider threats using legitimate credentials
- Zero-day exploits with no matching signature

---

## 2.5 — VPN Security

VPNs create encrypted tunnels for remote access or site-to-site connectivity.

| VPN Type | Protocol | Use Case | Consideration |
|---------|---------|---------|--------------|
| IPsec | IKEv2/IPsec | Site-to-site, remote access | Strong, complex configuration |
| WireGuard | WireGuard | Modern remote access | Simple, fast, small codebase |
| OpenVPN | TLS-based | Remote access | Flexible, wide compatibility |
| SSL VPN | TLS | Browser-based access | No client required, limited features |

### VPN Security Pitfalls

- **Split tunneling** — If enabled, corporate traffic goes through VPN but internet traffic goes direct. Attacker on local network can intercept non-VPN traffic.
- **Overly broad access** — VPN should not grant full network access. Apply network segmentation post-VPN connection.
- **Outdated protocols** — PPTP and L2TP without IPsec are broken. Use IKEv2 or WireGuard.
- **VPN as single control** — VPN alone is not zero trust. Combine with device posture checks, MFA, and microsegmentation.

---

## 2.6 — DNS Security

DNS is critical infrastructure and a frequent attack vector:

```mermaid
flowchart LR
    subgraph "DNS Attack Types"
        A[DNS Cache Poisoning] --> A1[Inject false records<br/>into resolver cache]
        B[DNS Tunneling] --> B1[Exfiltrate data via<br/>DNS queries/responses]
        C[DNS Amplification] --> C1[DDoS using open<br/>DNS resolvers]
        D[Typosquatting] --> D1[Register similar domains<br/>for phishing]
    end

    subgraph "DNS Defenses"
        E[DNSSEC] --> E1[Cryptographic validation<br/>of DNS responses]
        F[DNS-over-HTTPS/TLS] --> F1[Encrypt DNS queries<br/>from eavesdropping]
        G[Response Policy Zones] --> G1[Block known<br/>malicious domains]
        H[DNS Monitoring] --> H1[Detect unusual query<br/>patterns and volumes]
    end
```

---

## 2.7 — Common Network Attacks

| Attack | Layer | Description | Detection | Prevention |
|--------|:-----:|------------|----------|-----------|
| ARP Spoofing | 2 | Poison ARP cache to redirect traffic | ARP monitoring tools | Dynamic ARP Inspection, static entries |
| SYN Flood | 4 | Exhaust server connection table | Half-open connection monitoring | SYN cookies, rate limiting |
| MITM | 2-4 | Intercept and modify traffic | Certificate pinning failures | TLS everywhere, HSTS, cert pinning |
| DNS Poisoning | 7 | Inject false DNS records | DNS response validation | DNSSEC |
| VLAN Hopping | 2 | Escape VLAN isolation | Unexpected cross-VLAN traffic | Disable DTP, prune unused VLANs |
| BGP Hijacking | 3 | Redirect internet traffic | Route monitoring services | RPKI, prefix filtering |

---

## Examples

All examples for this section are in the [`examples/`](examples/) directory:

| File | Description |
|------|-------------|
| [firewall-rules.conf](examples/firewall-rules.conf) | Production iptables firewall configuration with comments |
| [network-segmentation.md](examples/network-segmentation.md) | Network segmentation design for a SaaS platform |
| [ids-snort-rules.conf](examples/ids-snort-rules.conf) | Custom Snort IDS rules for common attack detection |
| [dns-security-config.md](examples/dns-security-config.md) | DNS security hardening guide |
| [network-traffic-analysis.md](examples/network-traffic-analysis.md) | Analyzing suspicious network traffic with tcpdump and Wireshark |

---

**Next → [03 - Operating System Security](../03-operating-system-security/README.md)**
