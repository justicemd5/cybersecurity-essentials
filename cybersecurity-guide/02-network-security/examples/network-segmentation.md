# Example: Network Segmentation Design — SaaS Platform

## Purpose

Design a production network segmentation architecture for a multi-tenant SaaS platform, demonstrating zone definition, traffic flow rules, and the security rationale for each decision.

## Explanation

Network segmentation is the practice of dividing a network into isolated zones to limit lateral movement after a breach. This example designs segmentation for a realistic SaaS product deployed on AWS, but the principles apply to any cloud or on-premises environment.

---

## Architecture

### Zone Definitions

```mermaid
flowchart TB
    subgraph "VPC: 10.0.0.0/16"
        subgraph "Public Subnets: 10.0.1.0/24, 10.0.2.0/24"
            ALB[Application Load Balancer]
            NAT[NAT Gateway]
            BASTION[Bastion Host]
        end

        subgraph "App Subnets: 10.0.10.0/24, 10.0.11.0/24"
            APP1[App Server AZ-1]
            APP2[App Server AZ-2]
            WORKER[Background Workers]
        end

        subgraph "Data Subnets: 10.0.20.0/24, 10.0.21.0/24"
            RDS[(RDS PostgreSQL<br/>Multi-AZ)]
            REDIS[ElastiCache Redis]
            S3[S3 VPC Endpoint]
        end

        subgraph "Management Subnets: 10.0.30.0/24"
            JUMP[Bastion / Jump Box]
            MONITOR[Prometheus + Grafana]
            LOG[Log Aggregator]
        end
    end

    INET[Internet] -->|HTTPS 443| ALB
    ALB -->|HTTP 8080| APP1
    ALB -->|HTTP 8080| APP2
    APP1 -->|5432| RDS
    APP2 -->|5432| RDS
    APP1 -->|6379| REDIS
    WORKER -->|5432| RDS
    WORKER -->|HTTPS| S3
    APP1 -.->|syslog| LOG
    JUMP -->|SSH 22| APP1
    JUMP -->|SSH 22| APP2
    APP1 -->|NAT GW| INET
```

### Zone Purpose and Trust Level

| Zone | CIDR | Trust Level | Contains | Internet Access |
|------|------|:-----------:|----------|:--------------:|
| Public | 10.0.1.0/24, 10.0.2.0/24 | Low | ALB, NAT GW, Bastion | Direct |
| Application | 10.0.10.0/24, 10.0.11.0/24 | Medium | App servers, workers | Via NAT only |
| Data | 10.0.20.0/24, 10.0.21.0/24 | High | RDS, Redis, S3 endpoint | None |
| Management | 10.0.30.0/24 | High | Bastion, monitoring, logs | Via NAT only |

---

## Security Group Rules

### ALB Security Group

```
Inbound:
  - 443/tcp from 0.0.0.0/0        # HTTPS from internet
  - 80/tcp  from 0.0.0.0/0        # HTTP redirect to HTTPS

Outbound:
  - 8080/tcp to sg-app-servers     # Forward to app servers
  - 443/tcp  to 0.0.0.0/0         # Health check responses
```

### App Server Security Group

```
Inbound:
  - 8080/tcp from sg-alb           # Traffic from ALB only
  - 22/tcp   from sg-bastion       # SSH from bastion only
  - 9100/tcp from sg-monitoring    # Prometheus metrics scraping

Outbound:
  - 5432/tcp to sg-database        # PostgreSQL
  - 6379/tcp to sg-redis           # Redis
  - 443/tcp  to 0.0.0.0/0         # External API calls (via NAT)
  - 514/tcp  to sg-log-collector   # Syslog
  - 53/udp   to 10.0.0.2          # DNS resolution
```

### Database Security Group

```
Inbound:
  - 5432/tcp from sg-app-servers   # App servers only
  - 5432/tcp from sg-workers       # Background workers only
  - 22/tcp   from sg-bastion       # Emergency admin access

Outbound:
  (No outbound internet access — databases should never reach the internet)
  - 5432/tcp to sg-database        # Multi-AZ replication
```

### Redis Security Group

```
Inbound:
  - 6379/tcp from sg-app-servers   # App servers only

Outbound:
  - 6379/tcp to sg-redis           # Cluster replication
```

### Bastion Security Group

```
Inbound:
  - 22/tcp from <VPN-IP-range>     # SSH from VPN only (never 0.0.0.0/0)

Outbound:
  - 22/tcp to sg-app-servers       # SSH to app servers
  - 22/tcp to sg-database          # SSH to database (emergency)
  - 22/tcp to sg-monitoring        # SSH to monitoring
```

---

## Network ACLs (Subnet-Level)

Network ACLs provide a second layer of filtering (defense in depth with security groups):

### Data Subnet NACL

```
Inbound Rules:
  100  ALLOW  TCP  5432  from 10.0.10.0/24    # App subnet AZ-1
  110  ALLOW  TCP  5432  from 10.0.11.0/24    # App subnet AZ-2
  120  ALLOW  TCP  6379  from 10.0.10.0/24    # Redis from app AZ-1
  130  ALLOW  TCP  6379  from 10.0.11.0/24    # Redis from app AZ-2
  140  ALLOW  TCP  22    from 10.0.30.0/24    # SSH from management
  200  ALLOW  TCP  1024-65535  from 10.0.0.0/16  # Return traffic (ephemeral ports)
  *    DENY   ALL  ALL   from 0.0.0.0/0       # Default deny

Outbound Rules:
  100  ALLOW  TCP  1024-65535  to 10.0.10.0/24   # Return traffic to app AZ-1
  110  ALLOW  TCP  1024-65535  to 10.0.11.0/24   # Return traffic to app AZ-2
  120  ALLOW  TCP  5432  to 10.0.20.0/24         # DB replication
  *    DENY   ALL  ALL   to 0.0.0.0/0            # Default deny
```

**Critical:** The data subnet has NO route to the internet gateway or NAT gateway. Even if security groups are misconfigured, network-level routing prevents data exfiltration.

---

## Traffic Flow Matrix

```
┌──────────┬──────────┬──────────┬──────────┬──────────┐
│ From \ To│  Public  │   App    │   Data   │  Mgmt    │
├──────────┼──────────┼──────────┼──────────┼──────────┤
│ Public   │    —     │ 8080/tcp │    ✖     │    ✖     │
│ App      │ NAT(443) │    —     │ 5432,6379│ 514/tcp  │
│ Data     │    ✖     │  return  │    —     │    ✖     │
│ Mgmt     │    ✖     │ 22/tcp   │ 22/tcp   │    —     │
│ Internet │ 443/tcp  │    ✖     │    ✖     │    ✖     │
└──────────┴──────────┴──────────┴──────────┴──────────┘

✖ = Blocked    — = Not applicable    return = Ephemeral port responses only
```

---

## Common Segmentation Mistakes

| Mistake | Risk | Fix |
|---------|------|-----|
| Flat network (no segmentation) | Attacker compromises one host, reaches everything | Implement zone-based architecture |
| Database in public subnet | Direct internet access to data store | Private subnet, no public IP, no IGW route |
| Overly broad security groups | `0.0.0.0/0` on database ports | Reference security group IDs, not CIDRs |
| Forgotten dev/staging environments | Unprotected copies of production data | Same segmentation standards for all environments |
| Management via public internet | Admin interfaces exposed | VPN or bastion-only access |

---

## Expected Outcome

After implementing this segmentation:

1. An attacker who compromises the ALB cannot reach the database directly
2. An attacker on an app server can only reach the database on port 5432 (not SSH, not arbitrary ports)
3. The database has zero internet connectivity — data exfiltration requires chaining multiple compromises
4. All administrative access flows through the bastion, creating an audit chokepoint
5. VPC flow logs capture all cross-zone traffic for detection and forensics
