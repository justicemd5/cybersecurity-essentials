# Example: Security Anti-Patterns vs. Best Practices

## Purpose

Catalog common security anti-patterns observed in production environments, explain why they are dangerous, and provide the corresponding best practice. These are real mistakes made by real engineering teams.

## Explanation

Anti-patterns are recurring practices that appear reasonable on the surface but introduce serious security vulnerabilities. Recognizing them is as important as knowing best practices.

---

## Anti-Pattern 1: Security Through Obscurity

### ❌ Anti-Pattern

```
# "Nobody knows our admin panel URL, so it's fine without auth"
# https://app.example.com/super-secret-admin-2024

# Or: "We use a non-standard port for SSH, so we're safe"
# SSH on port 2222 instead of 22, but no key-only auth
```

### Why It's Dangerous

- Automated scanners find non-standard ports in seconds
- URL paths are leaked through browser history, referrer headers, and access logs
- Obscurity provides **zero** cryptographic or access control guarantees

### ✅ Best Practice

```
# Admin panel behind proper authentication + authorization
# Require MFA for admin access
# Restrict by IP (VPN/bastion only) as defense-in-depth
# Log all admin actions to immutable audit log

# SSH: Key-only authentication, disable password auth
# /etc/ssh/sshd_config
PasswordAuthentication no
PubkeyAuthentication yes
AllowUsers deploy@10.0.0.0/8
```

---

## Anti-Pattern 2: Storing Secrets in Code or Environment Variables

### ❌ Anti-Pattern

```python
# Hardcoded in source code — worst case
DATABASE_URL = "postgresql://admin:P@ssw0rd123@prod-db.internal:5432/main"
AWS_SECRET_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"

# In .env file committed to git — still bad
# .env
API_KEY=sk-live-abc123def456
STRIPE_SECRET=sk_live_actualkey
```

### Why It's Dangerous

- Git history is permanent; even if you delete the file, the secret persists in history
- Environment variables are visible in `/proc/<pid>/environ`, process listings, crash dumps, and logging systems
- Leaked secrets in public repos are scraped within minutes by automated bots

### ✅ Best Practice

```python
# Use a secrets manager
import boto3

def get_secret(secret_name):
    client = boto3.client('secretsmanager')
    response = client.get_secret_value(SecretId=secret_name)
    return response['SecretString']

# Or use HashiCorp Vault
# vault kv get -field=password secret/database/prod

# For Kubernetes workloads:
# Mount secrets from External Secrets Operator or Sealed Secrets
# Never use Kubernetes Secrets without encryption at rest
```

**Additional safeguards:**
- Pre-commit hooks to detect secrets (e.g., `gitleaks`, `truffleHog`)
- Rotate secrets automatically on a schedule
- Short-lived credentials (STS tokens, OIDC federation) over static keys

---

## Anti-Pattern 3: Overly Permissive Access Controls

### ❌ Anti-Pattern

```json
// AWS IAM Policy — full admin access to "just make it work"
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": "*",
    "Resource": "*"
  }]
}
```

```yaml
# Kubernetes RBAC — cluster-admin for a microservice
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: my-app-binding
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: cluster-admin
subjects:
- kind: ServiceAccount
  name: my-app
  namespace: default
```

### Why It's Dangerous

- If the service account is compromised, the attacker has full control
- Violates principle of least privilege — the #1 access control principle
- Makes blast radius unlimited instead of contained

### ✅ Best Practice

```json
// Scoped IAM policy — only what this service needs
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": [
      "s3:GetObject",
      "s3:PutObject"
    ],
    "Resource": "arn:aws:s3:::my-app-uploads/*"
  }, {
    "Effect": "Allow",
    "Action": [
      "sqs:SendMessage",
      "sqs:ReceiveMessage"
    ],
    "Resource": "arn:aws:sqs:us-east-1:123456789:order-queue"
  }]
}
```

---

## Anti-Pattern 4: Logging Sensitive Data

### ❌ Anti-Pattern

```python
# Logging the full request body including passwords and tokens
import logging

@app.route('/login', methods=['POST'])
def login():
    logging.info(f"Login request: {request.json}")
    # Output: Login request: {"email": "user@example.com", "password": "MyS3cretP@ss!"}
```

### Why It's Dangerous

- Logs are typically stored with less protection than databases
- Log aggregation systems (ELK, Splunk, Datadog) may retain data for months/years
- PII in logs creates compliance violations (GDPR, HIPAA, PCI DSS)
- Incident responders and developers often have broad log access

### ✅ Best Practice

```python
import logging
import re

SENSITIVE_FIELDS = {'password', 'token', 'secret', 'authorization', 'credit_card', 'ssn'}

def redact_sensitive(data: dict) -> dict:
    """Recursively redact sensitive fields from log data."""
    redacted = {}
    for key, value in data.items():
        if key.lower() in SENSITIVE_FIELDS:
            redacted[key] = '[REDACTED]'
        elif isinstance(value, dict):
            redacted[key] = redact_sensitive(value)
        else:
            redacted[key] = value
    return redacted

@app.route('/login', methods=['POST'])
def login():
    safe_log = redact_sensitive(request.json)
    logging.info(f"Login request: {safe_log}")
    # Output: Login request: {"email": "user@example.com", "password": "[REDACTED]"}
```

---

## Anti-Pattern 5: Disabling Security Controls for Convenience

### ❌ Anti-Pattern

```python
# "SSL verification was causing issues, so we disabled it"
import requests
response = requests.get("https://api.partner.com/data", verify=False)

# "CORS was blocking our frontend, so we allowed everything"
# Access-Control-Allow-Origin: *
# Access-Control-Allow-Credentials: true
```

```bash
# "SELinux was causing permission errors"
setenforce 0
# Made permanent in /etc/selinux/config
# SELINUX=disabled
```

### Why It's Dangerous

- Disabling SSL verification enables man-in-the-middle attacks
- Wildcard CORS with credentials allows any site to make authenticated requests
- Disabling SELinux removes mandatory access controls that contain exploits

### ✅ Best Practice

```python
# Fix the root cause: install the correct CA certificate
response = requests.get(
    "https://api.partner.com/data",
    verify="/etc/ssl/certs/partner-ca.pem"  # Pin the specific CA
)

# CORS: Explicit allowlist
# Access-Control-Allow-Origin: https://app.example.com
# Access-Control-Allow-Credentials: true
# Access-Control-Allow-Methods: GET, POST
```

```bash
# SELinux: Fix the policy, don't disable it
# Find the denial
ausearch -m avc -ts recent

# Generate and install a policy module
audit2allow -a -M myapp-policy
semodule -i myapp-policy.pp
```

---

## Anti-Pattern 6: "We'll Add Security Later"

### ❌ Anti-Pattern

```
Sprint 1: Build features
Sprint 2: Build more features  
Sprint 3: Build even more features
Sprint 47: "Security hardening sprint" (never happens)
```

### Why It's Dangerous

- Security debt compounds faster than technical debt
- Retrofitting security into an existing architecture is 10-100x more expensive
- By sprint 47, you have 46 sprints of vulnerabilities in production

### ✅ Best Practice

```
Every Sprint:
├── Feature development includes threat model review
├── Security requirements are in acceptance criteria
├── SAST/DAST runs in CI pipeline
├── Dependencies scanned for vulnerabilities
├── Code review includes security checklist
└── New infrastructure goes through security baseline
```

Integrate security into the development lifecycle from day one. This is the "shift left" principle done correctly — not as a tool, but as a practice.

---

## Summary Table

| Anti-Pattern | Risk Level | Prevalence | Fix Difficulty |
|-------------|:----------:|:----------:|:--------------:|
| Security through obscurity | High | Very Common | Low |
| Secrets in code/env vars | Critical | Common | Medium |
| Overly permissive access | Critical | Very Common | Medium |
| Logging sensitive data | High | Common | Low |
| Disabling security controls | Critical | Common | Medium |
| "Security later" mindset | Critical | Pervasive | High (cultural) |

---

## Expected Outcome

After reviewing these anti-patterns, you should be able to:

1. Recognize these patterns in your own codebase and infrastructure
2. Articulate *why* each pattern is dangerous (not just that it's "bad practice")
3. Propose and implement the corresponding best practice
4. Advocate for security practices within your team using concrete risk examples
