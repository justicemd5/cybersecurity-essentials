# 04 — Identity and Access Management (IAM)

> Identity is the new perimeter. In a zero-trust world, every access decision depends on answering two questions: *Who are you?* and *What are you allowed to do?*

---

## Learning Objectives

- Distinguish authentication (AuthN) from authorization (AuthZ)
- Understand MFA, SSO, and federation protocols
- Implement OAuth 2.0 and OpenID Connect flows securely
- Design RBAC and ABAC policies
- Identify and prevent privilege escalation attacks

---

## 4.1 — Authentication vs. Authorization

| Concept | Question Answered | Example | Failure Mode |
|---------|------------------|---------|-------------|
| **Authentication (AuthN)** | *Who are you?* | Login with username + password + MFA | Impersonation, account takeover |
| **Authorization (AuthZ)** | *What can you do?* | User X can read but not delete records | Privilege escalation, IDOR |

**Critical insight:** Authentication without authorization is useless (you know who they are but don't control what they do). Authorization without authentication is dangerous (you control access but don't know who is accessing).

---

## 4.2 — Multi-Factor Authentication (MFA)

MFA requires two or more independent factors:

| Factor | Type | Examples | Strength |
|--------|------|---------|----------|
| Something you know | Knowledge | Password, PIN | Weakest (phishable, guessable) |
| Something you have | Possession | TOTP app, hardware key, smart card | Strong (requires physical access) |
| Something you are | Inherence | Fingerprint, face recognition | Strong (hard to replicate) |

### MFA Strength Hierarchy

```mermaid
graph TB
    A[Strongest] --> B[FIDO2 / WebAuthn<br/>Hardware security keys]
    B --> C[TOTP / Authenticator App<br/>Time-based one-time passwords]
    C --> D[Push Notification<br/>Approve/deny on phone]
    D --> E[SMS OTP<br/>Text message codes]
    E --> F[Weakest: Email OTP<br/>Code sent to email]

    style A fill:#006400,color:#fff
    style B fill:#228B22,color:#fff
    style C fill:#32CD32,color:#000
    style D fill:#FFD700,color:#000
    style E fill:#FF8C00,color:#000
    style F fill:#8B0000,color:#fff
```

**Why SMS is weak:** SIM swapping, SS7 network vulnerabilities, and real-time phishing proxies can intercept SMS codes. Always prefer TOTP or FIDO2.

---

## 4.3 — Single Sign-On (SSO) and Federation

SSO allows users to authenticate once and access multiple applications. Federation extends this across organizational boundaries.

### SSO Architecture

```mermaid
sequenceDiagram
    participant User
    participant App as Application (SP)
    participant IdP as Identity Provider

    User->>App: Access protected resource
    App->>User: Redirect to IdP
    User->>IdP: Authenticate (username + password + MFA)
    IdP->>IdP: Validate credentials
    IdP->>User: Redirect to App with assertion/token
    User->>App: Present assertion/token
    App->>App: Validate assertion/token
    App->>User: Grant access
```

### Protocols

| Protocol | Use Case | Token Format |
|----------|---------|-------------|
| SAML 2.0 | Enterprise SSO, legacy apps | XML assertion |
| OAuth 2.0 | API authorization (delegated access) | Access token (JWT or opaque) |
| OpenID Connect (OIDC) | Authentication on top of OAuth 2.0 | ID token (JWT) |

---

## 4.4 — OAuth 2.0 and OpenID Connect

### OAuth 2.0 Grant Types

| Grant Type | Use Case | Security Notes |
|-----------|---------|---------------|
| Authorization Code + PKCE | Web apps, mobile apps, SPAs | **Recommended for all clients** |
| Client Credentials | Service-to-service | No user context; for machine identities |
| Device Code | IoT, CLI tools, smart TVs | For devices without browsers |
| ~~Implicit~~ | ~~Legacy SPAs~~ | **Deprecated — use Auth Code + PKCE** |
| ~~Resource Owner Password~~ | ~~Legacy~~ | **Deprecated — sends password to client** |

---

## 4.5 — RBAC vs. ABAC

### Role-Based Access Control (RBAC)

Access based on assigned roles:

```
User → Role → Permissions

alice → editor   → [read, write, publish]
bob   → viewer   → [read]
carol → admin    → [read, write, publish, delete, manage_users]
```

### Attribute-Based Access Control (ABAC)

Access based on attributes evaluated at request time:

```
IF user.department == "engineering"
AND resource.classification == "internal"
AND time.hour BETWEEN 8 AND 18
AND user.device.compliant == true
THEN allow READ
```

| Feature | RBAC | ABAC |
|---------|:----:|:----:|
| Simplicity | ✅ Simple | ❌ Complex |
| Granularity | ❌ Coarse | ✅ Fine-grained |
| Context-aware | ❌ No | ✅ Yes (time, location, device) |
| Scalability | ❌ Role explosion risk | ✅ Scales with policies |
| Auditability | ✅ Easy to audit | ❌ Harder to reason about |

---

## 4.6 — Privilege Escalation

```mermaid
flowchart TD
    A[Privilege Escalation] --> B[Vertical]
    A --> C[Horizontal]
    
    B --> B1[Regular user → Admin<br/>Exploiting sudo misconfig, kernel vuln,<br/>service account with excessive privileges]
    
    C --> C1[User A → User B<br/>IDOR, session fixation,<br/>JWT manipulation, token theft]
```

### Common Privilege Escalation Vectors

| Vector | Type | Example | Prevention |
|--------|:----:|---------|-----------|
| IDOR | Horizontal | Change `user_id=123` to `user_id=456` in URL | Server-side authorization check on every request |
| JWT manipulation | Both | Modify `role` claim from `user` to `admin` | Verify JWT signature server-side; never trust client |
| Sudo misconfiguration | Vertical | `sudo vim` → `:!bash` gives root shell | Restrict sudo to specific commands with NOEXEC |
| Service account abuse | Vertical | App runs as root; exploit gives root shell | Run services with minimal capabilities |
| Token theft | Horizontal | Steal session cookie from another user | Secure, HttpOnly, SameSite cookies; session binding |

---

## Examples

| File | Description |
|------|-------------|
| [oauth-flow.md](examples/oauth-flow.md) | OAuth 2.0 Authorization Code + PKCE flow walkthrough |
| [rbac-policy.json](examples/rbac-policy.json) | Production RBAC policy design for a multi-tenant API |
| [identity-flow-diagram.md](examples/identity-flow-diagram.md) | End-to-end identity architecture for an enterprise |

---

**Next → [05 - Application Security](../05-application-security/README.md)**
