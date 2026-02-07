# Example: Enterprise Identity Architecture — End-to-End Flow

## Purpose

Design a complete identity architecture for an enterprise with internal employees, contractors, and external customers accessing different applications through a unified identity platform.

## Explanation

This architecture shows how identity flows from user registration through authentication, token issuance, and API authorization across multiple applications and trust domains.

---

## Architecture Diagram

```mermaid
flowchart TB
    subgraph "Users"
        EMP[Employees]
        CON[Contractors]
        CUST[Customers]
    end

    subgraph "Identity Providers"
        CORP_IDP[Corporate IdP<br/>Azure AD / Okta]
        CUST_IDP[Customer IdP<br/>Auth0 / Cognito]
        EXT_IDP[External IdP<br/>Google, GitHub SSO]
    end

    subgraph "Authentication Layer"
        MFA[MFA Service<br/>TOTP, WebAuthn, Push]
        RISK[Risk Engine<br/>Device trust, location,<br/>behavior analysis]
        SSO_GW[SSO Gateway<br/>SAML/OIDC Federation]
    end

    subgraph "Token Service"
        TOKEN[Token Issuer<br/>JWT with scoped claims]
        REFRESH[Refresh Token Store<br/>Encrypted, revocable]
    end

    subgraph "Applications"
        APP1[Internal App<br/>HR System]
        APP2[Internal App<br/>Engineering Platform]
        APP3[Customer Portal<br/>SaaS Product]
        API_GW[API Gateway<br/>Token validation + rate limiting]
    end

    subgraph "Authorization Layer"
        OPA[Policy Engine<br/>Open Policy Agent]
        RBAC_DB[(Role / Policy Store)]
    end

    EMP -->|Corp credentials| CORP_IDP
    CON -->|Corp credentials| CORP_IDP
    CUST -->|Email/Social| CUST_IDP
    CUST -->|Google SSO| EXT_IDP

    CORP_IDP --> MFA
    CUST_IDP --> MFA
    EXT_IDP --> SSO_GW

    MFA --> RISK
    SSO_GW --> RISK
    RISK -->|Risk score OK| TOKEN
    RISK -->|High risk| MFA

    TOKEN --> APP1
    TOKEN --> APP2
    TOKEN --> APP3
    TOKEN --> API_GW
    REFRESH --> TOKEN

    API_GW --> OPA
    OPA --> RBAC_DB
    OPA --> APP1
    OPA --> APP2
    OPA --> APP3
```

---

## Component Details

### Identity Provider Selection

| User Type | IdP | Protocol | MFA Requirement |
|-----------|-----|---------|:--------------:|
| Employees | Corporate IdP (Azure AD) | SAML 2.0 / OIDC | Mandatory (WebAuthn preferred) |
| Contractors | Corporate IdP (guest accounts) | OIDC | Mandatory (TOTP minimum) |
| Customers | Customer IdP (Auth0) | OIDC | Optional (encouraged, required for sensitive ops) |
| External SSO | Federated (Google, GitHub) | OIDC | Delegated to external IdP |

### Risk-Based Authentication Flow

```mermaid
flowchart TD
    A[User Attempts Login] --> B{Known Device?}
    B -->|Yes| C{Known Location?}
    B -->|No| D[Require MFA + Device Registration]
    C -->|Yes| E{Normal Behavior?}
    C -->|No| F[Step-Up: MFA Required]
    E -->|Yes| G[Standard Login<br/>Risk Score: Low]
    E -->|No| H{Anomaly Type?}
    H -->|Impossible Travel| I[Block + Alert SOC]
    H -->|Unusual Time| F
    H -->|High Request Volume| J[CAPTCHA + Rate Limit]
    
    G --> K[Issue Tokens]
    F --> K
    D --> K
```

### Token Claims Design

```json
{
  "iss": "https://auth.company.com",
  "sub": "user_abc123",
  "aud": "https://api.company.com",
  "exp": 1707321600,
  "iat": 1707320700,
  "nbf": 1707320700,
  "azp": "web-client-id",
  "scope": "read:profile write:projects",
  "tenant_id": "acme-corp",
  "roles": ["project_manager"],
  "groups": ["engineering", "team-alpha"],
  "device_id": "dev_xyz789",
  "auth_methods": ["password", "webauthn"],
  "risk_score": "low",
  "session_id": "sess_def456"
}
```

**Critical claims for authorization:**
- `tenant_id` — Enforces multi-tenant isolation
- `roles` — Used by RBAC policy engine
- `scope` — Limits what the token can do (consent-based)
- `auth_methods` — Verifies MFA was used (for step-up auth checks)

### Session Lifecycle

```mermaid
stateDiagram-v2
    [*] --> Unauthenticated
    Unauthenticated --> Authenticating: Login attempt
    Authenticating --> MFA_Required: Credentials valid
    Authenticating --> Unauthenticated: Credentials invalid (lockout after 5)
    MFA_Required --> Active: MFA verified
    MFA_Required --> Unauthenticated: MFA failed (3 attempts)
    Active --> StepUp_Required: Sensitive operation requested
    StepUp_Required --> Active: Step-up MFA verified
    Active --> Idle: 15 min no activity
    Idle --> Active: User activity resumes
    Idle --> Expired: 30 min idle timeout
    Active --> Expired: 8 hour absolute timeout
    Expired --> Unauthenticated: Must re-authenticate
    Active --> Revoked: Admin force-logout / security incident
    Revoked --> Unauthenticated: Session terminated
```

---

## Authorization Decision Flow

```
API Request: DELETE /api/projects/789
Authorization: Bearer eyJhbG...

┌─────────────────────────────────────────────────────┐
│ 1. API Gateway: Validate JWT                         │
│    ✓ Signature valid (RS256, public key from JWKS)  │
│    ✓ Not expired (exp > now)                        │
│    ✓ Audience matches (aud == api.company.com)      │
│    ✓ Issuer trusted (iss == auth.company.com)       │
│    → Extract claims: sub, tenant_id, roles, scope   │
├─────────────────────────────────────────────────────┤
│ 2. Policy Engine (OPA): Evaluate RBAC               │
│    Input:                                            │
│      user.roles = ["project_manager"]               │
│      action = "projects:delete"                      │
│      resource.tenant_id = "acme-corp"               │
│      user.tenant_id = "acme-corp"                   │
│    Policy:                                           │
│      "projects:delete" requires role "admin"         │
│    Result: DENIED                                    │
├─────────────────────────────────────────────────────┤
│ 3. Response: 403 Forbidden                           │
│ 4. Audit Log:                                        │
│    {                                                 │
│      "timestamp": "2026-02-07T10:15:00Z",           │
│      "user": "user_abc123",                         │
│      "tenant": "acme-corp",                         │
│      "action": "projects:delete",                    │
│      "resource": "/api/projects/789",               │
│      "decision": "DENIED",                          │
│      "reason": "insufficient_role",                  │
│      "required_role": "admin",                       │
│      "actual_role": "project_manager"                │
│    }                                                 │
└─────────────────────────────────────────────────────┘
```

---

## Expected Outcome

After studying this architecture, you should be able to:

1. Design an identity system that handles multiple user types and trust levels
2. Implement risk-based authentication that balances security with usability
3. Structure JWT claims for effective authorization decisions
4. Define session lifecycle rules that prevent session-based attacks
5. Trace an authorization decision from API request to policy evaluation to audit log

## Key Takeaway

Identity architecture is not just "add a login page." It's a system design problem involving authentication strength, token lifecycle, authorization policy, session management, and comprehensive audit logging — all of which must work together coherently.
