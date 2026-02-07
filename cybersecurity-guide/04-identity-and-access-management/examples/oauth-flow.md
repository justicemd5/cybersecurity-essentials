# Example: OAuth 2.0 Authorization Code + PKCE Flow

## Purpose

Walk through the OAuth 2.0 Authorization Code flow with PKCE (Proof Key for Code Exchange), the recommended grant type for all client types. Shows each step, the security rationale, and common implementation mistakes.

## Explanation

PKCE prevents authorization code interception attacks. Even if an attacker captures the authorization code (e.g., via a malicious browser extension or compromised redirect URI), they cannot exchange it for tokens without the code verifier.

---

## Flow Diagram

```mermaid
sequenceDiagram
    participant User as User (Browser)
    participant Client as Client App
    participant AuthZ as Authorization Server
    participant API as Resource Server (API)

    Note over Client: 1. Generate code_verifier (random 43-128 chars)
    Note over Client: 2. Compute code_challenge = SHA256(code_verifier)
    
    Client->>AuthZ: GET /authorize?<br/>response_type=code<br/>&client_id=abc<br/>&redirect_uri=https://app.example.com/callback<br/>&scope=read:profile<br/>&state=xyz789<br/>&code_challenge=E9Melhoa...<br/>&code_challenge_method=S256
    
    AuthZ->>User: Display login page
    User->>AuthZ: Enter credentials + MFA
    AuthZ->>AuthZ: Validate credentials
    
    AuthZ->>Client: 302 Redirect to:<br/>https://app.example.com/callback?<br/>code=AUTH_CODE_123<br/>&state=xyz789
    
    Note over Client: 3. Verify state matches (CSRF protection)
    
    Client->>AuthZ: POST /token<br/>grant_type=authorization_code<br/>&code=AUTH_CODE_123<br/>&redirect_uri=https://app.example.com/callback<br/>&client_id=abc<br/>&code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk
    
    Note over AuthZ: 4. Verify: SHA256(code_verifier) == code_challenge
    
    AuthZ->>Client: 200 OK<br/>{ access_token: "eyJhb...",<br/>  id_token: "eyJhb...",<br/>  refresh_token: "def50...",<br/>  token_type: "Bearer",<br/>  expires_in: 900 }
    
    Client->>API: GET /api/profile<br/>Authorization: Bearer eyJhb...
    API->>API: Validate JWT signature, expiry, audience
    API->>Client: 200 OK { name: "Alice", email: "alice@..." }
```

---

## Step-by-Step Walkthrough

### Step 1: Generate PKCE Parameters (Client-Side)

```python
# Purpose: Generate cryptographically secure PKCE parameters
import secrets
import hashlib
import base64

# Generate code_verifier: 43-128 characters, URL-safe
code_verifier = secrets.token_urlsafe(32)  
# Example: "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"

# Generate code_challenge: SHA256 hash of verifier, base64url-encoded
code_challenge = base64.urlsafe_b64encode(
    hashlib.sha256(code_verifier.encode()).digest()
).rstrip(b'=').decode()
# Example: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"

# Also generate state parameter for CSRF protection
state = secrets.token_urlsafe(16)
# Example: "xyz789abc"
```

### Step 2: Authorization Request

```
GET /authorize?
    response_type=code
    &client_id=abc123
    &redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback
    &scope=openid%20profile%20email
    &state=xyz789abc
    &code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM
    &code_challenge_method=S256
    &nonce=unique-nonce-123
```

**Security-critical parameters:**
- `state` — Prevents CSRF attacks. Must be verified on callback.
- `code_challenge` — PKCE. Binds the token exchange to this specific client session.
- `nonce` — Prevents ID token replay attacks (OIDC specific).
- `redirect_uri` — Must exactly match registered value. No wildcards.

### Step 3: Token Exchange

```http
POST /token HTTP/1.1
Host: auth.example.com
Content-Type: application/x-www-form-urlencoded

grant_type=authorization_code
&code=AUTH_CODE_123
&redirect_uri=https://app.example.com/callback
&client_id=abc123
&code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk
```

The authorization server:
1. Validates the authorization code (single-use, short-lived)
2. Computes `SHA256(code_verifier)` and compares to stored `code_challenge`
3. Verifies `redirect_uri` matches the original request
4. Issues tokens

### Step 4: Token Validation (Resource Server)

```python
# Purpose: Validate JWT access token on the API side
import jwt  # PyJWT library

def validate_token(token: str) -> dict:
    """
    Validate a JWT access token.
    
    Critical checks:
    1. Signature verification (prevents token forgery)
    2. Expiration check (prevents use of expired tokens)
    3. Issuer check (ensures token came from our auth server)
    4. Audience check (ensures token was intended for this API)
    """
    try:
        # Fetch public key from authorization server's JWKS endpoint
        # In production, cache this with a TTL
        jwks_url = "https://auth.example.com/.well-known/jwks.json"
        
        payload = jwt.decode(
            token,
            key=get_public_key(jwks_url),  # RSA or EC public key
            algorithms=["RS256"],           # Only accept expected algorithm
            audience="https://api.example.com",  # Must match this API
            issuer="https://auth.example.com",   # Must be our auth server
            options={
                "verify_exp": True,    # Check expiration
                "verify_iat": True,    # Check issued-at
                "verify_nbf": True,    # Check not-before
                "require": ["exp", "iss", "aud", "sub"],  # Required claims
            }
        )
        return payload
        
    except jwt.ExpiredSignatureError:
        raise AuthError("Token expired")
    except jwt.InvalidAudienceError:
        raise AuthError("Token not intended for this API")
    except jwt.InvalidIssuerError:
        raise AuthError("Token from untrusted issuer")
    except jwt.InvalidSignatureError:
        raise AuthError("Token signature invalid — possible forgery")
```

---

## Common OAuth/OIDC Security Mistakes

| Mistake | Risk | Fix |
|---------|------|-----|
| Not validating `state` parameter | CSRF → attacker forces victim to authenticate with attacker's code | Always generate, store, and verify `state` |
| Using Implicit flow | Token exposure in URL fragment, browser history, referrer headers | Use Authorization Code + PKCE |
| Not validating JWT signature | Anyone can forge tokens | Always verify signature with auth server's public key |
| Accepting `alg: none` in JWT | Attacker sends unsigned token | Explicitly set allowed algorithms; reject `none` |
| Long-lived access tokens | Stolen token usable for extended period | Short expiry (5-15 min); use refresh tokens |
| Storing tokens in localStorage | XSS can steal tokens | Use HttpOnly cookies or in-memory storage |
| Wildcard redirect URIs | Open redirect → authorization code theft | Exact match redirect URIs only |
| Not checking `aud` claim | Token issued for another API accepted here | Always verify audience matches your API |

---

## Token Storage Best Practices

| Storage Method | XSS Safe? | CSRF Safe? | Recommendation |
|---------------|:---------:|:----------:|---------------|
| HttpOnly Secure Cookie | ✅ | ❌ (needs CSRF token) | **Best for web apps** (with SameSite=Lax) |
| In-memory variable | ✅ | ✅ | Good for SPAs (lost on page refresh) |
| localStorage | ❌ | ✅ | **Avoid** — readable by XSS |
| sessionStorage | ❌ | ✅ | Slightly better than localStorage, still XSS-vulnerable |

---

## Expected Outcome

After studying this flow:

1. You understand every parameter in the OAuth 2.0 Authorization Code + PKCE flow
2. You can explain why PKCE prevents code interception attacks
3. You know which JWT claims must be validated and why
4. You can identify and avoid the most common OAuth implementation mistakes
5. You understand the security trade-offs of different token storage methods
