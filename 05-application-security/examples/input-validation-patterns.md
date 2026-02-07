# Example: Input Validation Patterns

## Purpose

Provide reusable, production-grade input validation patterns for common data types, demonstrating allowlist-based validation, type coercion safety, and context-specific output encoding.

## Explanation

Input validation is the first line of defense against injection attacks. These patterns follow the principle of allowlisting (define what IS valid) rather than blocklisting (define what ISN'T). Each pattern includes the regex/logic, examples of valid and invalid inputs, and the attack it prevents.

---

## Pattern 1: Email Address

```python
import re

EMAIL_REGEX = re.compile(
    r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
)

def validate_email(email: str) -> bool:
    """
    Validate email address format.
    
    Valid: user@example.com, user.name+tag@company.co.uk
    Invalid: user@, @example.com, user@.com, user@com
    
    Attacks prevented:
    - Header injection: user@example.com\r\nBcc:attacker@evil.com
    - SQL injection in email field
    - XSS via email display
    
    Note: This validates FORMAT only. To verify the email exists,
    send a verification email with a unique token.
    """
    if not email or len(email) > 254:
        return False
    return bool(EMAIL_REGEX.match(email))
```

## Pattern 2: Username

```python
USERNAME_REGEX = re.compile(r'^[a-zA-Z0-9_-]{3,30}$')

def validate_username(username: str) -> bool:
    """
    Validate username: alphanumeric, underscores, hyphens.
    
    Valid: john_doe, user-123, alice
    Invalid: ../admin, user<script>, DROP TABLE, admin'--
    
    Attacks prevented:
    - Path traversal (../)
    - SQL injection
    - XSS via username display
    - LDAP injection
    """
    if not username:
        return False
    return bool(USERNAME_REGEX.match(username))
```

## Pattern 3: UUID

```python
UUID_REGEX = re.compile(
    r'^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$',
    re.IGNORECASE
)

def validate_uuid(value: str) -> bool:
    """
    Validate UUID format (versions 1-5).
    
    Valid: 550e8400-e29b-41d4-a716-446655440000
    Invalid: not-a-uuid, 1; DROP TABLE users--, ../../../etc/passwd
    
    Use UUIDs for all public-facing resource identifiers instead of
    sequential integers. Sequential IDs enable enumeration attacks
    (IDOR) and leak information about resource count.
    """
    if not value:
        return False
    return bool(UUID_REGEX.match(value))
```

## Pattern 4: Integer with Bounds

```python
def validate_integer(value, min_val: int = None, max_val: int = None) -> int:
    """
    Safely parse and validate an integer with bounds checking.
    
    Attacks prevented:
    - Integer overflow (e.g., quantity=999999999999)
    - Negative values where not expected (price=-100)
    - Type confusion (passing string where int expected)
    
    Example: validate_integer(request.args['page'], min_val=1, max_val=10000)
    """
    try:
        result = int(value)
    except (ValueError, TypeError):
        raise ValidationError(f"Expected integer, got: {type(value).__name__}")
    
    if min_val is not None and result < min_val:
        raise ValidationError(f"Value must be >= {min_val}")
    if max_val is not None and result > max_val:
        raise ValidationError(f"Value must be <= {max_val}")
    
    return result
```

## Pattern 5: File Upload

```python
import magic  # python-magic library

ALLOWED_MIME_TYPES = {
    'image/jpeg': ['.jpg', '.jpeg'],
    'image/png': ['.png'],
    'image/gif': ['.gif'],
    'application/pdf': ['.pdf'],
}
MAX_FILE_SIZE = 5 * 1024 * 1024  # 5MB

def validate_file_upload(file_content: bytes, filename: str) -> dict:
    """
    Validate uploaded file by content (magic bytes), not just extension.
    
    Attacks prevented:
    - Uploading executable disguised as image (shell.php.jpg)
    - Polyglot files (valid image that is also valid HTML/JS)
    - Zip bombs / decompression bombs
    - Path traversal in filename (../../etc/passwd)
    
    CRITICAL: Never trust the file extension alone. An attacker can
    name a PHP webshell "avatar.jpg". Always check magic bytes.
    """
    # Check size
    if len(file_content) > MAX_FILE_SIZE:
        raise ValidationError(f"File exceeds {MAX_FILE_SIZE} bytes")
    
    if len(file_content) == 0:
        raise ValidationError("Empty file")
    
    # Check magic bytes (actual file type)
    detected_mime = magic.from_buffer(file_content, mime=True)
    if detected_mime not in ALLOWED_MIME_TYPES:
        raise ValidationError(f"File type {detected_mime} not allowed")
    
    # Sanitize filename
    import os
    safe_filename = os.path.basename(filename)  # Remove path components
    safe_filename = re.sub(r'[^\w\s.-]', '', safe_filename)  # Remove special chars
    
    # Verify extension matches detected type
    _, ext = os.path.splitext(safe_filename)
    if ext.lower() not in ALLOWED_MIME_TYPES[detected_mime]:
        raise ValidationError("File extension doesn't match content type")
    
    # Generate a new random filename (never use user-supplied names for storage)
    import uuid
    storage_name = f"{uuid.uuid4()}{ext.lower()}"
    
    return {
        'original_name': safe_filename,
        'storage_name': storage_name,
        'mime_type': detected_mime,
        'size': len(file_content)
    }
```

## Pattern 6: URL Validation (for User-Submitted Links)

```python
from urllib.parse import urlparse
import ipaddress

ALLOWED_SCHEMES = {'https'}
BLOCKED_HOSTS = {'localhost', '127.0.0.1', '0.0.0.0', '::1'}

def validate_url(url: str) -> str:
    """
    Validate user-submitted URL. Prevents SSRF when used
    in combination with network-level controls.
    
    Valid: https://example.com/page
    Invalid: javascript:alert(1), file:///etc/passwd, http://169.254.169.254/
    
    Attacks prevented:
    - SSRF (Server-Side Request Forgery)
    - XSS via javascript: URLs
    - Local file access via file:// URLs
    - Cloud metadata access via 169.254.169.254
    """
    if not url or len(url) > 2048:
        raise ValidationError("Invalid URL length")
    
    parsed = urlparse(url)
    
    # Scheme validation
    if parsed.scheme not in ALLOWED_SCHEMES:
        raise ValidationError(f"URL scheme must be one of: {ALLOWED_SCHEMES}")
    
    # Host validation
    hostname = parsed.hostname
    if not hostname:
        raise ValidationError("URL must have a hostname")
    
    if hostname in BLOCKED_HOSTS:
        raise ValidationError("URL points to blocked host")
    
    # Check for IP addresses pointing to internal networks
    try:
        ip = ipaddress.ip_address(hostname)
        if ip.is_private or ip.is_loopback or ip.is_link_local:
            raise ValidationError("URL points to internal/private IP")
    except ValueError:
        pass  # Not an IP address, it's a hostname — OK
    
    return url
```

---

## Output Encoding by Context

Input validation prevents malicious data from entering. Output encoding prevents stored data from being interpreted as code when displayed.

```python
# HTML context — prevent XSS
from markupsafe import escape
html_output = f"<p>Welcome, {escape(user_name)}</p>"

# URL context — prevent open redirect
from urllib.parse import quote
url_output = f"/search?q={quote(user_input)}"

# JavaScript context — prevent script injection
import json
js_output = f"var data = {json.dumps(user_input)};"

# SQL context — prevent SQL injection (use parameterized queries instead)
cursor.execute("SELECT * FROM users WHERE name = %s", (user_input,))

# Shell context — prevent command injection (avoid shell=True)
import subprocess
subprocess.run(['grep', user_input, '/var/log/app.log'], shell=False)
```

---

## Expected Outcome

After implementing these patterns:

1. All user input is validated before processing
2. File uploads are verified by content type, not just extension
3. URLs are validated to prevent SSRF
4. Output is encoded appropriately for each rendering context
5. Each pattern is reusable across your application
