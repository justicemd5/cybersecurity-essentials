# Example: Vulnerable Web Application Analysis

## Purpose

Analyze a realistic web application for security vulnerabilities across the OWASP Top 10, demonstrating how to identify, classify, and remediate each finding.

## Explanation

This example presents a fictional but realistic e-commerce API and walks through vulnerability discovery from both the attacker and defender perspective.

---

## Application Under Analysis: ShopAPI

ShopAPI is a Node.js/Express REST API for an e-commerce platform.

### Vulnerability 1: SQL Injection (OWASP A03)

#### Vulnerable Code

```javascript
// ❌ VULNERABLE: String concatenation in SQL query
app.get('/api/products/search', (req, res) => {
    const query = req.query.q;
    const sql = `SELECT * FROM products WHERE name LIKE '%${query}%'`;
    db.query(sql, (err, results) => {
        res.json(results);
    });
});

// Attacker input: ?q=' UNION SELECT username, password, null, null FROM users --
// Resulting SQL: SELECT * FROM products WHERE name LIKE '%' UNION SELECT username, password, null, null FROM users --%'
// Result: Full user credential dump
```

#### Remediated Code

```javascript
// ✅ SECURE: Parameterized query
app.get('/api/products/search', (req, res) => {
    const query = req.query.q;
    
    // Input validation first
    if (!query || query.length > 100 || !/^[a-zA-Z0-9\s-]+$/.test(query)) {
        return res.status(400).json({ error: 'Invalid search query' });
    }
    
    // Parameterized query — database driver handles escaping
    const sql = 'SELECT id, name, price, description FROM products WHERE name LIKE ?';
    db.query(sql, [`%${query}%`], (err, results) => {
        if (err) {
            console.error('Database error:', err.message); // Don't expose to client
            return res.status(500).json({ error: 'Internal server error' });
        }
        res.json(results);
    });
});
```

**Why it works:** The `?` placeholder tells the database driver to treat the input as data, not SQL code, regardless of its content.

---

### Vulnerability 2: Broken Access Control — IDOR (OWASP A01)

#### Vulnerable Code

```javascript
// ❌ VULNERABLE: No authorization check — any user can access any order
app.get('/api/orders/:orderId', authenticateUser, (req, res) => {
    const orderId = req.params.orderId;
    db.query('SELECT * FROM orders WHERE id = ?', [orderId], (err, results) => {
        res.json(results[0]);
    });
});

// Attack: Authenticated user changes orderId from their order (1001) to someone else's (1002)
// GET /api/orders/1002 → Returns another user's order including shipping address, items, payment info
```

#### Remediated Code

```javascript
// ✅ SECURE: Authorization check ensures user can only access their own orders
app.get('/api/orders/:orderId', authenticateUser, (req, res) => {
    const orderId = parseInt(req.params.orderId, 10);
    const userId = req.user.id; // From authenticated JWT
    
    if (isNaN(orderId) || orderId <= 0) {
        return res.status(400).json({ error: 'Invalid order ID' });
    }
    
    // Query includes user_id filter — cannot access other users' orders
    db.query(
        'SELECT id, status, total, created_at FROM orders WHERE id = ? AND user_id = ?',
        [orderId, userId],
        (err, results) => {
            if (err) {
                return res.status(500).json({ error: 'Internal server error' });
            }
            if (results.length === 0) {
                return res.status(404).json({ error: 'Order not found' });
            }
            res.json(results[0]);
        }
    );
});
```

**Key principle:** Return 404 (not 403) when the resource exists but the user lacks access — 403 confirms the resource exists, which is information disclosure.

---

### Vulnerability 3: Server-Side Request Forgery (OWASP A10)

#### Vulnerable Code

```javascript
// ❌ VULNERABLE: User-controlled URL fetched server-side
app.post('/api/import/image', authenticateUser, async (req, res) => {
    const { imageUrl } = req.body;
    
    // Fetch the image from the user-provided URL
    const response = await fetch(imageUrl);
    const buffer = await response.buffer();
    
    // Save to storage
    await storage.upload(buffer, 'product-images/');
    res.json({ success: true });
});

// Attack 1: Steal AWS credentials via cloud metadata
// POST /api/import/image { "imageUrl": "http://169.254.169.254/latest/meta-data/iam/security-credentials/ec2-role" }
// Result: Server fetches cloud instance credentials and returns them

// Attack 2: Port scan internal network
// POST /api/import/image { "imageUrl": "http://10.0.1.50:6379/" }
// Result: Connection to internal Redis server — attacker can probe internal services
```

#### Remediated Code

```javascript
// ✅ SECURE: URL validation and network restrictions
const { URL } = require('url');
const dns = require('dns').promises;
const net = require('net');

// Allowlist of permitted domains
const ALLOWED_DOMAINS = ['images.unsplash.com', 'cdn.pixabay.com'];

// Blocked IP ranges (private networks, cloud metadata, loopback)
const BLOCKED_RANGES = [
    { start: '10.0.0.0', end: '10.255.255.255' },
    { start: '172.16.0.0', end: '172.31.255.255' },
    { start: '192.168.0.0', end: '192.168.255.255' },
    { start: '127.0.0.0', end: '127.255.255.255' },
    { start: '169.254.0.0', end: '169.254.255.255' },  // Cloud metadata
    { start: '0.0.0.0', end: '0.255.255.255' },
];

async function validateUrl(urlString) {
    // Parse URL
    let parsed;
    try {
        parsed = new URL(urlString);
    } catch {
        throw new Error('Invalid URL format');
    }
    
    // Only allow HTTPS
    if (parsed.protocol !== 'https:') {
        throw new Error('Only HTTPS URLs are allowed');
    }
    
    // Check domain allowlist
    if (!ALLOWED_DOMAINS.includes(parsed.hostname)) {
        throw new Error('Domain not in allowlist');
    }
    
    // Resolve DNS and check IP isn't in blocked ranges
    const addresses = await dns.resolve4(parsed.hostname);
    for (const addr of addresses) {
        if (isBlockedIP(addr)) {
            throw new Error('URL resolves to blocked IP range');
        }
    }
    
    return parsed;
}

app.post('/api/import/image', authenticateUser, async (req, res) => {
    const { imageUrl } = req.body;
    
    try {
        const validatedUrl = await validateUrl(imageUrl);
        
        // Fetch with timeout and size limit
        const controller = new AbortController();
        setTimeout(() => controller.abort(), 5000); // 5 second timeout
        
        const response = await fetch(validatedUrl.toString(), {
            signal: controller.signal,
            headers: { 'User-Agent': 'ShopAPI-ImageImporter/1.0' },
            redirect: 'error',  // Don't follow redirects (could redirect to internal IPs)
        });
        
        // Validate content type
        const contentType = response.headers.get('content-type');
        if (!contentType || !contentType.startsWith('image/')) {
            return res.status(400).json({ error: 'URL does not point to an image' });
        }
        
        // Limit response size (5MB)
        const buffer = await response.buffer();
        if (buffer.length > 5 * 1024 * 1024) {
            return res.status(400).json({ error: 'Image too large (max 5MB)' });
        }
        
        await storage.upload(buffer, 'product-images/');
        res.json({ success: true });
        
    } catch (err) {
        res.status(400).json({ error: 'Failed to import image: ' + err.message });
    }
});
```

---

### Vulnerability 4: Sensitive Data Exposure in Error Messages (OWASP A05)

#### Vulnerable Code

```javascript
// ❌ VULNERABLE: Stack trace and internal details leaked to client
app.use((err, req, res, next) => {
    res.status(500).json({
        error: err.message,
        stack: err.stack,
        query: err.sql,  // Leaks database query
        connection: err.config  // Leaks database connection string
    });
});
```

#### Remediated Code

```javascript
// ✅ SECURE: Generic error to client, detailed error to logs
const { v4: uuidv4 } = require('uuid');

app.use((err, req, res, next) => {
    const errorId = uuidv4();
    
    // Log full details server-side (for debugging)
    console.error({
        errorId,
        message: err.message,
        stack: err.stack,
        path: req.path,
        method: req.method,
        userId: req.user?.id,
        timestamp: new Date().toISOString()
    });
    
    // Return generic error with correlation ID to client
    res.status(500).json({
        error: 'Internal server error',
        errorId: errorId  // Client can report this for support
    });
});
```

---

## Vulnerability Summary

| # | Vulnerability | OWASP | Severity | Exploitability | Remediation Effort |
|:-:|-------------|:-----:|:--------:|:--------------:|:-----------------:|
| 1 | SQL Injection | A03 | Critical | Easy | Low |
| 2 | IDOR | A01 | High | Easy | Low |
| 3 | SSRF | A10 | Critical | Medium | Medium |
| 4 | Information Disclosure | A05 | Medium | Easy | Low |

---

## Expected Outcome

After analyzing these vulnerabilities, you should be able to:

1. Identify each vulnerability type in real code
2. Explain the attack scenario from the attacker's perspective
3. Implement the correct remediation, not just a quick fix
4. Understand why the fix works at a technical level
5. Test that the fix doesn't introduce new issues (e.g., 404 vs 403 decision in IDOR)
