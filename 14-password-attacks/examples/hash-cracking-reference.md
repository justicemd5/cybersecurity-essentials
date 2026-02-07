# Hash Cracking Reference

> Quick lookup for hash types, Hashcat modes, and John formats.

---

## Hash Identification by Appearance

| Pattern | Hash Type | Hashcat Mode | John Format |
|---------|-----------|:------------:|-------------|
| `5d41402abc4b2a76...` (32 chars) | MD5 | 0 | raw-md5 |
| `aaf4c61ddcc5e8a2...` (40 chars) | SHA1 | 100 | raw-sha1 |
| `$1$salt$hash` | MD5crypt | 500 | md5crypt |
| `$5$salt$hash` | SHA-256crypt | 7400 | sha256crypt |
| `$6$salt$hash` | SHA-512crypt | 1800 | sha512crypt |
| `$y$salt$hash` | yescrypt | 900 | — |
| `$2a$10$...` or `$2b$...` | bcrypt | 3200 | bcrypt |
| `aad3b435...:31d6cfe0...` | NTLM | 1000 | nt |
| `user::domain:challenge:response` | NTLMv2 (NetNTLMv2) | 5600 | netntlmv2 |
| `$krb5tgs$23$*...` | Kerberoast TGS-REP | 13100 | krb5tgs |
| `$krb5asrep$23$...` | AS-REP Roast | 18200 | krb5asrep |
| `$apr1$salt$hash` | Apache MD5 | 1600 | — |
| `sha512$salt$hash` (Django) | Django SHA-512 | 10000 | — |

---

## Common Hashcat Commands

```bash
# NTLM (Windows)
hashcat -m 1000 hashes.txt rockyou.txt -r best64.rule

# NTLMv2 (Responder captures)
hashcat -m 5600 hashes.txt rockyou.txt

# Kerberoast
hashcat -m 13100 tgs_hashes.txt rockyou.txt

# AS-REP Roast
hashcat -m 18200 asrep_hashes.txt rockyou.txt

# Linux SHA-512
hashcat -m 1800 hashes.txt rockyou.txt

# bcrypt
hashcat -m 3200 hashes.txt rockyou.txt

# MD5
hashcat -m 0 hashes.txt rockyou.txt

# SSH key
# First: ssh2john id_rsa > ssh.hash
# Then use John (Hashcat doesn't natively support all SSH key types)
john ssh.hash --wordlist=rockyou.txt
```

---

## John the Ripper Conversion Tools

```bash
ssh2john id_rsa > hash.txt           # SSH private keys
zip2john file.zip > hash.txt         # ZIP files
rar2john file.rar > hash.txt         # RAR files
keepass2john file.kdbx > hash.txt    # KeePass databases
office2john file.docx > hash.txt     # Office documents
pdf2john file.pdf > hash.txt         # PDF files
bitlocker2john -i image > hash.txt   # BitLocker
```

---

## Wordlist Locations (Kali)

```bash
/usr/share/wordlists/rockyou.txt              # The classic — 14M passwords
/usr/share/seclists/Passwords/                 # SecLists collection
/usr/share/seclists/Usernames/                 # Username lists
/usr/share/wordlists/dirbuster/               # Directory brute forcing
/usr/share/seclists/Discovery/Web-Content/    # Web discovery
```

---

**← Back to [14-password-attacks/README.md](../README.md)**
