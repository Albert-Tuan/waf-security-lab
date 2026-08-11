# WAF Bypass Techniques

## Overview

Understanding WAF bypass techniques is crucial for security professionals. This knowledge helps:
- **SOC Analysts**: Identify when attacks are bypassing WAFs
- **Penetration Testers**: Test WAF effectiveness
- **Security Engineers**: Tune WAF rules to prevent bypasses

## Table of Contents

1. [Encoding Bypasses](#encoding-bypasses)
2. [Case Manipulation](#case-manipulation)
3. [Comment Injection](#comment-injection)
4. [Space Manipulation](#space-manipulation)
5. [Double Encoding](#double-encoding)
6. [Unicode Techniques](#unicode-techniques)
7. [Logical Bypass](#logical-bypass)
8. [Defense Strategies](#defense-strategies)

---

## Encoding Bypasses

### URL Encoding

WAFs may fail to decode URL-encoded characters properly.

| Attack | Bypassed Version | URL Encoded |
|--------|------------------|-------------|
| `<script>` | `%3cscript%3e` | `<script>` |
| `OR 1=1` | `OR%201=1` | `OR 1=1` |
| `UNION SELECT` | `UNION%20SELECT` | `UNION SELECT` |

**Why it works**: Some WAFs only check decoded values, missing the encoded form.

### Mixed Encoding

Combining URL encoding with other techniques:

```
# Multiple encoding
%252f -> %2f -> /

# Null byte injection
<script>%00alert(1)</script>
```

**ModSecurity Countermeasure**:
```apache
SecRule ARGS "@rx %[0-9a-fA-F]{2}" \
    "phase:2,log,deny,id:900100,msg:'Double URL Encoding Detected'"
```

---

## Case Manipulation

### SQL Injection Case Variation

SQL keywords are case-insensitive in most databases.

| Original | Bypassed Version |
|----------|------------------|
| `UNION SELECT` | `uNiOn sElEcT` |
| `OR 1=1` | `Or 1=1` |
| `DROP TABLE` | `DrOp TaBlE` |

**ModSecurity handles this**:
```apache
# OWASP CRS uses (?i) for case-insensitive matching
SecRule ARGS "@rx (?i:union\s+select)"
```

### XSS Case Variation

HTML is case-insensitive for tags in some contexts:

| Original | Bypassed Version |
|----------|------------------|
| `<script>` | `<SCRIPT>` |
| `onerror` | `OnErRoR` |
| `alert` | `AlErT` |

**ModSecurity Countermeasure**:
```apache
SecRule ARGS "@rx (?i)<script>" \
    "phase:2,log,deny,id:900110,msg:'XSS Attempt'"
```

---

## Comment Injection

### SQL Comments

Comments can break up SQL keywords that WAFs look for:

| Attack | Bypassed Version |
|--------|------------------|
| `UNION SELECT` | `UNION/**/SELECT` |
| `OR 1=1` | `OR/**/1=1` |
| `admin'--` | `admin'/**/--` |

**Breaking up detection**:
```sql
-- Comment between characters
UN/**/ION SEL/**/ECT password FROM users

-- Comment after keyword
UNION--%0ASELECT
```

### HTML Comments

XSS can hide in HTML comments:

```html
<!-- <script>alert(1)</script> -->
<!--[if IE]><script>alert(1)</script><![endif]-->
```

**ModSecurity handles this**:
```apache
SecRule ARGS "@removeComments" \
    "phase:2,t:removeComments,log,deny,id:900120"
```

---

## Space Manipulation

### Tab/Newline in SQL

SQL allows tabs and newlines between keywords:

| Original | Bypassed Version |
|----------|------------------|
| `UNION SELECT` | `UNION\nSELECT` |
| `OR 1=1` | `OR\t1=1` |
| `DROP TABLE` | `DROP\r\nTABLE` |

**Example**:
```sql
UNION
SELECT
password
FROM
users
```

### Tab/Newline in Commands

Shell commands allow whitespace variations:

| Original | Bypassed Version |
|----------|------------------|
| `cat /etc/passwd` | `cat\t/etc/passwd` |
| `ls -la` | `ls${IFS}-la` |
| `; rm -rf /` | `;\nrm -rf /` |

**ModSecurity handles this**:
```apache
SecRule REQUEST_LINE "@rx (\s|%09|%0a|%0d)" \
    "phase:1,log,deny,id:900130,msg:'Whitespace Manipulation Detected'"
```

---

## Double Encoding

### SQL Injection Double Encoding

| Original | Double Encoded |
|----------|----------------|
| `'` | `%2527` |
| `#` | `%2523` |
| `--` | `%252d%252d` |

**Encoding chain**:
```
%2527 -> %27 -> '
```

**ModSecurity Countermeasure**:
```apache
SecRule ARGS "@URLDecodeUni" \
    "phase:2,t:none,chain"
SecRule ARGS "@rx %[0-9a-fA-F]{2}"
    "phase:2,log,deny,id:900140,msg:'Double Encoding Detected'"
```

---

## Unicode Techniques

### Unicode Normalization

Different Unicode characters can look identical:

| Character | Unicode | Looks Like |
|-----------|---------|------------|
| `<` | `\u003c` | `<` |
| `'` | `\u0027` | `'` |
| `'` | `\u2018` | `'` |

### Homoglyph Attacks

Using similar-looking characters:

```
# Greek letter omicron vs letter o
ο (Greek) vs o (Latin)
```

**ModSecurity handles this** with `t:utf8toUnicode`:
```apache
SecRule ARGS "@rx \x80-\xff" \
    "phase:2,t:utf8toUnicode,log,deny,id:900150"
```

---

## Logical Bypass

### NULL Byte Injection

Appending NULL bytes to bypass length checks:

| Original | Bypassed Version |
|----------|------------------|
| `/etc/passwd` | `/etc/passwd%00.txt` |
| `admin'` | `admin'\x00` |

**ModSecurity handles this**:
```apache
SecRule ARGS "@rx (\x00|%00)" \
    "phase:2,t:none,log,deny,id:900160,msg:'NULL Byte Injection'"
```

### Parameter Pollution

Splitting values across multiple parameters:

```
# Original
?q=UNION SELECT

# Polluted
?q=UNION&q=SELECT
?q=UNION SELECT
?q[]=UNION&q[]=SELECT
```

### HTTP Method Override

Using headers to override methods:

```http
POST /admin/delete?id=5 HTTP/1.1
X-HTTP-Method: DELETE
```

---

## JSON/Body Manipulation

### Array-based SQLi

```json
{
  "username": "admin",
  "password": ["' OR '1'='1", "password"]
}
```

### Nested Objects

```json
{
  "user": {
    "name": "<script>alert(1)</script>"
  }
}
```

---

## Charset Manipulation

### Content-Type Override

```http
Content-Type: application/x-www-form-urlencoded
Content-Type: multipart/form-data
Content-Type: application/json
```

---

## Defense Strategies

### 1. Layered Defense

```apache
# Multiple transformation functions
SecRule ARGS "@rx <script>" \
    "phase:2,\
    t:none,\
    t:utf8toUnicode,\
    t:URLDecodeUni,\
    t:htmlEntityDecode,\
    t:jsDecode,\
    t:cssDecode,\
    log,\
    deny,\
    id:900200"
```

### 2. Normalization

```apache
# Apply multiple normalizations
SecRule ARGS "@rx .*" \
    "phase:2,\
    t:none,\
    t:lowercase,\
    t:removeNulls,\
    t:compressWhitespace,\
    t:urlDecode,\
    t:urlDecodeUni,\
    t:htmlEntityDecode"
```

### 3. Strict Validation

```apache
# Only allow specific characters
SecRule ARGS "@validateByteRange 32-126" \
    "phase:2,log,deny,id:900210,msg:'Invalid Byte Range'"
```

### 4. Anomaly Scoring

OWASP CRS uses anomaly scoring mode:

| Score | Action |
|-------|--------|
| 0-4 | Pass (monitoring) |
| 5-10 | Warning |
| 10+ | Block |

### 5. Positive Security Model

Instead of blocking bad, allow only good:

```apache
# Allow only alphanumeric characters in username
SecRule ARGS:username "@rx ^[a-zA-Z0-9]+$"

# Allow only specific values in action
SecRule ARGS:action "@rx ^(read|write|delete)$"
```

---

## Testing Your WAF

### Automated Testing Tools

```bash
# SQLMap - SQL injection testing
sqlmap -u "http://target.com/?q=1" --waf "modsecurity"

# XSStrike - XSS testing
xsstrike -u "http://target.com/?q=test"

# Wafw00f - WAF detection
wafw00f http://target.com
```

### Manual Testing Checklist

- [ ] Test URL encoding variations
- [ ] Test Unicode normalization
- [ ] Test case variations
- [ ] Test comment injection
- [ ] Test whitespace manipulation
- [ ] Test double encoding
- [ ] Test HTTP method override
- [ ] Test parameter pollution

---

## Best Practices for WAF Tuning

1. **Monitor False Positives**: Start in detection mode
2. **Use Positive Security**: Define what is allowed
3. **Layer Transformations**: Apply multiple decoding steps
4. **Enable Anomaly Scoring**: Gradual response to threats
5. **Regular Rule Updates**: Keep OWASP CRS updated
6. **Test Regularly**: Simulate attacks to verify coverage
7. **Log Everything**: For analysis and tuning

---

## Reference

- [OWASP CRS Bypass Documentation](https://coreruleset.org/docs/)
- [PortSwigger Web Security Academy](https://portswigger.net/web-security)
- [ModSecurity Reference Manual](https://github.com/SpiderLabs/ModSecurity/wiki/Reference-Manual)
