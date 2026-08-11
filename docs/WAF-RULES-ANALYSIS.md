# WAF Rules Analysis

## Overview

This document provides an in-depth analysis of OWASP Core Rule Set (CRS) rules used in this WAF lab. Understanding these rules is essential for SOC analysts who need to tune, customize, and debug WAF configurations.

## Table of Contents

1. [ModSecurity Rule Structure](#modsecurity-rule-structure)
2. [XSS Detection Rules](#xss-detection-rules)
3. [SQL Injection Detection Rules](#sql-injection-detection-rules)
4. [LFI/RFI Detection Rules](#lfirfi-detection-rules)
5. [RCE Detection Rules](#rce-detection-rules)
6. [Rule Operators Reference](#rule-operators-reference)

---

## ModSecurity Rule Structure

### Basic Rule Format

```apache
SecRule VARIABLES OPERATOR [ACTIONS]
```

### Components

| Component | Description | Example |
|-----------|-------------|---------|
| `SecRule` | Rule directive | Start of every rule |
| `VARIABLES` | What to inspect | `ARGS`, `REQUEST_URI`, `REQUEST_HEADERS` |
| `OPERATOR` | How to match | `@rx`, `@pm`, `@validateByteRange` |
| `ACTIONS` | What to do on match | `deny`, `log`, `block` |

### Example Rule Breakdown

```apache
SecRule ARGS:id "@rx \d+" "phase:2,log,deny,status:403,msg:'Invalid ID format'"
```

| Part | Meaning |
|------|---------|
| `ARGS:id` | Inspect the `id` parameter in query/post data |
| `"@rx \d+"` | Use regex: must match one or more digits |
| `phase:2` | Execute in phase 2 (request body processing) |
| `log` | Log the match |
| `deny` | Block the request |
| `status:403` | Return HTTP 403 Forbidden |
| `msg:'Invalid ID format'` | Custom message for logging |

---

## XSS Detection Rules

### Rule ID: 941100 - XSS Anomaly Mode Detection

**Purpose**: Detect potential XSS attacks using libinjection library.

```apache
SecRule REQBODY_PROCESSOR "!@eq 0" \
    "phase:2,\
    log,\
    auditLog,\
    deny,\
    status:403,\
    msg:'Request body no processor',\
    id:200001,\
    tag:'xss',\
    ctl:auditEngine=On,\
    multiMatch,\
    t:none,t:utf8toUnicode,t:URLDecodeUni,t:htmlEntityDecode,t:jsDecode,t:cssDecode,\
    chain"
SecRule REQUEST_BODY "@detectXSS" \
    "t:none,t:utf8toUnicode,t:URLDecodeUni,t:htmlEntityDecode,t:jsDecode,t:cssDecode"
```

**Why it works**:
- `@detectXSS` uses libinjection to identify XSS patterns
- Multiple transformation functions decode obfuscated payloads
- `chain` action allows combining multiple checks

### Rule ID: 941110 - XSS via libinjection

```apache
SecRule REQUEST_COOKIES|REQUEST_COOKIES_NAMES|ARGS_NAMES|ARGS|XML:/* "@detectXSS" \
    "phase:2,\
    log,\
    auditLog,\
    msg:'XSS Attack Detected via libinjection',\
    id:941110,\
    ver:'OWASP_CRS/4.0.0-dev',\
    severity:CRITICAL,\
    t:none,t:utf8toUnicode,t:URLDecodeUni,t:htmlEntityDecode,t:jsDecode,t:cssDecode"
```

**Detects**:
- `<script>alert(1)</script>`
- `javascript:alert(1)`
- `<img src=x onerror=alert(1)>`
- DOM-based XSS patterns

### XSS Detection Logic Flow

```mermaid
flowchart TD
    A[HTTP Request] --> B[Decode Transformations]
    B --> C{libinjection Check}
    C -->|Match| D[Block Request]
    C -->|No Match| E[Regex Pattern Check]
    E -->|Match| D
    E -->|No Match| F[Allow Request]
```

---

## SQL Injection Detection Rules

### Rule ID: 942100 - SQLi Anomaly Mode Detection

**Purpose**: Detect SQL injection using libinjection.

```apache
SecRule REQUEST_BODY "@detectSQLi" \
    "phase:2,\
    log,\
    deny,\
    status:403,\
    msg:'SQL Injection Attack Detected',\
    id:942100,\
    tag:'sqli',\
    severity:CRITICAL,\
    t:none,t:utf8toUnicode,t:URLDecodeUni"
```

**Why it works**:
- libinjection parses input and identifies SQL keywords/patterns
- Works regardless of SQL syntax variations
- Catches both union-based and boolean-based SQLi

### Rule ID: 942190 - SQL Comment Sequence

```apache
SecRule ARGS|REQUEST_COOKIES "@rx (?i:(?:\/\*|\*\/|\-\-[ \r\n\t]*(?:--|#)))" \
    "phase:2,\
    log,\
    deny,\
    status:403,\
    msg:'SQL Comment Sequence Detected',\
    id:942190,\
    tag:'sqli'"
```

**Detects**:
- `/* comment */` - C-style comments
- `-- comment` - SQL single-line comments
- `# comment` - MySQL single-line comments

### Rule ID: 942200 - MySQL Comments/Union

```apache
SecRule ARGS|REQUEST_COOKIES "@rx (?i:union\s*(?:all|distinct)?\s*select)" \
    "phase:2,\
    log,\
    deny,\
    status:403,\
    msg:'SQL UNION SELECT Detected',\
    id:942200,\
    tag:'sqli'"
```

**Detects**:
- `UNION SELECT`
- `UNION ALL SELECT`
- `UNION DISTINCT SELECT`

### SQL Injection Detection Techniques

| Technique | Regex Pattern | Example |
|-----------|---------------|---------|
| Union-based | `(?i:union\s+select)` | `UNION SELECT password FROM users` |
| Boolean-based | `(?i:or\s+\d+=\d+)` | `OR 1=1` |
| Stacked queries | `(?i:;\s*drop\s+table)` | `; DROP TABLE users` |
| Comment injection | `/\*|\*\/|--` | `admin'--` |
| Sleep attacks | `(?i:sleep\s*\()` | `SLEEP(5)` |

---

## LFI/RFI Detection Rules

### LFI Detection - Rule ID: 930100

**Purpose**: Detect Local File Inclusion attempts.

```apache
SecRule REQUEST_URI|REQUEST_BODY "@rx (?i)(?:etc(?:/passwd|shadow)|etc/hosts|proc/self/environ)" \
    "phase:2,\
    log,\
    deny,\
    status:403,\
    msg:'Local File Inclusion Attempt',\
    id:930100,\
    tag:'lfi'"
```

**Detects**:
- `/etc/passwd` - Linux password file
- `/etc/shadow` - Shadow password file
- `/proc/self/environ` - Process environment

### Path Traversal Detection - Rule ID: 930110

```apache
SecRule REQUEST_URI|REQUEST_BODY "@rx (?:\.\.[\\/]|%2e%2e[\\/])" \
    "phase:1,\
    log,\
    deny,\
    status:403,\
    msg:'Path Traversal Attempt',\
    id:930110,\
    tag:'lfi'"
```

**Detects**:
- `../` - Directory traversal
- `..\/` - Obfuscated traversal
- `%2e%2e%2f` - URL-encoded traversal

### RFI Detection - Rule ID: 931130

**Purpose**: Detect Remote File Inclusion.

```apache
SecRule REQUEST_URI|REQUEST_BODY "@rx (?i)http[s]?://" \
    "phase:1,\
    log,\
    deny,\
    status:403,\
    msg:'Possible RFI Attempt',\
    id:931130,\
    tag:'rfi'"
```

---

## RCE Detection Rules

### Command Injection Detection - Rule ID: 932150

```apache
SecRule REQUEST_URI|REQUEST_BODY "@rx (?i:(?:(?:(?:(?:analysis|apply|arr(?:ay)?|b(?:ase(?:64)?|egin)|c(?:h(?:ange|grp|mod|own|root)?|o(?:n(?:figure|tinue)|okie)|r(?:eat(?:e|or)?|o(?:ssite|ups?)))|d(?:ate|e(?:(?:lete|f(?:ault)?|lete)|bug(?:ger)?|s(?:cribe|troy)?)|do(?:c(?:ument|ument_root)|ne)|dump(?:header)?|e(?:cho|nd(?:if|ifloop)?|scape|val|x(?:ec(?:ute)?|it(?:Code)?|p(?:and)?|port))|f(?:c(?:gi|gi)\b|ield(?:s(?:ize|)?|name)|ile(?:s(?:ize|ize)?|name)|first(?:char|child|node)|floor|flush|for(?:Each|mat)?|f(?:unction|put)|g(?:et(?:ContentType|pevious|date|element(?:sByTagName)?|host|lastdate|mod(?:ified)?|params|parent|query|results|tagName)|globals|has(?:morepages|nextpage)?|hex(?:ify)?|i(?:(?:f|nsert)f|bn|mplode|mplode)?|include(?:_once)?|in(?:it|itial(?:iz|is)e)?|is(?:(?:_a)?array|(?:_null|set)|array|buffered|dir|empty|finite|finite|float|int|integer|link|local|lowercase|null|numeric|object|readable|real|resource|scalar|string|unicode|uploaded|writeable)|iterator|j(?:oin|son)|keys|l(?:ast(?:child|element|index|node|page|position|row)?|c(?:ase|firstwords)?|trim)|m(?:atch|ax(?:requests)?|d5|etadata|in(?:utes|with)?|kdir|ove|ultibyte)|n(?:amespace|atsort|ested_|ew|ext|ltrim|sort|umeric)|o(?:bject|pen(?:dir)?|rd|ut(?:buff|p)?|wn)|p(?:ack(?:age)?|arent|arse(?:Str)?|attern(?:matches)?|hp(?:config|info|ini_?(?:all|scanned)?|version|credits)|pos(?:ition)?|pow(?:er)?|preg(?:match(?:_all)?|replace|split)|prev(?:ious)?|printf|r(?:aise(?:Error)?|aw(?:Print|Write)|e(?:ad(?:dir|file)?|name|quire(?:_once)?|set|verse|wind(?:dir)?)|ound|r(?:trim|s(?:ort(?:ed)?|printf|printf|scanf))|s(?:e(?:arch|t(?:attribute|cookie|exception|locale|status|ype)|rialize)|ession(?:_destroy|start)?|h(?:uffle|utdown|uffle)|i(?:gn|n(?:gleton|it)|ze(?:of)?)|leep|ort|printf|p(?:rintf|rin tf)|printf|printf|printf|printf)|s(?:qrt|rand|t(?:art(?:tls|with)?|atus|atus|op(?:ics)?)|r(?:eplace|eplace)|ream(?:_file|read)|r(?:eplace|epo rt)|tr(?:eam|eam)|tr(?:eplace|len)|tr(?:eplace|len)|trpos)|p(?:rintf|rin)|s(?:printf|printf)|t(?:an|timezone|rim|ype)|u(?:n(?:iqid|pack|serialize)|sleep|p(?:date|grade)?)|urldecode|var(?:_dump|export)?|while|word(?:wrap)?|x(?:debug_)?break|compact|c(?:hr|ount|urrent)|d(?:e(?:bug|dup)|ie|irname)|e(?:ach|lapsed|lseif|mpty|val|x(?:amine|p)|val)|g(?:lobal|mtime)|i(?:s_a|terable|n_array)|k(?:ey|sort)|list|m(?:ap|erge|in)|n(?:ext|sort)|o(?:b_end|start)|p(?:ack|rev)|r(?:ange|everse)|s(?:hift|in)|u(?:asort|ksort)|v(?:alue|ersion)|w(?:arning)?|compact|c(?:urrent|ount)|e(?:ach|lapsed)|i(?:n_?array|terable)|k(?:ey|sort)|list|m(?:ap|erge|in)|n(?:ext|sort)|o(?:b_end|start)|p(?:ack|rev|rintf)|r(?:ange|everse|s(?:hift|in))|s(?:hift|in|printf)|u(?:asort|ksort)|v(?:alue|ersion)|w(?:arning)?|word(?:wrap)?|xdebug_break|yield|zlib)?)\s*\(|exec\s*\(|system\s*\(|passthru\s*\(|shell_exec\s*\(|popen\s*\(|proc_open\s*\()" \
    "phase:2,\
    log,\
    deny,\
    status:403,\
    msg:'Remote Command Execution Detected',\
    id:932150,\
    tag:'rce'"
```

---

## Rule Operators Reference

| Operator | Description | Example |
|----------|-------------|---------|
| `@rx` | Regular expression match | `@rx \d+` |
| `@pm` | Pattern match (fast) | `@pm <script>` |
| `@detectXSS` | Libinjection XSS detection | `@detectXSS` |
| `@detectSQLi` | Libinjection SQLi detection | `@detectSQLi` |
| `@validateByteRange` | Check allowed byte ranges | `@validateByteRange 32-126` |
| `@eq` | Equals | `@eq 0` |
| `@gt` | Greater than | `@gt 0` |
| `@lt` | Less than | `@lt 100` |
| `@contains` | String contains | `@contains value` |
| `@startsWith` | String starts with | `@startsWith prefix` |
| `@endsWith` | String ends with | `@endsWith suffix` |

---

## Transformation Functions

ModSecurity applies transformation functions to input before matching:

| Function | Purpose |
|----------|---------|
| `t:none` | No transformation |
| `t:utf8toUnicode` | Convert UTF-8 to Unicode |
| `t:URLDecodeUni` | URL decode with Unicode |
| `t:htmlEntityDecode` | Decode HTML entities |
| `t:jsDecode` | Decode JavaScript obfuscation |
| `t:cssDecode` | Decode CSS encoding |
| `t:removeNulls` | Remove null bytes |
| `t:compressWhitespace` | Normalize whitespace |
| `t:lowercase` | Convert to lowercase |
| `t:removeComments` | Remove HTML comments |
| `t:replaceComments` | Replace comments with space |

---

## Variables Reference

| Variable | Description |
|----------|-------------|
| `ARGS` | All query and post parameters |
| `ARGS:id` | Specific argument by name |
| `ARGS_NAMES` | All argument names |
| `REQUEST_URI` | Full request URI |
| `REQUEST_URI_RAW` | Raw URI before decoding |
| `REQUEST_HEADERS` | All request headers |
| `REQUEST_HEADERS:User-Agent` | Specific header |
| `REQUEST_METHOD` | HTTP method (GET, POST, etc.) |
| `REQUEST_BODY` | Post body content |
| `REQUEST_COOKIES` | All cookies |
| `TX` | Transaction variables |

---

## Practice Exercises

1. **Tune XSS Rules**: Adjust sensitivity to reduce false positives
2. **Create Custom Rules**: Add detection for your application's specific patterns
3. **Analyze Logs**: Use log analyzer to identify blocked attacks
4. **Test Bypasses**: Try encoding techniques to understand detection limits
