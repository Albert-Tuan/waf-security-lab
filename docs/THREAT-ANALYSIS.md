# Threat Analysis: Web Application Security

## Overview

This document analyzes the threat landscape covered by this WAF lab, mapping common web attacks to OWASP Top 10 and MITRE ATT&CK frameworks.

## OWASP Top 10 Mapping

The Open Web Application Security Project (OWASP) Top 10 represents the most critical web application security risks.

### A01 - Broken Access Control

| Aspect | Description |
|--------|-------------|
| **Risk** | Users acting outside their intended permissions |
| **WAF Rule ID** | 911100 (Method Enforcement), 920350 (Protocol Enforcement) |
| **Example Attack** | Accessing `/admin/deleteUser?id=5` without admin privileges |
| **Detection** | Rate limiting, method enforcement, directory traversal detection |

**WAF Mitigation**:
```apache
SecRule REQUEST_URI "@beginsWith /admin" \
    "phase:1,log,deny,status:403,id:900001,msg:'Admin Access Without Auth'"
```

---

### A02 - Cryptographic Failures

| Aspect | Description |
|--------|-------------|
| **Risk** | Sensitive data exposure due to weak cryptography |
| **WAF Rule ID** | 920450 (Protocol Enforcement) |
| **Example Attack** | Data transmitted over HTTP instead of HTTPS |
| **Detection** | Protocol enforcement, weak cipher detection |

**WAF Mitigation**:
```apache
SecRule !REQUEST_HEADERS:Host "@rx ^(443|8443)$" \
    "phase:1,log,deny,status:403,id:900002,msg:'HTTPS Required'"
```

---

### A03 - Injection

| Aspect | Description |
|--------|-------------|
| **Risk** | User input interpreted as command or query |
| **WAF Rules** | 941xxx (XSS), 942xxx (SQLi), 932xxx (RCE) |
| **Example Attacks** | SQLi, XSS, OS Command Injection |
| **Detection** | Pattern matching, libinjection |

#### SQL Injection (942xxx)

| Rule ID | Description |
|---------|-------------|
| 942100 | SQLi via libinjection |
| 942190 | SQL comment sequences |
| 942200 | UNION SELECT patterns |
| 942260 | SQL operators |
| 942290 | OR-based SQLi |

#### Cross-Site Scripting (941xxx)

| Rule ID | Description |
|---------|-------------|
| 941100 | XSS via libinjection |
| 941110 | XSS Filter Category 1 |
| 941120 | XSS Filter Category 2 |
| 941130 | XSS Filter Category 3 |
| 941140 | XSS in headers |

#### Command Injection (932xxx)

| Rule ID | Description |
|---------|-------------|
| 932150 | Unix command execution |
| 932160 | Windows command execution |
| 932170 | Shellshock patterns |
| 932171 | Bash domains |

---

### A04 - Insecure Design

| Aspect | Description |
|--------|-------------|
| **Risk** | Missing or ineffective security controls |
| **WAF Rules** | Rate limiting, anomaly scoring |
| **Example Attack** | Brute force login attempts |
| **Detection** | Request rate analysis |

**WAF Mitigation**:
```apache
SecRule IP:DOS_COUNTER "@gt 100" \
    "phase:1,log,deny,status:429,id:900010,msg:'Rate Limit Exceeded'"
```

---

### A05 - Security Misconfiguration

| Aspect | Description |
|--------|-------------|
| **Risk** | Improperly configured security settings |
| **WAF Rules** | 920350 (Protocol Enforcement), 930120 (Dot segments) |
| **Example Attack** | Hidden directories exposed via path traversal |
| **Detection** | Request validation, directory restriction |

---

### A06 - Vulnerable Components

| Aspect | Description |
|--------|-------------|
| **Risk** | Using components with known vulnerabilities |
| **WAF Rules** | N/A (requires dependency scanning) |
| **Example Attack** | Exploiting outdated library versions |
| **Detection** | Software Composition Analysis (SCA) |

**Additional Tools Needed**:
```bash
# Use OWASP Dependency Check
docker run --rm owasp/dependency-check --project "app" --scan "/app"
```

---

### A07 - Identification & Authentication Failures

| Aspect | Description |
|--------|-------------|
| **Risk** | Weak authentication mechanisms |
| **WAF Rules** | 920350, 911100 |
| **Example Attack** | Credential stuffing, weak session IDs |
| **Detection** | Anomaly detection, rate limiting |

---

### A08 - Software & Data Integrity Failures

| Aspect | Description |
|--------|-------------|
| **Risk** | Code and infrastructure not protected from integrity violations |
| **WAF Rules** | 931130 (RFI), 930100 (LFI) |
| **Example Attack** | Including malicious remote file |
| **Detection** | URL validation, file path checks |

---

### A09 - Security Logging & Monitoring Failures

| Aspect | Description |
|--------|-------------|
| **Risk** | Insufficient logging and monitoring |
| **WAF Rules** | All rules generate audit logs |
| **Example Attack** | Attack goes undetected |
| **Detection** | Comprehensive logging, alerting |

**Log Analysis**:
```bash
# Count blocked attacks by category
grep "msg:'SQL Injection" /var/log/modsec_audit.log | wc -l
```

---

### A10 - Server-Side Request Forgery (SSRF)

| Aspect | Description |
|--------|-------------|
| **Risk** | Server forced to make unintended requests |
| **WAF Rules** | 931130 (RFI detection) |
| **Example Attack** | Accessing `http://169.254.169.254/metadata` |
| **Detection** | URL validation, IP range blocking |

**WAF Mitigation**:
```apache
SecRule ARGS "@rx 169\.254\.(?:169\.254|\d+\.\d+)" \
    "phase:2,log,deny,status:403,id:900020,msg:'SSRF Attempt - Cloud Metadata'"
```

---

## MITRE ATT&CK Mapping

The MITRE ATT&CK framework provides a knowledge base of adversary tactics and techniques.

### Technique Mapping

| ATT&CK ID | Technique | WAF Rule ID | Mitigation |
|-----------|-----------|-------------|------------|
| T1190 | Exploit Public-Facing Application | 941xxx, 942xxx | Attack pattern detection |
| T1210 | Exploitation of Remote Services | 932xxx, 942xxx | RCE/SQLi detection |
| T1059 | Command and Scripting Interpreter | 932xxx | Command injection detection |
| T1053 | Scheduled Task/Job | 932xxx | Execution detection |
| T1071 | Application Layer Protocol | 920350 | Protocol enforcement |
| T1048 | Exfiltration Over Alternative Protocol | N/A | Network monitoring |
| T1070 | Indicator Removal | N/A | Log integrity |

### Attack Flow Analysis

```mermaid
flowchart LR
    subgraph Reconnaissance["Reconnaissance"]
        R1[Port Scanning]
        R2[Vulnerability Scanning]
        R3[OSINT]
    end
    
    subgraph InitialAccess["Initial Access"]
        I1[SQL Injection]
        I2[XSS]
        I3[Brute Force]
    end
    
    subgraph Execution["Execution"]
        E1[Command Injection]
        E2[Code Execution]
    end
    
    subgraph Persistence["Persistence"]
        P1[Backdoor]
        P2[New User]
    end
    
    subgraph Exfiltration["Exfiltration"]
        X1[Data Stolen]
    end
    
    R1 --> I1
    R2 --> I2
    R3 --> I3
    
    I1 --> E1
    I2 --> E2
    I3 --> E1
    
    E1 --> P1
    E2 --> P2
    
    P1 --> X1
    P2 --> X1
```

---

## Attack Category Summary

| Category | OWASP | MITRE ATT&CK | WAF Rules | Severity |
|----------|-------|--------------|-----------|----------|
| XSS | A03 | T1189 | 941xxx | High |
| SQLi | A03 | T1190 | 942xxx | Critical |
| LFI | A03 | T1190 | 930xxx | High |
| RFI | A08 | T1190 | 931xxx | Critical |
| RCE | A03 | T1059 | 932xxx | Critical |

---

## SOC Analyst Use Cases

### 1. Incident Detection

```bash
# Search for SQL injection attempts
grep -E "(942[0-9]{3}|SQL Injection)" /var/log/modsec_audit.log

# Search for XSS attempts
grep -E "(941[0-9]{3}|XSS)" /var/log/modsec_audit.log
```

### 2. Threat Hunting

```bash
# Find most attacked endpoints
cat /var/log/modsec_audit.log | jq -r '.transaction.request.uri' | sort | uniq -c | sort -rn | head -10

# Find top attacker IPs
cat /var/log/modsec_audit.log | jq -r '.transaction.client_ip' | sort | uniq -c | sort -rn | head -10
```

### 3. Attack Pattern Analysis

```bash
# Analyze attack timing
grep "msg:'SQL Injection" /var/log/modsec_audit.log | jq -r '.transaction.time' | cut -d' ' -f2 | cut -d: -f1 | sort | uniq -c
```

---

## Recommended Investigation Steps

For each detected attack:

1. **Identify** - What type of attack is this?
2. **Locate** - Which endpoint is targeted?
3. **Assess** - Was the attack successful?
4. **Contain** - Block the source IP if needed
5. **Document** - Record in incident tracker
6. **Remediate** - Fix the underlying vulnerability
7. **Prevent** - Update WAF rules if needed

---

## Additional Resources

- [OWASP Top 10](https://owasp.org/Top10/)
- [MITRE ATT&CK](https://attack.mitre.org/)
- [OWASP CRS Documentation](https://coreruleset.org/docs/)
- [ModSecurity Handbook](https://www.feistyduck.com/books/modsecurity-handbook/)
