# Lab 2: Custom WAF Rules

## Overview

In this lab, you will learn how to create custom ModSecurity rules to detect specific attack patterns and protect your applications.

## Prerequisites

- Completed [Lab 1: WAF Setup](../01-waf-setup/)
- Basic understanding of ModSecurity rule syntax
- Text editor for writing rules

## Rule Structure Review

```apache
SecRule VARIABLES OPERATOR [ACTIONS]
```

| Component | Description |
|-----------|-------------|
| `SecRule` | Rule directive |
| `VARIABLES` | What to inspect (ARGS, REQUEST_URI, etc.) |
| `OPERATOR` | How to match (@rx, @pm, @detectXSS) |
| `ACTIONS` | What to do on match |

---

## Exercise 1: Basic XSS Detection Rule

### Task

Create a rule to detect basic XSS patterns in the `q` parameter.

### Solution

```apache
# Custom XSS Detection Rule
# Detects common XSS patterns in 'q' parameter

SecRule ARGS:q "@rx <script[^>]*>.*?</script>" \
    "phase:2,\
    log,\
    deny,\
    status:403,\
    id:100001,\
    msg:'Basic XSS Pattern Detected in q parameter',\
    tag:'xss',\
    severity:CRITICAL,\
    chain"
SecRule REQUEST_METHOD "@eq POST"
```

### Test Cases

| Input | Expected Result |
|-------|-----------------|
| `?q=<script>alert(1)</script>` | Blocked |
| `?q=<script src="evil.js">` | Blocked |
| `?q=hello world` | Allowed |

---

## Exercise 2: SQL Injection Detection

### Task

Create a rule to detect SQL comment sequences.

### Solution

```apache
# Custom SQL Comment Detection
# Detects SQL comment sequences used in SQL injection

SecRule ARGS|REQUEST_COOKIES "@rx (?:--|#|/\*|\*/)" \
    "phase:2,\
    log,\
    deny,\
    status:403,\
    id:100002,\
    msg:'SQL Comment Sequence Detected',\
    tag:'sqli',\
    severity:CRITICAL,\
    t:none,\
    t:normalizePath"
```

### Test Cases

| Input | Expected Result |
|-------|-----------------|
| `?id=admin'--` | Blocked |
| `?name=test#comment` | Blocked |
| `?data=/*comment*/` | Blocked |
| `?q=hello` | Allowed |

---

## Exercise 3: Command Injection Detection

### Task

Create a rule to detect command injection attempts.

### Solution

```apache
# Command Injection Detection
# Detects shell metacharacters and command patterns

SecRule ARGS "@rx (?:[;&]|\b(?:cat|ls|dir|whoami|id|wget|curl|nc|bash|sh)\b)" \
    "phase:2,\
    log,\
    deny,\
    status:403,\
    id:100003,\
    msg:'Potential Command Injection Detected',\
    tag:'rce',\
    severity:CRITICAL,\
    t:none,\
    t:lowercase"
```

### Test Cases

| Input | Expected Result |
|-------|-----------------|
| `?cmd=;ls` | Blocked |
| `?cmd=| cat /etc/passwd` | Blocked |
| `?cmd=whoami` | Blocked |
| `?q=hello` | Allowed |

---

## Exercise 4: Path Traversal Detection

### Task

Create a rule to detect directory traversal attempts.

### Solution

```apache
# Path Traversal Detection
# Detects directory traversal patterns

SecRule REQUEST_URI|ARGS "@rx (?:\.\.[\\/]|%2e%2e[\\/]|%252e%252e[\\/])" \
    "phase:1,\
    log,\
    deny,\
    status:403,\
    id:100004,\
    msg:'Path Traversal Attempt Detected',\
    tag:'lfi',\
    severity:HIGH,\
    t:none,\
    t:urlDecodeUni"
```

### Test Cases

| Input | Expected Result |
|-------|-----------------|
| `?file=../../../etc/passwd` | Blocked |
| `?path=..\\..\\windows\\system32` | Blocked |
| `?page=normal.html` | Allowed |

---

## Exercise 5: Rate Limiting Rule

### Task

Create a rule to limit requests from the same IP.

### Solution

```apache
# Rate Limiting Rule
# Blocks IPs making more than 100 requests per minute

SecRule IP:DOS_COUNTER "@gt 100" \
    "phase:1,\
    log,\
    deny,\
    status:429,\
    id:100005,\
    msg:'Rate Limit Exceeded',\
    tag:'dos',\
    severity:WARNING,\
    expirevar:IP.DOS_COUNTER=60"
```

---

## Exercise 6: Block Specific User Agents

### Task

Create a rule to block requests from specific suspicious user agents.

### Solution

```apache
# Suspicious User Agent Blocking
# Blocks common attack tool user agents

SecRule REQUEST_HEADERS:User-Agent "@rx (?:sqlmap|nikto|nmap|masscan|metasploit|burp|hydra)" \
    "phase:1,\
    log,\
    deny,\
    status:403,\
    id:100006,\
    msg:'Suspicious User Agent Blocked',\
    tag:'scanner',\
    severity:MEDIUM,\
    t:none,\
    t:lowercase"
```

---

## Exercise 7: Positive Security Model

### Task

Create rules that ONLY allow specific patterns (whitelist approach).

### Solution

```apache
# Positive Security - Only allow alphanumeric IDs
SecRule ARGS:id "@rx ^[a-zA-Z0-9]+$" \
    "phase:2,\
    pass,\
    id:100007"

SecRule ARGS:id "!@rx ^[a-zA-Z0-9]+$" \
    "phase:2,\
    log,\
    deny,\
    status:403,\
    id:100008,\
    msg:'Invalid ID Format - Only alphanumeric allowed',\
    tag:'validation'"

# Positive Security - Only allow specific actions
SecRule ARGS:action "@rx ^(read|write|update|delete)$" \
    "phase:2,\
    pass,\
    id:100009"

SecRule ARGS:action "!@rx ^(read|write|update|delete)$" \
    "phase:2,\
    log,\
    deny,\
    status:403,\
    id:100010,\
    msg:'Invalid Action - Not in whitelist',\
    tag:'validation'"
```

---

## Testing Your Rules

### 1. Using curl

```bash
# Test XSS rule
curl -i "http://localhost:8080/?q=<script>alert(1)</script>"

# Test SQLi rule
curl -i "http://localhost:8080/?id=admin'--"

# Test command injection
curl -i "http://localhost:8080/?cmd=;ls"
```

### 2. Expected Responses

| Attack | Response Code | Message |
|--------|---------------|---------|
| XSS | 403 | Basic XSS Pattern Detected |
| SQLi | 403 | SQL Comment Sequence Detected |
| Command Injection | 403 | Potential Command Injection |
| Normal | 200 | Success |

### 3. Check Logs

```bash
# View blocked requests
tail -f /var/log/modsec_audit.log

# Filter by rule ID
grep "id:100001" /var/log/modsec_audit.log
```

---

## Rule Testing Scenarios

Test scenarios are available in `test-scenarios/` directory.

| File | Description |
|------|-------------|
| `xss-tests.txt` | XSS detection test cases |
| `sqli-tests.txt` | SQL injection test cases |
| `rce-tests.txt` | Command injection test cases |
| `expected-results.txt` | Expected outcomes |

### Run All Tests

```bash
# Using the test script
./test-rules.sh --all
```

---

## Best Practices

1. **Always use IDs**: Each rule should have a unique ID
2. **Include messages**: Add descriptive `msg:` for logging
3. **Use tags**: Categorize rules with `tag:` directive
4. **Set severity**: Appropriate severity levels
5. **Test thoroughly**: Verify both block and allow cases
6. **Monitor logs**: Check for false positives
7. **Start in detection mode**: Use `pass` before `deny`

---

## Debugging Rules

### Enable Debug Logging

```apache
SecDebugLog /var/log/modsec_debug.log
SecDebugLogLevel 3
```

### Common Issues

| Issue | Solution |
|-------|----------|
| Rule not matching | Check phase, variable, operator |
| False positives | Narrow the regex pattern |
| Performance issues | Reduce regex complexity |
| Not blocking | Check SecRuleEngine is On |

---

## Next Steps

1. Analyze OWASP CRS rules in `analysis/owasp-crs-rules/`
2. Test attack bypass techniques in [Lab 03](../03-attack-simulation/)
3. Use [Log Analyzer Tool](../../tools/log-analyzer.py) to review results

---

## Reference

- [ModSecurity Reference Manual](https://github.com/SpiderLabs/ModSecurity/wiki/Reference-Manual)
- [OWASP CRS Documentation](https://coreruleset.org/docs/)
