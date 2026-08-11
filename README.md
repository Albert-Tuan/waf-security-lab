# Web Application Firewall Security Lab

![WAF](https://img.shields.io/badge/WAF-ModSecurity-orange)
![OWASP CRS](https://img.shields.io/badge/OWASP%20CRS-v4.2-green)
![Nginx](https://img.shields.io/badge/Nginx-1.24-blue)
![License](https://img.shields.io/badge/License-MIT-yellow)

> A comprehensive Web Application Firewall (WAF) security lab for learning and practicing attack detection using ModSecurity, Nginx, and OWASP Core Rule Set (CRS).

## Table of Contents

- [Overview](#overview)
- [Features](#features)
- [Architecture](#architecture)
- [Quick Start](#quick-start)
- [Labs](#labs)
- [Documentation](#documentation)
- [Tools](#tools)
- [Attack Categories Covered](#attack-categories-covered)
- [Contributing](#contributing)
- [License](#license)

## Overview

This project is a hands-on security lab focused on **Web Application Firewall deployment, configuration, and attack detection**. It demonstrates practical knowledge of:

- Deploying and configuring ModSecurity with Nginx
- Analyzing and customizing OWASP CRS rules
- Understanding attack patterns (XSS, SQLi, LFI, RFI, RCE)
- Writing custom detection rules
- Simulating and analyzing attack scenarios

This lab is designed for aspiring **SOC Analysts**, **Security Engineers**, and anyone interested in **Web Application Security**.

## Features

- **ModSecurity + Nginx Setup**: Complete installation guide with Docker containerization
- **OWASP CRS Integration**: Industry-standard rule sets for attack detection
- **Custom Rules Development**: Write your own detection rules
- **Attack Simulation**: Test WAF effectiveness with real-world payloads
- **Log Analysis**: Tools for parsing and analyzing security logs
- **Detailed Documentation**: In-depth analysis of each attack category

## Architecture

```mermaid
flowchart TB
    subgraph Client["Client"]
        A["Attacker"] --> |Malicious Request| WAF
    end
    
    subgraph WAFLayer["WAF Layer"]
        WAF["ModSecurity<br/>+ OWASP CRS"] --> |Allowed| Backend
        WAF --> |Blocked| Block["403 Forbidden"]
    end
    
    subgraph Backend["Backend"]
        Nginx["Nginx Web Server"] --> App["Application"]
        Nginx --> Logs["Log Files"]
    end
    
    subgraph Analysis["Security Analysis"]
        Logs --> Analyzer["Log Analyzer"]
        Analyzer --> Reports["Security Reports"]
    end
```

### Request Flow

1. **Client Request** → WAF Layer
2. **ModSecurity Inspection** → Check against OWASP CRS rules
3. **Decision**: Allow (pass to backend) or Block (403 Forbidden)
4. **Logging** → All decisions logged for analysis

## Quick Start

### Prerequisites

- Docker & Docker Compose
- Linux/Unix system (or WSL for Windows)
- Basic understanding of HTTP protocol

### Run with Docker

```bash
# Clone the repository
git clone https://github.com/yourusername/waf-security-lab.git
cd waf-security-lab

# Build and run the WAF environment
cd labs/01-waf-setup
docker-compose up -d

# Access the WAF-protected application
curl http://localhost:8080
```

### Test XSS Detection

```bash
# This should be blocked by WAF
curl "http://localhost:8080/search?q=<script>alert('XSS')</script>"

# This should be blocked by WAF
curl "http://localhost:8080/search?q=' OR 1=1--"
```

## Labs

### Lab 1: WAF Setup
**Location**: `labs/01-waf-setup/`

Learn how to:
- Install ModSecurity from source
- Configure Nginx with ModSecurity module
- Install and configure OWASP CRS
- Enable audit and error logging

**Files**:
- `Dockerfile` - Container configuration
- `nginx.conf` - Nginx configuration
- `modsec-config.conf` - ModSecurity settings
- `setup.sh` - Automated setup script

### Lab 2: Custom Rules
**Location**: `labs/02-custom-rules/`

Learn how to:
- Write custom SecRules
- Create rule exceptions
- Test rule effectiveness
- Debug rule matching

**Files**:
- `custom-xss.rules` - Custom XSS detection rules
- `custom-sqli.rules` - Custom SQL injection rules
- `test-scenarios/` - Test cases with expected results

### Lab 3: Attack Simulation
**Location**: `labs/03-attack-simulation/`

Learn how to:
- Simulate real-world attacks
- Analyze WAF responses
- Test bypass techniques
- Document findings

**Files**:
- `payloads/xss-payloads.txt` - XSS attack vectors
- `payloads/sqli-payloads.txt` - SQL injection payloads
- `payloads/rce-payloads.txt` - RCE attack vectors
- `test-waf.sh` - Automated testing script

## Documentation

Detailed documentation is available in the `docs/` folder:

| Document | Description |
|----------|-------------|
| [WAF-INSTALLATION.md](docs/WAF-INSTALLATION.md) | Complete installation guide |
| [WAF-RULES-ANALYSIS.md](docs/WAF-RULES-ANALYSIS.md) | In-depth rule analysis |
| [WAF-BYPASS-TECHNIQUES.md](docs/WAF-BYPASS-TECHNIQUES.md) | Common bypass techniques |
| [THREAT-ANALYSIS.md](docs/THREAT-ANALYSIS.md) | Threat landscape analysis |

## Tools

### Log Analyzer
**Location**: `tools/log-analyzer.py`

```python
# Analyze ModSecurity logs
python tools/log-analyzer.py --log-file analysis/logs/modsec_audit.log
```

Features:
- Parse JSON and standard log formats
- Group attacks by category
- Generate statistics
- Export to CSV/JSON

### Rule Tester
**Location**: `tools/rule-tester.sh`

```bash
# Test rules against payloads
./tools/rule-tester.sh --payload xss-payloads.txt
```

## Attack Categories Covered

| Attack | Description | Detection Method |
|--------|-------------|------------------|
| **XSS** | Cross-Site Scripting | Regex patterns, libinjection |
| **SQLi** | SQL Injection | Regex patterns, libinjection |
| **LFI** | Local File Inclusion | Path traversal detection |
| **RFI** | Remote File Inclusion | URL validation |
| **RCE** | Remote Code Execution | Command injection patterns |

### OWASP CRS Rule Files

| File | Purpose |
|------|---------|
| `REQUEST-930-APPLICATION-ATTACK-LFI.conf` | LFI attack detection |
| `REQUEST-931-APPLICATION-ATTACK-RFI.conf` | RFI attack detection |
| `REQUEST-932-APPLICATION-ATTACK-RCE.conf` | RCE attack detection |
| `REQUEST-941-APPLICATION-ATTACK-XSS.conf` | XSS attack detection |
| `REQUEST-942-APPLICATION-ATTACK-SQLI.conf` | SQLi attack detection |

## Analysis & Reports

The `analysis/` folder contains:
- Annotated OWASP CRS rules with detailed comments
- Sample log files for training
- Security analysis reports

## Learning Outcomes

After completing this lab, you will understand:

- [ ] How WAFs work at the HTTP layer
- [ ] ModSecurity rule syntax and operators
- [ ] OWASP CRS structure and configuration
- [ ] How to detect common web attacks
- [ ] WAF bypass techniques and mitigations
- [ ] Log analysis for security monitoring
- [ ] SIEM integration concepts

## CV/Resume Keywords

Add these to your resume when describing this project:

```
- Web Application Firewall (WAF) deployment
- ModSecurity configuration and tuning
- OWASP Top 10 mitigation
- Intrusion Detection/Prevention
- Security rule development
- Log analysis and threat hunting
- HTTP protocol security
- Containerization (Docker)
```

## Contributing

Contributions are welcome! Please read the contribution guidelines first.

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'feat: add amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## References

- [OWASP ModSecurity Core Rule Set](https://coreruleset.org/)
- [ModSecurity Reference Manual](https://github.com/SpiderLabs/ModSecurity/wiki/Reference-Manual)
- [OWASP Top 10](https://owasp.org/Top10/)
- [MITRE ATT&CK](https://attack.mitre.org/)

---

**Disclaimer**: This project is for educational purposes only. Do not use the attack payloads for malicious purposes.
