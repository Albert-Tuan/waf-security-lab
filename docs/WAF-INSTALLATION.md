# WAF Installation Guide

## Overview

This guide provides detailed instructions for setting up a Web Application Firewall using ModSecurity with Nginx.

## Prerequisites

- Linux system (Ubuntu 20.04+ recommended)
- Root/sudo access
- Basic understanding of Linux commands
- 15-30 minutes for installation

## Architecture

```mermaid
flowchart TB
    subgraph Internet["Internet"]
        Client[Client Browser]
    end
    
    subgraph WAF["WAF Layer"]
        Nginx[Nginx Reverse Proxy]
        ModSec[ModSecurity Module]
        OWASP_CRS[OWASP CRS Rules]
    end
    
    subgraph Backend["Backend"]
        App[Web Application]
        AppServer[Application Server]
    end
    
    subgraph Logs["Logging"]
        AuditLog[Audit Log]
        ErrorLog[Error Log]
    end
    
    Client --> Nginx
    Nginx --> ModSec
    ModSec --> OWASP_CRS
    ModSec --> App
    ModSec --> AuditLog
    ModSec --> ErrorLog
```

## Installation Methods

### Method 1: Docker (Recommended for Testing)

#### Prerequisites
- Docker installed
- Docker Compose installed

#### Quick Start

```bash
# Navigate to lab directory
cd labs/01-waf-setup

# Build and start the WAF
docker-compose up -d

# Check logs
docker-compose logs -f

# Test the WAF
curl http://localhost:8080
```

#### Files Included

| File | Purpose |
|-------|---------|
| `Dockerfile` | Container image definition |
| `docker-compose.yml` | Service orchestration |
| `nginx.conf` | Nginx configuration |
| `modsec-config.conf` | ModSecurity settings |
| `setup.sh` | Installation script |

### Method 2: Manual Installation (Ubuntu/Debian)

#### Step 1: Update System

```bash
sudo apt update && sudo apt upgrade -y
```

#### Step 2: Install Dependencies

```bash
sudo apt install -y \
    build-essential \
    git \
    libpcre3 \
    libpcre3-dev \
    zlib1g \
    zlib1g-dev \
    libssl-dev \
    libmodsecurity3 \
    libmodsecurity-dev \
    nginx \
    modsecurity-crs
```

#### Step 3: Install ModSecurity from Source

```bash
# Clone ModSecurity repository
git clone https://github.com/SpiderLabs/ModSecurity.git
cd ModSecurity

# Configure with Nginx connector
./configure \
    --with-PCRE=/usr \
    --with-apxs=/usr/bin/apxs2 \
    --with-pcre-jit \
    --enable-standalone-module \
    --disable-mlogc

# Compile and install
make
sudo make install
```

#### Step 4: Configure Nginx with ModSecurity

```bash
# Load ModSecurity module in nginx.conf
load_module modules/ngx_http_modsecurity_module.so;

# Create ModSecurity configuration
sudo mkdir -p /etc/nginx/modsecurity
sudo cp /path/to/modsecurity.conf /etc/nginx/modsecurity/
sudo cp /path/to/crs-setup.conf /etc/nginx/modsecurity/
```

#### Step 5: Enable ModSecurity in Nginx

Add to your Nginx server block:

```nginx
server {
    listen 80;
    server_name example.com;

    modsecurity on;
    modsecurity_rules_file /etc/nginx/modsecurity/crs/crs-setup.conf;

    location / {
        proxy_pass http://localhost:3000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
    }
}
```

#### Step 6: Download and Install OWASP CRS

```bash
# Clone OWASP CRS
sudo git clone https://github.com/coreruleset/coreruleset.git /etc/nginx/modsecurity/crs

# Enable the rules
cd /etc/nginx/modsecurity/crs
sudo cp crs-setup.conf.example crs-setup.conf
sudo mkdir -p activated_rules
sudo ln -s ../rules/*.conf activated_rules/
```

#### Step 7: Test Configuration

```bash
# Test Nginx configuration
sudo nginx -t

# Reload Nginx
sudo systemctl reload nginx
```

## Configuration Files Explained

### nginx.conf

```nginx
user nginx;
worker_processes auto;
error_log /var/log/nginx/error.log warn;
pid /var/run/nginx.pid;

events {
    worker_connections 1024;
}

http {
    include /etc/nginx/mime.types;
    default_type application/octet-stream;

    log_format main '$remote_addr - $remote_user [$time_local] "$request" '
                    '$status $body_bytes_sent "$http_referer" '
                    '"$http_user_agent" "$http_x_forwarded_for"';

    access_log /var/log/nginx/access.log main;

    sendfile on;
    tcp_nopush on;
    tcp_nodelay on;
    keepalive_timeout 65;
    types_hash_max_size 2048;

    # ModSecurity configuration
    modsecurity on;
    modsecurity_rules_file /etc/nginx/modsecurity/crs/crs-setup.conf;
}
```

### modsecurity-config.conf

```apache
# ModSecurity Configuration

# Enable ModSecurity
SecRuleEngine On

# Audit log configuration
SecAuditEngine RelevantOnly
SecAuditLogRelevantStatus "^(?:5|4(?!04))"
SecAuditLogType Serial
SecAuditLog /var/log/modsec_audit.log

# Error log configuration
SecDebugLog /var/log/modsec_debug.log
SecDebugLogLevel 0

# Request body parsing
SecRequestBodyAccess On
SecRequestBodyLimit 13107200
SecRequestBodyNoFilesLimit 131072
SecRequestBodyLimitAction Reject

# Response body parsing
SecResponseBodyAccess Off
SecResponseBodyMimeType text/plain text/html text/xml
SecResponseBodyLimit 524288
SecResponseBodyLimitAction ProcessPartial

# Limits
SecPcreMatchLimit 1000
SecPcreMatchLimitRecursion 100

# Upload keep files
SecTmpSaveUploadedFiles On
SecRequestBodyInMemoryLimit 131072

# Include OWASP CRS
Include /etc/nginx/modsecurity/crs/crs-setup.conf
Include /etc/nginx/modsecurity/crs/rules/*.conf
```

## Verifying Installation

### 1. Check ModSecurity Status

```bash
# Check if ModSecurity is loaded
nginx -V 2>&1 | grep -o 'modsecurity'

# Check ModSecurity version
curl -I http://localhost 2>&1 | grep -i 'server'
```

### 2. Test Detection

```bash
# Test XSS detection (should be blocked)
curl -i "http://localhost/?q=<script>alert(1)</script>"

# Test SQL injection (should be blocked)
curl -i "http://localhost/?id=1' OR '1'='1"
```

### 3. Check Logs

```bash
# View ModSecurity audit log
tail -f /var/log/modsec_audit.log

# View ModSecurity debug log
tail -f /var/log/modsec_debug.log
```

## Troubleshooting

### Common Issues

#### Issue 1: ModSecurity not blocking requests

**Solution**: Check if SecRuleEngine is set to On:

```bash
# In modsecurity.conf
SecRuleEngine On
```

#### Issue 2: False positives

**Solution**: Use anomaly scoring mode:

```apache
# In crs-setup.conf
SecDefaultAction "phase:1,log,auditlog,deny,status:403"
SecDefaultAction "phase:2,log,auditlog,deny,status:403"
```

#### Issue 3: Performance issues

**Solution**: Adjust PCRE limits:

```apache
SecPcreMatchLimit 1000
SecPcreMatchLimitRecursion 100
```

### Log Analysis

```bash
# Count blocked attacks
grep "msg:'" /var/log/modsec_audit.log | wc -l

# List attack types
grep "msg:'" /var/log/modsec_audit.log | cut -d"'" -f2 | sort | uniq -c

# Find top attacker IPs
grep "client:" /var/log/modsec_audit.log | cut -d' ' -f2 | sort | uniq -c | sort -rn
```

## Next Steps

1. **Review Rules**: Read [WAF-RULES-ANALYSIS.md](../docs/WAF-RULES-ANALYSIS.md)
2. **Test Attacks**: Go to [Lab 03 - Attack Simulation](../03-attack-simulation/)
3. **Customize Rules**: Go to [Lab 02 - Custom Rules](../02-custom-rules/)
4. **Analyze Logs**: Use [Log Analyzer Tool](../../tools/log-analyzer.py)

## References

- [ModSecurity Reference Manual](https://github.com/SpiderLabs/ModSecurity/wiki/Reference-Manual)
- [OWASP CRS Documentation](https://coreruleset.org/docs/)
- [Nginx Documentation](https://nginx.org/en/docs/)
