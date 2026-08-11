#!/bin/bash
# WAF Setup Script
# =================
# This script sets up ModSecurity with Nginx and OWASP CRS

set -e

echo "==================================="
echo "WAF Security Lab Setup"
echo "==================================="

# Color codes for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Check if running as root
if [ "$EUID" -ne 0 ]; then
    echo -e "${RED}Please run as root or with sudo${NC}"
    exit 1
fi

echo -e "${YELLOW}Starting WAF installation...${NC}"

# Detect OS
if [ -f /etc/os-release ]; then
    . /etc/os-release
    OS=$ID
else
    echo -e "${RED}Cannot detect OS${NC}"
    exit 1
fi

echo -e "${GREEN}Detected OS: $OS${NC}"

install_ubuntu() {
    echo -e "${YELLOW}Installing for Ubuntu/Debian...${NC}"

    # Update system
    apt update && apt upgrade -y

    # Install dependencies
    apt install -y \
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
        libnginx-mod-http-modsecurity

    # Download OWASP CRS
    cd /tmp
    git clone https://github.com/coreruleset/coreruleset.git
    mkdir -p /etc/nginx/modsecurity
    cp -r coreruleset/* /etc/nginx/modsecurity/

    # Configure
    cd /etc/nginx/modsecurity
    cp crs-setup.conf.example crs-setup.conf
    mkdir -p activated_rules
    ln -s ../rules/*.conf activated_rules/

    echo -e "${GREEN}Installation complete!${NC}"
}

install_centos() {
    echo -e "${YELLOW}Installing for CentOS/RHEL...${NC}"

    # Install EPEL
    yum install -y epel-release

    # Install dependencies
    yum install -y \
        gcc \
        gcc-c++ \
        flex \
        bison \
        make \
        curl \
        git \
        pcre \
        pcre-devel \
        zlib \
        zlib-devel \
        openssl \
        openssl-devel \
        mod_security

    # Download OWASP CRS
    cd /tmp
    git clone https://github.com/coreruleset/coreruleset.git
    mkdir -p /etc/httpd/modsecurity.d
    cp -r coreruleset/* /etc/httpd/modsecurity.d/

    echo -e "${GREEN}Installation complete!${NC}"
}

# Run OS-specific installation
case $OS in
    ubuntu|debian)
        install_ubuntu
        ;;
    centos|rhel|fedora)
        install_centos
        ;;
    *)
        echo -e "${RED}Unsupported OS: $OS${NC}"
        exit 1
        ;;
esac

# Verify installation
echo ""
echo -e "${YELLOW}Verifying installation...${NC}"

if command -v nginx &> /dev/null; then
    echo -e "${GREEN}✓ Nginx installed${NC}"
else
    echo -e "${RED}✗ Nginx not found${NC}"
fi

if nginx -V 2>&1 | grep -q modsecurity; then
    echo -e "${GREEN}✓ ModSecurity module loaded${NC}"
else
    echo -e "${RED}✗ ModSecurity module not found${NC}"
fi

echo ""
echo -e "${GREEN}==================================="
echo "Setup complete!"
echo "==================================="
echo ""
echo "Next steps:"
echo "1. Copy nginx.conf to /etc/nginx/nginx.conf"
echo "2. Copy modsec-config.conf to /etc/nginx/modsecurity/modsecurity.conf"
echo "3. Run: nginx -t"
echo "4. Run: systemctl reload nginx"
echo ""
echo "Test the WAF:"
echo "curl http://localhost/?q=<script>alert(1)</script>"
echo ""
