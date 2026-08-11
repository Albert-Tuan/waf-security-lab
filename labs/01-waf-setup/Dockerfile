FROM owasp/modsecurity-crs:nginx-alpine

LABEL maintainer="WAF Security Lab"
LABEL description="ModSecurity WAF with OWASP CRS"

# Switch to root for package installation
USER root

# Install additional tools for testing
RUN apk add --no-cache \
    curl \
    wget \
    jq \
    logrotate \
    vim

# Create directories
RUN mkdir -p /var/log/modsecurity \
    && mkdir -p /etc/modsecurity/custom-rules

# Copy custom configurations
COPY modsec-config.conf /etc/modsecurity/modsecurity.conf
COPY crs-setup.conf /etc/modsecurity/crs/crs-setup.conf
COPY rules/*.conf /etc/modsecurity/crs/rules/ || true

# Set permissions
RUN chown -R nginx:nginx /var/log/modsecurity \
    && chown -R nginx:nginx /etc/modsecurity

# Switch back to nginx user
USER nginx

# Expose ports
EXPOSE 80 443

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD curl -f http://localhost/health || exit 1

# Start nginx
CMD ["nginx", "-g", "daemon off;"]
