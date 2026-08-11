#!/bin/bash
# Rule Tester Script
# ===================

set -e

# Configuration
WAF_URL="${WAF_URL:-http://localhost:8080}"
PAYLOAD_DIR="${PAYLOAD_DIR:-../03-attack-simulation/payloads}"
REPORT_FILE="rule-test-report-$(date +%Y%m%d-%H%M%S).txt"

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

echo "======================================"
echo "WAF Rule Tester"
echo "======================================"
echo "Target: $WAF_URL"
echo "Report: $REPORT_FILE"

# Initialize report
echo "Rule Test Report - $(date)" > "$REPORT_FILE"
echo "Target: $WAF_URL" >> "$REPORT_FILE"
echo "======================================" >> "$REPORT_FILE"

# Test counter
total=0
passed=0
failed=0

test_rule() {
    local name="$1"
    local payload="$2"
    local expected="$3"
    local rule_id="$4"
    
    ((total++))
    
    response=$(curl -s -o /dev/null -w "%{http_code}" "$WAF_URL/?$payload" 2>/dev/null || echo "000")
    
    if [ "$response" = "$expected" ]; then
        echo -e "${GREEN}[PASS]${NC} $name - Rule $rule_id"
        ((passed++))
        echo "[PASS] $name | Rule $rule_id | Status: $response" >> "$REPORT_FILE"
    else
        echo -e "${RED}[FAIL]${NC} $name - Rule $rule_id"
        echo -e "       Expected: $expected, Got: $response"
        ((failed++))
        echo "[FAIL] $name | Rule $rule_id | Expected: $expected | Got: $response" >> "$REPORT_FILE"
        echo "       Payload: $payload" >> "$REPORT_FILE"
    fi
}

# Test XSS Rules
echo ""
echo "Testing XSS Detection Rules..."

test_rule "Script Tag" "q=%3Cscript%3Ealert(1)%3C/script%3E" "403" "941100"
test_rule "Event Handler" "q=%3Cimg%20src=x%20onerror=alert(1)%3E" "403" "941110"
test_rule "JavaScript URI" "q=javascript:alert(1)" "403" "941130"

# Test SQLi Rules
echo ""
echo "Testing SQL Injection Detection Rules..."

test_rule "OR Bypass" "id=1%27%20OR%20%271%27%3D%271" "403" "942100"
test_rule "Comment Injection" "username=admin%27--" "403" "942190"
test_rule "UNION SELECT" "id=1%20UNION%20SELECT%20NULL--" "403" "942200"

# Test RCE Rules
echo ""
echo "Testing Command Injection Rules..."

test_rule "Semicolon Command" "cmd=%3Bls" "403" "932150"
test_rule "Pipe Command" "cmd=%7Cwhoami" "403" "932150"

# Test LFI Rules
echo ""
echo "Testing LFI Detection Rules..."

test_rule "Path Traversal" "file=..%2F..%2F..%2Fetc%2Fpasswd" "403" "930110"

# Summary
echo ""
echo "======================================"
echo "SUMMARY"
echo "======================================"
echo "Total Tests: $total"
echo -e "${GREEN}Passed: $passed${NC}"
echo -e "${RED}Failed: $failed${NC}"
echo ""
echo "Report saved to: $REPORT_FILE"
