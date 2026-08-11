#!/usr/bin/env python3
"""
ModSecurity Log Analyzer
========================
A comprehensive tool for analyzing ModSecurity audit logs and generating security reports.

Author: WAF Security Lab
License: MIT
"""

import argparse
import json
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional

try:
    import readline  # For better input handling
except ImportError:
    pass


class ModSecurityLogAnalyzer:
    """Analyzes ModSecurity audit logs and generates reports."""
    
    # Attack category patterns
    ATTACK_PATTERNS = {
        'xss': [
            r'msg:.*(?:XSS|xss)',
            r'id:94[0-9]{3}',
            r'<script',
            r'on\w+\s*=',
            r'javascript:',
        ],
        'sqli': [
            r'msg:.*(?:SQL|sql|SQLi|sqli|injection)',
            r'id:942[0-9]{3}',
            r'(?:union|select|insert|update|delete|drop)\s',
            r'--\s*$',
            r'\bor\b.*=.*',
        ],
        'lfi': [
            r'msg:.*(?:LFI|lfi|local\s+file)',
            r'id:930[0-9]{3}',
            r'\.\.[\\/]',
            r'/etc/passwd',
        ],
        'rfi': [
            r'msg:.*(?:RFI|rfi|remote\s+file)',
            r'id:931[0-9]{3}',
            r'http[s]?://',
        ],
        'rce': [
            r'msg:.*(?:RCE|rce|command)',
            r'id:932[0-9]{3}',
            r';(?:ls|cat|whoami|id)',
            r'\|\s*\w+',
            r'`.*`',
        ],
    }
    
    def __init__(self, log_file: str):
        self.log_file = Path(log_file)
        self.entries: List[Dict] = []
        self.stats = {
            'total_requests': 0,
            'blocked_requests': 0,
            'allowed_requests': 0,
            'attacks_by_category': Counter(),
            'top_attackers': Counter(),
            'top_targets': Counter(),
            'attacks_by_hour': Counter(),
        }
        
    def parse_log_entry(self, raw_entry: str) -> Optional[Dict]:
        """Parse a single ModSecurity audit log entry."""
        entry = {
            'timestamp': None,
            'client_ip': None,
            'server_ip': None,
            'request_uri': None,
            'request_method': None,
            'http_status': None,
            'matched_rules': [],
            'attack_category': None,
            'raw': raw_entry,
        }
        
        # Extract timestamp
        timestamp_match = re.search(r'\[(\d{2}/\w+/\d{4}:\d{2}:\d{2}:\d{2})', raw_entry)
        if timestamp_match:
            try:
                entry['timestamp'] = datetime.strptime(
                    timestamp_match.group(1), '%d/%b/%Y:%H:%M:%S'
                )
            except ValueError:
                pass
        
        # Extract client IP
        ip_match = re.search(r'^(\d+\.\d+\.\d+\.\d+)', raw_entry, re.MULTILINE)
        if ip_match:
            entry['client_ip'] = ip_match.group(1)
        
        # Extract request details
        request_match = re.search(
            r'"(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+(\S+)\s+HTTP/[\d.]+"',
            raw_entry
        )
        if request_match:
            entry['request_method'] = request_match.group(1)
            entry['request_uri'] = request_match.group(2)
        
        # Extract HTTP status
        status_match = re.search(r'HTTP/\d\.\d"\s+(\d{3})', raw_entry)
        if status_match:
            entry['http_status'] = int(status_match.group(1))
        
        # Extract matched rules
        rule_matches = re.findall(r'id:"?(\d+)"?|msg:"([^"]+)"', raw_entry)
        for rule_id, rule_msg in rule_matches:
            if rule_id:
                entry['matched_rules'].append(rule_id)
        
        # Categorize attack
        entry['attack_category'] = self._categorize_attack(raw_entry)
        
        return entry
    
    def _categorize_attack(self, raw_entry: str) -> Optional[str]:
        """Categorize the attack type based on log content."""
        for category, patterns in self.ATTACK_PATTERNS.items():
            for pattern in patterns:
                if re.search(pattern, raw_entry, re.IGNORECASE):
                    return category
        return None
    
    def parse_json_log(self, raw_entry: str) -> Optional[Dict]:
        """Parse JSON formatted log entry."""
        try:
            return json.loads(raw_entry)
        except json.JSONDecodeError:
            return None
    
    def analyze(self) -> None:
        """Analyze the log file and populate statistics."""
        if not self.log_file.exists():
            print(f"Error: Log file not found: {self.log_file}")
            sys.exit(1)
        
        print(f"Analyzing log file: {self.log_file}")
        
        with open(self.log_file, 'r', encoding='utf-8', errors='ignore') as f:
            raw_data = f.read()
        
        # Try parsing as JSON first
        if raw_data.strip().startswith('{'):
            self.entries = self._parse_json_entries(raw_data)
        else:
            self.entries = self._parse_text_entries(raw_data)
        
        # Calculate statistics
        self._calculate_statistics()
        
        print(f"Parsed {len(self.entries)} log entries")
    
    def _parse_json_entries(self, raw_data: str) -> List[Dict]:
        """Parse JSON formatted entries."""
        entries = []
        for line in raw_data.split('\n'):
            line = line.strip()
            if not line:
                continue
            entry = self.parse_json_log(line)
            if entry:
                entries.append(entry)
        return entries
    
    def _parse_text_entries(self, raw_data: str) -> List[Dict]:
        """Parse text formatted entries."""
        entries = []
        # Split by timestamp headers
        parts = re.split(r'\n(?=\d{10})\n', raw_data)
        for part in parts:
            if not part.strip():
                continue
            entry = self.parse_log_entry(part)
            if entry and (entry['client_ip'] or entry['attack_category']):
                entries.append(entry)
        return entries
    
    def _calculate_statistics(self) -> None:
        """Calculate statistics from parsed entries."""
        for entry in self.entries:
            self.stats['total_requests'] += 1
            
            if entry.get('http_status') == 403:
                self.stats['blocked_requests'] += 1
            else:
                self.stats['allowed_requests'] += 1
            
            # Categorize attacks
            if entry.get('attack_category'):
                self.stats['attacks_by_category'][entry['attack_category']] += 1
            
            # Track attackers
            if entry.get('client_ip'):
                self.stats['top_attackers'][entry['client_ip']] += 1
            
            # Track targets
            if entry.get('request_uri'):
                self.stats['top_targets'][entry['request_uri']] += 1
            
            # Track by hour
            if entry.get('timestamp'):
                hour = entry['timestamp'].strftime('%Y-%m-%d %H:00')
                self.stats['attacks_by_hour'][hour] += 1
    
    def print_summary(self) -> None:
        """Print analysis summary to console."""
        print("\n" + "=" * 50)
        print("MODSECURITY LOG ANALYSIS SUMMARY")
        print("=" * 50)
        
        print(f"\nTotal Requests: {self.stats['total_requests']}")
        print(f"Blocked Requests: {self.stats['blocked_requests']}")
        print(f"Allowed Requests: {self.stats['allowed_requests']}")
        
        if self.stats['total_requests'] > 0:
            block_rate = (self.stats['blocked_requests'] / self.stats['total_requests']) * 100
            print(f"Block Rate: {block_rate:.2f}%")
        
        # Attacks by category
        print("\n--- Attacks by Category ---")
        for category, count in self.stats['attacks_by_category'].most_common():
            print(f"  {category.upper()}: {count}")
        
        # Top attackers
        print("\n--- Top Attackers ---")
        for ip, count in self.stats['top_attackers'].most_common(10):
            print(f"  {ip}: {count} requests")
        
        # Top targets
        print("\n--- Top Targeted Endpoints ---")
        for uri, count in self.stats['top_targets'].most_common(10):
            print(f"  {uri}: {count} requests")
        
        # Attack timeline
        print("\n--- Attack Timeline (Last 10 Hours) ---")
        for hour, count in list(self.stats['attacks_by_hour'].most_common(10)):
            print(f"  {hour}: {count} attacks")
    
    def generate_report(self, output_file: str, format: str = 'json') -> None:
        """Generate a report file."""
        report_data = {
            'generated_at': datetime.now().isoformat(),
            'log_file': str(self.log_file),
            'statistics': {
                'total_requests': self.stats['total_requests'],
                'blocked_requests': self.stats['blocked_requests'],
                'allowed_requests': self.stats['allowed_requests'],
            },
            'attacks_by_category': dict(self.stats['attacks_by_category']),
            'top_attackers': dict(self.stats['top_attackers'].most_common(20)),
            'top_targets': dict(self.stats['top_targets'].most_common(20)),
            'attack_timeline': dict(self.stats['attacks_by_hour']),
        }
        
        if format == 'json':
            with open(output_file, 'w') as f:
                json.dump(report_data, f, indent=2, default=str)
        elif format == 'csv':
            import csv
            with open(output_file, 'w', newline='') as f:
                writer = csv.writer(f)
                writer.writerow(['Category', 'Count'])
                for cat, count in self.stats['attacks_by_category'].items():
                    writer.writerow([cat, count])
        
        print(f"\nReport saved to: {output_file}")
    
    def export_to_csv(self, output_file: str) -> None:
        """Export detailed entries to CSV."""
        import csv
        
        with open(output_file, 'w', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(f, fieldnames=[
                'timestamp', 'client_ip', 'request_method', 'request_uri',
                'http_status', 'attack_category', 'matched_rules'
            ])
            writer.writeheader()
            
            for entry in self.entries:
                writer.writerow({
                    'timestamp': entry.get('timestamp', ''),
                    'client_ip': entry.get('client_ip', ''),
                    'request_method': entry.get('request_method', ''),
                    'request_uri': entry.get('request_uri', ''),
                    'http_status': entry.get('http_status', ''),
                    'attack_category': entry.get('attack_category', ''),
                    'matched_rules': ','.join(entry.get('matched_rules', [])),
                })
        
        print(f"CSV export saved to: {output_file}")


def main():
    parser = argparse.ArgumentParser(
        description='ModSecurity Log Analyzer - Analyze WAF security logs'
    )
    parser.add_argument(
        '-f', '--file',
        required=True,
        help='Path to ModSecurity audit log file'
    )
    parser.add_argument(
        '-o', '--output',
        help='Output file for report (optional)'
    )
    parser.add_argument(
        '--format',
        choices=['json', 'csv'],
        default='json',
        help='Output format (default: json)'
    )
    parser.add_argument(
        '--export-csv',
        help='Export detailed entries to CSV file'
    )
    parser.add_argument(
        '-v', '--verbose',
        action='store_true',
        help='Verbose output'
    )
    
    args = parser.parse_args()
    
    # Create analyzer
    analyzer = ModSecurityLogAnalyzer(args.file)
    
    # Analyze logs
    analyzer.analyze()
    
    # Print summary
    analyzer.print_summary()
    
    # Generate report if requested
    if args.output:
        analyzer.generate_report(args.output, args.format)
    
    # Export CSV if requested
    if args.export_csv:
        analyzer.export_to_csv(args.export_csv)
    
    return 0


if __name__ == '__main__':
    sys.exit(main())
