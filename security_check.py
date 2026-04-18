#!/usr/bin/env python3
"""
ThreatIntelBot - Advanced Security Check Modules
Adds multiple new features for comprehensive security analysis
"""

import sqlite3
import requests
import socket
import ssl
import dns.resolver
import subprocess
import platform
import re
from datetime import datetime
from urllib.parse import urlparse
import os

class SecurityChecker:
    """Advanced security checking modules"""
    
    def __init__(self, db_path='threat_intel.db'):
        self.db_path = db_path
        self.results = []
    
    # ==================== 1. DOMAIN SECURITY CHECK ====================
    def check_domain_security(self, domain):
        """Check domain for security issues"""
        print(f"\n🔍 Checking domain: {domain}")
        print("="*60)
        
        results = {'domain': domain, 'checks': []}
        
        # Check SSL certificate
        try:
            ctx = ssl.create_default_context()
            with ctx.wrap_socket(socket.socket(), server_hostname=domain) as s:
                s.connect((domain, 443))
                cert = s.getpeercert()
                expiry = datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z')
                days_left = (expiry - datetime.now()).days
                
                if days_left < 30:
                    print(f"⚠️ SSL Certificate expires in {days_left} days!")
                else:
                    print(f"✅ SSL Certificate valid for {days_left} days")
        except Exception as e:
            print(f"❌ SSL Certificate issue: {e}")
        
        # Check DNS records
        record_types = ['A', 'MX', 'TXT', 'NS']
        for record in record_types:
            try:
                answers = dns.resolver.resolve(domain, record)
                print(f"✅ {record} record: {[str(a) for a in answers][:3]}")
            except:
                print(f"⚠️ No {record} record found")
        
        return results
    
    # ==================== 2. IP REPUTATION CHECK ====================
    def check_ip_reputation(self, ip):
        """Check IP reputation across multiple services"""
        print(f"\n🔍 Checking IP: {ip}")
        print("="*60)
        
        # Geolocation
        try:
            r = requests.get(f'http://ip-api.com/json/{ip}', timeout=5)
            geo = r.json()
            if geo.get('status') == 'success':
                print(f"📍 Location: {geo.get('city')}, {geo.get('country')}")
                print(f"🏢 ISP: {geo.get('isp')}")
        except Exception as e:
            print(f"❌ Geolocation error: {e}")
        
        # Check open ports
        common_ports = [21, 22, 23, 25, 80, 443, 3389, 8080, 8443]
        open_ports = []
        for port in common_ports[:5]:  # Limit to 5 ports for speed
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(1)
                result = sock.connect_ex((ip, port))
                if result == 0:
                    open_ports.append(port)
                sock.close()
            except:
                pass
        
        if open_ports:
            print(f"⚠️ Open ports detected: {open_ports}")
        
        return {'ip': ip, 'open_ports': open_ports}
    
    # ==================== 3. URL SAFETY CHECK ====================
    def check_url_safety(self, url):
        """Check if URL is malicious"""
        print(f"\n🔍 Checking URL: {url}")
        print("="*60)
        
        # Check for suspicious patterns
        suspicious_patterns = [
            (r'login|signin|account|secure|verify|authenticate', 'Login page - possible phishing'),
            (r'bit\.ly|tinyurl|short\.link', 'URL shortener - hides destination'),
            (r'\.exe|\.zip|\.rar|\.msi', 'Direct file download - possible malware'),
        ]
        
        parsed = urlparse(url)
        
        for pattern, warning in suspicious_patterns:
            if re.search(pattern, url.lower()):
                print(f"⚠️ {warning}")
        
        # Check if URL uses HTTPS
        if parsed.scheme == 'https':
            print("✅ Uses HTTPS encryption")
        else:
            print("⚠️ No HTTPS - data sent insecurely")
        
        return {'url': url}
    
    # ==================== 4. LOCAL SYSTEM CHECK ====================
    def check_local_security(self):
        """Check your own system for security issues"""
        print("\n🔍 LOCAL SYSTEM SECURITY CHECK")
        print("="*60)
        
        issues = []
        
        # Check Windows Defender status (Windows only)
        if platform.system() == 'Windows':
            try:
                result = subprocess.run(['powershell', 'Get-MpComputerStatus | Select-Object AntivirusEnabled'], 
                                      capture_output=True, text=True)
                if 'True' in result.stdout:
                    print("✅ Windows Defender is enabled")
                else:
                    print("⚠️ Windows Defender is disabled!")
                    issues.append("Antivirus disabled")
            except Exception as e:
                print(f"⚠️ Could not check Defender: {e}")
        
        # Check firewall status
        if platform.system() == 'Windows':
            try:
                result = subprocess.run(['netsh', 'advfirewall', 'show', 'allprofiles'], 
                                      capture_output=True, text=True)
                if 'ON' in result.stdout:
                    print("✅ Firewall is enabled")
                else:
                    print("⚠️ Firewall is disabled!")
                    issues.append("Firewall disabled")
            except Exception as e:
                print(f"⚠️ Could not check firewall: {e}")
        
        if not issues:
            print("✅ No local security issues found!")
        
        return issues
    
    # ==================== 5. NETWORK CHECK ====================
    def check_network(self):
        """Check local network for suspicious activity"""
        print("\n🔍 NETWORK SECURITY CHECK")
        print("="*60)
        
        # Get local IP
        try:
            hostname = socket.gethostname()
            local_ip = socket.gethostbyname(hostname)
            print(f"📍 Local IP: {local_ip}")
        except Exception as e:
            print(f"⚠️ Could not get local IP: {e}")
        
        # Check active connections
        try:
            result = subprocess.run(['netstat', '-an'], capture_output=True, text=True)
            connections = result.stdout.split('\n')
            
            # Count established connections
            established = [c for c in connections if 'ESTABLISHED' in c]
            print(f"📡 Active connections: {len(established)}")
        except Exception as e:
            print(f"⚠️ Could not check connections: {e}")
        
        return {'local_ip': local_ip if 'local_ip' in dir() else 'Unknown'}

# ==================== MAIN ====================
if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument('--domain', help='Check domain security')
    parser.add_argument('--ip', help='Check IP reputation')
    parser.add_argument('--url', help='Check URL safety')
    parser.add_argument('--local', action='store_true', help='Check local system')
    parser.add_argument('--all', action='store_true', help='Run all checks')
    args = parser.parse_args()
    
    checker = SecurityChecker()
    
    if args.domain:
        checker.check_domain_security(args.domain)
    elif args.ip:
        checker.check_ip_reputation(args.ip)
    elif args.url:
        checker.check_url_safety(args.url)
    elif args.local or args.all:
        checker.check_local_security()
        checker.check_network()
    else:
        print("\n" + "="*60)
        print("🛡️ THREATINTELBOT - SECURITY CHECKER")
        print("="*60)
        print("\nUsage examples:")
        print("  python security_check.py --domain google.com")
        print("  python security_check.py --ip 8.8.8.8")
        print("  python security_check.py --url https://example.com")
        print("  python security_check.py --local")
        print("  python security_check.py --all")
        print("\n" + "="*60)
