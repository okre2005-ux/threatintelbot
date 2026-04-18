#!/usr/bin/env python3
"""
Fixed Security Check - With Clear Risk Benchmarks
"""

import socket
import whois
import re
import ssl
import datetime
import requests
import sqlite3
from urllib.parse import urlparse

class FixedSecurityCheck:
    def __init__(self, target):
        self.target = target.strip()
        self.indicator_type = self.detect_type()
        self.score = 0
        self.findings = []
        self.threat_sources = []
        self.results = {
            'type': self.indicator_type,
            'value': target,
            'score': 0,
            'status': 'INFORMATIONAL',
            'risk_level': '🟢 LOW',
            'findings': [],
            'recommendation': ''
        }
    
    def detect_type(self):
        target = self.target.lower()
        ip_pattern = re.compile(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$')
        if ip_pattern.match(target):
            return 'ip'
        if re.match(r'^[a-f0-9]{32}$', target):
            return 'hash'
        if target.startswith('http://') or target.startswith('https://'):
            return 'url'
        return 'domain'
    
    def check_ssl(self):
        """Check SSL certificate"""
        try:
            ctx = ssl.create_default_context()
            with ctx.wrap_socket(socket.socket(), server_hostname=self.target) as s:
                s.connect((self.target, 443))
                cert = s.getpeercert()
                
                expiry = datetime.datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z')
                days_left = (expiry - datetime.datetime.now()).days
                
                if days_left < 0:
                    self.score += 35
                    self.findings.append(f"🔴 SSL CERTIFICATE EXPIRED (by {-days_left} days)")
                elif days_left < 7:
                    self.score += 25
                    self.findings.append(f"🟠 SSL expires in {days_left} days (CRITICAL)")
                elif days_left < 30:
                    self.score += 15
                    self.findings.append(f"🟡 SSL expires in {days_left} days")
                else:
                    self.findings.append(f"🟢 SSL valid ({days_left} days)")
                    
        except ssl.SSLCertVerificationError as e:
            if "self-signed" in str(e).lower():
                self.score += 30
                self.findings.append("🔴 SELF-SIGNED SSL CERTIFICATE - Impersonation risk")
            elif "certificate has expired" in str(e).lower():
                self.score += 35
                self.findings.append("🔴 SSL CERTIFICATE EXPIRED")
            else:
                self.score += 25
                self.findings.append(f"🟠 SSL CERTIFICATE INVALID: {str(e)[:50]}")
                
        except ConnectionRefusedError:
            self.score += 20
            self.findings.append("🟠 NO HTTPS - Data transmitted insecurely")
        except socket.gaierror:
            self.score += 15
            self.findings.append("🟡 Domain does not resolve")
        except Exception as e:
            self.score += 15
            self.findings.append(f"🟡 SSL/TLS issue: {str(e)[:50]}")
    
    def check_whois(self):
        """Check domain age"""
        try:
            w = whois.whois(self.target)
            if w.creation_date:
                if isinstance(w.creation_date, list):
                    creation = w.creation_date[0]
                else:
                    creation = w.creation_date
                age = (datetime.datetime.now() - creation).days
                
                if age < 7:
                    self.score += 30
                    self.findings.append(f"🔴 Domain created {age} days ago (BRAND NEW - HIGH RISK)")
                elif age < 30:
                    self.score += 20
                    self.findings.append(f"🟠 Domain created {age} days ago (RECENT)")
                elif age < 90:
                    self.score += 10
                    self.findings.append(f"🟡 Domain created {age} days ago")
                else:
                    self.findings.append(f"🟢 Domain age: {age} days")
        except:
            self.findings.append("🟡 WHOIS lookup failed")
    
    def check_suspicious_patterns(self):
        """Check for suspicious keywords"""
        suspicious_keywords = [
            'login', 'verify', 'secure', 'account', 'update', 'confirm',
            'signin', 'auth', 'bank', 'paypal', 'amazon', 'apple',
            'microsoft', 'google', 'facebook', 'instagram', 'whatsapp',
            'alert', 'notice', 'billing', 'payment', 'invoice', 'tracking',
            'self-signed', 'expired', 'badssl'
        ]
        
        domain_lower = self.target.lower()
        found_keywords = [kw for kw in suspicious_keywords if kw in domain_lower]
        
        if found_keywords:
            self.score += 15
            self.findings.append(f"🟠 Suspicious keywords: {', '.join(found_keywords[:3])}")
    
    def check_entropy(self):
        """Check for random-looking domains"""
        if re.search(r'[a-f0-9]{10,}', self.target.lower()):
            self.score += 25
            self.findings.append("🔴 Random hex pattern - typical malware C2 domain")
        
        if re.search(r'\d{4,}', self.target):
            self.score += 15
            self.findings.append("🟠 Contains numbers - common in malicious domains")
    
    def check_local_threat_intel(self):
        """Check local threat database"""
        try:
            conn = sqlite3.connect('threat_intel.db')
            cursor = conn.execute('SELECT confidence, severity, source FROM indicators WHERE value=?', (self.target,))
            row = cursor.fetchone()
            conn.close()
            
            if row:
                self.score += row[0]
                self.threat_sources.append(f"{row[2]} ({row[0]}%)")
                self.findings.append(f"🔴 Found in threat database: {row[2]} ({row[0]}% confidence)")
        except:
            pass
    
    def check_ip_reputation(self):
        """Check IP reputation"""
        if self.indicator_type == 'ip':
            try:
                r = requests.get(f'http://ip-api.com/json/{self.target}', timeout=5)
                geo = r.json()
                if geo.get('status') == 'success':
                    high_risk = ['Russia', 'China', 'North Korea', 'Iran', 'Ukraine']
                    if geo.get('country') in high_risk:
                        self.score += 20
                        self.findings.append(f"🟠 Located in {geo.get('country')} - HIGH RISK REGION")
            except:
                pass
    
    def check_url_patterns(self):
        """Check URL for suspicious patterns"""
        if self.indicator_type == 'url':
            parsed = urlparse(self.target)
            if parsed.scheme != 'https':
                self.score += 20
                self.findings.append("🟠 HTTP (not HTTPS) - Insecure")
            
            if re.search(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', self.target):
                self.score += 25
                self.findings.append("🔴 IP address in URL - Phishing/malware pattern")
    
    def classify_risk(self):
        """Classify based on score with clear benchmarks"""
        
        # RISK BENCHMARKS
        if self.score >= 70:
            self.results['status'] = 'MALICIOUS'
            self.results['risk_level'] = '🔴 CRITICAL'
            self.results['recommendation'] = 'BLOCK IMMEDIATELY - Confirmed malicious threat'
        elif self.score >= 50:
            self.results['status'] = 'HIGH RISK'
            self.results['risk_level'] = '🟠 HIGH'
            self.results['recommendation'] = 'BLOCK at firewall - Strong indicators of malicious activity'
        elif self.score >= 35:
            self.results['status'] = 'SUSPICIOUS'
            self.results['risk_level'] = '🟡 MEDIUM'
            self.results['recommendation'] = 'INVESTIGATE - Multiple anomalies detected'
        elif self.score >= 20:
            self.results['status'] = 'LOW RISK'
            self.results['risk_level'] = '🟢 LOW'
            self.results['recommendation'] = 'MONITOR - Minor issues, not confirmed malicious'
        elif self.score >= 10:
            self.results['status'] = 'VERY LOW RISK'
            self.results['risk_level'] = '🟢 VERY LOW'
            self.results['recommendation'] = 'OBSERVE - Minimal indicators'
        else:
            self.results['status'] = 'INFORMATIONAL'
            self.results['risk_level'] = '⚪ INFO'
            self.results['recommendation'] = 'No evidence of threat - Continue monitoring'
        
        self.results['score'] = min(100, self.score)
    
    def print_benchmark(self):
        """Print risk benchmark guide"""
        print("\n" + "="*70)
        print("📊 RISK BENCHMARK GUIDE")
        print("="*70)
        print("   Score    | Risk Level      | Action")
        print("   ---------|-----------------|--------------------------")
        print("   70-100   | 🔴 CRITICAL     | BLOCK IMMEDIATELY")
        print("   50-69    | 🟠 HIGH         | BLOCK at firewall")
        print("   35-49    | 🟡 SUSPICIOUS   | INVESTIGATE")
        print("   20-34    | 🟢 LOW          | MONITOR")
        print("   10-19    | 🟢 VERY LOW     | OBSERVE")
        print("   0-9      | ⚪ INFO         | No action needed")
        print("="*70)
    
    def run_analysis(self):
        """Run all checks"""
        print(f"\n[+] Analyzing: {self.target}")
        print("="*60)
        
        self.check_ssl()
        self.check_whois()
        self.check_suspicious_patterns()
        self.check_entropy()
        self.check_local_threat_intel()
        self.check_ip_reputation()
        self.check_url_patterns()
        
        self.classify_risk()
        self.print_report()
        self.print_benchmark()
    
    def print_report(self):
        """Print detailed report"""
        print("\n" + "="*70)
        print("SECURITY ANALYSIS REPORT")
        print("="*70)
        
        print(f"\n🎯 Target: {self.results['value']}")
        print(f"📁 Type: {self.results['type'].upper()}")
        print(f"📊 Risk Score: {self.results['score']}/100")
        print(f"⚠️  Risk Level: {self.results['risk_level']} ({self.results['status']})")
        
        if self.findings:
            print(f"\n📋 FINDINGS ({len(self.findings)}):")
            for f in self.findings[:10]:
                print(f"   {f}")
        
        if self.threat_sources:
            print(f"\n🗄️  THREAT INTEL SOURCES:")
            for s in self.threat_sources:
                print(f"   - {s}")
        
        print(f"\n💡 RECOMMENDATION:")
        print(f"   {self.results['recommendation']}")
        
        # Score explanation
        print(f"\n📈 SCORE BREAKDOWN:")
        print(f"   Score: {self.results['score']}/100")
        if self.results['score'] < 10:
            print(f"   ✅ Excellent - No issues detected")
        elif self.results['score'] < 20:
            print(f"   ✅ Good - Very minor issues")
        elif self.results['score'] < 35:
            print(f"   ⚠️  Moderate - Some issues found")
        elif self.results['score'] < 50:
            print(f"   ⚠️  High - Significant issues detected")
        else:
            print(f"   🔴 Critical - Severe issues, immediate action required")

def main():
    import sys
    if len(sys.argv) > 1:
        target = sys.argv[1]
    else:
        print("\n" + "="*60)
        print("🔍 SECURITY CHECK TOOL")
        print("="*60)
        print("\n📊 RISK BENCHMARKS:")
        print("   0-9   → ⚪ INFO (No action)")
        print("   10-19 → 🟢 VERY LOW (Observe)")
        print("   20-34 → 🟢 LOW (Monitor)")
        print("   35-49 → 🟡 SUSPICIOUS (Investigate)")
        print("   50-69 → 🟠 HIGH (Block at firewall)")
        print("   70-100→ 🔴 CRITICAL (Block immediately)")
        print("\n" + "="*60)
        target = input("\nEnter target to analyze: ").strip()
    
    checker = FixedSecurityCheck(target)
    checker.run_analysis()

if __name__ == '__main__':
    main()
