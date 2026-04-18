#!/usr/bin/env python3
"""
Context-Aware Security Check - Fixed Logic
Distinguishes between: Malicious, Benign, Threat Intel Sources, Suspicious
"""

import socket
import whois
import re
import ssl
import datetime
import requests
import sqlite3
from urllib.parse import urlparse
import os
from dotenv import load_dotenv

load_dotenv()

class ContextAwareSecurityCheck:
    def __init__(self, target):
        self.raw_target = target.strip()
        self.target = self.extract_domain(target)
        self.indicator_type = self.detect_type()
        self.score = 0
        self.context_flags = []
        self.findings = []
        self.threat_sources = []
        self.new_threats = []
        
        # WHITELISTS - Trusted sources
        self.trusted_intel_domains = [
            "abuse.ch", "feodotracker.abuse.ch", "sslbl.abuse.ch", "urlhaus.abuse.ch",
            "virustotal.com", "otx.alienvault.com", "alienvault.com",
            "talosintelligence.com", "cisco.com", "sans.edu",
            "mitre.org", "nist.gov", "cisa.gov", "cert.org",
            "github.com", "gitlab.com", "python.org", "pypi.org"
        ]
        
        self.results = {
            'type': self.indicator_type,
            'value': target,
            'score': 0,
            'status': 'INFORMATIONAL',
            'risk_level': '⚪ INFO',
            'context': [],
            'findings': [],
            'recommendation': ''
        }
    
    def extract_domain(self, url):
        """Extract domain from URL properly"""
        if url.startswith('http://') or url.startswith('https://'):
            parsed = urlparse(url)
            return parsed.netloc or parsed.path.split('/')[0]
        return url
    
    def detect_type(self):
        target = self.target.lower()
        ip_pattern = re.compile(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$')
        if ip_pattern.match(target):
            return 'ip'
        if re.match(r'^[a-f0-9]{32}$', target):
            return 'hash'
        if re.match(r'^[a-f0-9]{40}$', target):
            return 'hash'
        if re.match(r'^[a-f0-9]{64}$', target):
            return 'hash'
        if target.startswith('http://') or target.startswith('https://'):
            return 'url'
        if '@' in target and '.' in target:
            return 'email'
        return 'domain'
    
    def check_context(self):
        """Check if target is a known threat intel source or special context"""
        domain_lower = self.target.lower()
        
        # Check trusted intel domains
        for trusted in self.trusted_intel_domains:
            if trusted in domain_lower or domain_lower.endswith(trusted):
                self.context_flags.append("THREAT_INTEL_SOURCE")
                self.findings.append(f"📡 Known threat intelligence platform: {self.target}")
                self.score += 25  # Not malicious, but high-context source
                return "THREAT_INTEL"
        
        # Check for security-related keywords
        security_keywords = ['security', 'threat', 'malware', 'virus', 'tracker', 
                            'abuse', 'cyber', 'research', 'intel', 'analysis']
        for kw in security_keywords:
            if kw in domain_lower:
                self.context_flags.append("SECURITY_CONTEXT")
                self.findings.append(f"🔍 Security/research context detected: '{kw}'")
                self.score += 15
                break
        
        return "NORMAL"
    
    def check_dns_resolution(self):
        """Proper DNS resolution check"""
        try:
            ip = socket.gethostbyname(self.target)
            self.findings.append(f"🟢 Domain resolves to: {ip}")
            return True
        except socket.gaierror:
            self.findings.append("🟡 Domain does not resolve - May be down or invalid")
            self.score += 10  # Uncertainty penalty
            return False
        except Exception:
            self.findings.append("🟡 DNS lookup failed")
            self.score += 5
            return False
    
    def add_to_database(self, confidence, severity, source, tags=''):
        """Add new threat to database"""
        try:
            conn = sqlite3.connect('threat_intel.db')
            conn.execute('''
                INSERT INTO indicators (type, value, confidence, severity, source, last_seen, tags)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            ''', (self.indicator_type, self.target, confidence, severity, source, 
                  datetime.datetime.now().isoformat(), tags))
            conn.commit()
            conn.close()
            self.new_threats.append({'source': source, 'confidence': confidence, 'severity': severity})
            return True
        except Exception:
            return False
    
    def check_local_database(self):
        """Check local threat database"""
        try:
            conn = sqlite3.connect('threat_intel.db')
            cursor = conn.execute('SELECT confidence, severity, source FROM indicators WHERE value=?', (self.target,))
            row = cursor.fetchone()
            conn.close()
            
            if row:
                self.score += row[0]
                self.threat_sources.append(f"{row[2]} ({row[0]}%)")
                self.findings.append(f"🔴 Found in local threat database: {row[2]} ({row[0]}% confidence)")
                return True
            return False
        except:
            return False
    
    def query_virustotal_live(self):
        """Live VirusTotal API check - with proper interpretation"""
        api_key = os.getenv('VIRUSTOTAL_API_KEY')
        if not api_key or api_key == 'your_virustotal_api_key_here':
            return 0
        
        try:
            if self.indicator_type == 'ip':
                url = f"https://www.virustotal.com/api/v3/ip_addresses/{self.target}"
            elif self.indicator_type == 'domain':
                url = f"https://www.virustotal.com/api/v3/domains/{self.target}"
            else:
                return 0
            
            headers = {'x-apikey': api_key}
            response = requests.get(url, headers=headers, timeout=10)
            
            if response.status_code == 200:
                data = response.json()
                attributes = data.get('data', {}).get('attributes', {})
                stats = attributes.get('last_analysis_stats', {})
                malicious = stats.get('malicious', 0)
                total = stats.get('total', 0)
                
                if malicious > 0:
                    confidence = int((malicious / total) * 100) if total > 0 else 50
                    self.score += confidence
                    self.threat_sources.append(f"VirusTotal ({confidence}%)")
                    self.findings.append(f"🔴 VirusTotal: {malicious}/{total} engines detected")
                    self.add_to_database(confidence, 'high', 'virustotal', f'detected_by_{malicious}')
                    return confidence
                else:
                    # NOT FOUND DOES NOT MEAN SAFE
                    self.findings.append(f"🟡 VirusTotal: No records found ({malicious}/{total} detections)")
                    self.score += 5  # Uncertainty penalty
            elif response.status_code == 404:
                self.findings.append(f"🟡 VirusTotal: No records - Unknown status")
                self.score += 5  # Uncertainty penalty
        except Exception:
            pass
        return 0
    
    def query_otx_live(self):
        """Live AlienVault OTX API check"""
        api_key = os.getenv('ALIENVAULT_OTX_KEY')
        if not api_key or api_key == 'your_alienvault_otx_key_here':
            return 0
        
        try:
            if self.indicator_type in ['ip', 'domain', 'url']:
                url = f"https://otx.alienvault.com/api/v1/indicators/{self.indicator_type}/{self.target}/general"
                headers = {'X-OTX-API-KEY': api_key}
                response = requests.get(url, headers=headers, timeout=10)
                
                if response.status_code == 200:
                    data = response.json()
                    pulse_count = data.get('pulse_info', {}).get('count', 0)
                    if pulse_count > 0:
                        confidence = min(80, 50 + pulse_count * 5)
                        self.score += confidence
                        self.threat_sources.append(f"AlienVault OTX ({confidence}%)")
                        self.findings.append(f"🔴 OTX: Found in {pulse_count} threat pulses")
                        self.add_to_database(confidence, 'medium', 'alienvault_otx', f'in_{pulse_count}_pulses')
                        return confidence
                    else:
                        self.findings.append(f"🟡 OTX: No records - Unknown status")
                        self.score += 5  # Uncertainty penalty
        except Exception:
            pass
        return 0
    
    def query_abuseipdb_live(self):
        """Live AbuseIPDB API check"""
        if self.indicator_type != 'ip':
            return 0
        
        api_key = os.getenv('ABUSEIPDB_API_KEY')
        if not api_key or api_key == 'your_abuseipdb_api_key_here':
            return 0
        
        try:
            url = "https://api.abuseipdb.com/api/v2/check"
            headers = {'Key': api_key, 'Accept': 'application/json'}
            params = {'ipAddress': self.target, 'maxAgeInDays': 90}
            response = requests.get(url, headers=headers, params=params, timeout=10)
            
            if response.status_code == 200:
                data = response.json()
                ip_data = data.get('data', {})
                confidence_score = ip_data.get('abuseConfidenceScore', 0)
                total_reports = ip_data.get('totalReports', 0)
                
                if confidence_score > 0:
                    self.score += confidence_score
                    self.threat_sources.append(f"AbuseIPDB ({confidence_score}%)")
                    self.findings.append(f"🔴 AbuseIPDB: {confidence_score}% confidence, {total_reports} reports")
                    self.add_to_database(confidence_score, 'high', 'abuseipdb', f'{total_reports}_reports')
                    return confidence_score
                else:
                    self.findings.append(f"🟡 AbuseIPDB: No reports - Unknown status")
                    self.score += 5
        except Exception:
            pass
        return 0
    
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
                    self.findings.append(f"🔴 SSL CERTIFICATE EXPIRED")
                elif days_left < 7:
                    self.score += 25
                    self.findings.append(f"🟠 SSL expires in {days_left} days")
                elif days_left < 30:
                    self.score += 15
                    self.findings.append(f"🟡 SSL expires in {days_left} days")
                else:
                    self.findings.append(f"🟢 SSL valid ({days_left} days)")
                    
        except ssl.SSLCertVerificationError as e:
            if "self-signed" in str(e).lower():
                self.score += 30
                self.findings.append("🔴 SELF-SIGNED SSL CERTIFICATE")
            elif "certificate has expired" in str(e).lower():
                self.score += 35
                self.findings.append("🔴 SSL CERTIFICATE EXPIRED")
            else:
                self.score += 25
                self.findings.append(f"🟠 SSL CERTIFICATE INVALID")
        except Exception:
            self.score += 10
            self.findings.append("🟡 SSL/TLS issue detected")
    
    def check_whois(self):
        """Check domain age"""
        if self.indicator_type != 'domain':
            return
        
        try:
            socket.setdefaulttimeout(10)
            w = whois.whois(self.target)
            
            if w and w.creation_date:
                creation = w.creation_date
                if isinstance(creation, list):
                    creation = creation[0]
                
                if isinstance(creation, str):
                    try:
                        creation = datetime.datetime.strptime(creation, '%Y-%m-%d')
                    except:
                        creation = datetime.datetime.strptime(creation, '%Y-%m-%d %H:%M:%S')
                
                if hasattr(creation, 'tzinfo') and creation.tzinfo is not None:
                    creation = creation.replace(tzinfo=None)
                
                now = datetime.datetime.now()
                age = (now - creation).days
                
                if age < 7:
                    self.score += 30
                    self.findings.append(f"🔴 Domain created {age} days ago (BRAND NEW)")
                elif age < 30:
                    self.score += 20
                    self.findings.append(f"🟠 Domain created {age} days ago (RECENT)")
                elif age < 90:
                    self.score += 10
                    self.findings.append(f"🟡 Domain created {age} days ago")
                else:
                    self.findings.append(f"🟢 Domain age: {age} days")
        except Exception:
            pass
    
    def check_suspicious_patterns(self):
        """Check for suspicious keywords"""
        malicious_keywords = [
            'login', 'verify', 'secure', 'account', 'update', 'confirm',
            'signin', 'auth', 'bank', 'paypal', 'amazon', 'apple',
            'microsoft', 'google', 'facebook', 'instagram', 'whatsapp'
        ]
        
        domain_lower = self.target.lower()
        found_keywords = [kw for kw in malicious_keywords if kw in domain_lower]
        
        if found_keywords:
            self.score += 20
            self.findings.append(f"🔴 Suspicious keywords: {', '.join(found_keywords[:3])}")
    
    def classify_risk(self):
        """Classify based on context and score"""
        
        # First check context - threat intel sources are SPECIAL, not malicious
        if "THREAT_INTEL_SOURCE" in self.context_flags:
            self.results['status'] = 'THREAT INTELLIGENCE SOURCE'
            self.results['risk_level'] = '📡 INFO'
            self.results['recommendation'] = 'This is a legitimate threat intelligence platform. Use with caution - contains malicious indicators.'
            self.results['score'] = min(100, self.score)
            return
        
        # Normal classification based on score
        if self.score >= 70:
            self.results['status'] = 'MALICIOUS'
            self.results['risk_level'] = '🔴 CRITICAL'
            self.results['recommendation'] = 'BLOCK IMMEDIATELY - Confirmed malicious threat'
        elif self.score >= 50:
            self.results['status'] = 'HIGH RISK'
            self.results['risk_level'] = '🟠 HIGH'
            self.results['recommendation'] = 'BLOCK at firewall - Strong indicators'
        elif self.score >= 35:
            self.results['status'] = 'SUSPICIOUS'
            self.results['risk_level'] = '🟡 MEDIUM'
            self.results['recommendation'] = 'INVESTIGATE - Multiple anomalies detected'
        elif self.score >= 20:
            self.results['status'] = 'LOW RISK'
            self.results['risk_level'] = '🟢 LOW'
            self.results['recommendation'] = 'MONITOR - Minor issues'
        elif self.score >= 10:
            self.results['status'] = 'VERY LOW RISK'
            self.results['risk_level'] = '🟢 VERY LOW'
            self.results['recommendation'] = 'OBSERVE - Minimal indicators'
        else:
            self.results['status'] = 'INFORMATIONAL'
            self.results['risk_level'] = '⚪ INFO'
            self.results['recommendation'] = 'No evidence of threat - Monitor'
        
        self.results['score'] = min(100, self.score)
    
    def run_analysis(self):
        """Run all checks"""
        print(f"\n[+] Analyzing: {self.raw_target}")
        print("="*60)
        print(f"Type: {self.indicator_type.upper()}")
        print(f"Domain: {self.target}")
        print("="*60)
        
        # 1. Check context FIRST (this is critical)
        context = self.check_context()
        print(f"\n[*] Context Analysis: {context}")
        
        # 2. DNS resolution
        self.check_dns_resolution()
        
        # 3. Local checks
        self.check_ssl()
        self.check_whois()
        self.check_suspicious_patterns()
        
        # 4. Check local threat database
        print("\n[*] Checking local threat database...")
        in_local_db = self.check_local_database()
        
        # 5. Query live APIs (with uncertainty penalties)
        if not in_local_db and "THREAT_INTEL_SOURCE" not in self.context_flags:
            print("\n[*] Querying OSINT APIs (with uncertainty scoring)...")
            print("-"*40)
            
            print("   🌐 VirusTotal...")
            self.query_virustotal_live()
            
            print("   📡 AlienVault OTX...")
            self.query_otx_live()
            
            if self.indicator_type == 'ip':
                print("   🛡️ AbuseIPDB...")
                self.query_abuseipdb_live()
        elif "THREAT_INTEL_SOURCE" in self.context_flags:
            print("\n[*] Skipping OSINT queries - Known threat intel source")
        
        self.classify_risk()
        self.print_report()
    
    def print_report(self):
        """Print detailed report"""
        print("\n" + "="*70)
        print("SECURITY ANALYSIS REPORT")
        print("="*70)
        
        print(f"\n🎯 Target: {self.raw_target}")
        print(f"📁 Type: {self.results['type'].upper()}")
        print(f"📊 Risk Score: {self.results['score']}/100")
        print(f"⚠️  Risk Level: {self.results['risk_level']} ({self.results['status']})")
        
        if self.context_flags:
            print(f"\n📌 CONTEXT:")
            for ctx in self.context_flags:
                print(f"   - {ctx}")
        
        if self.findings:
            print(f"\n📋 FINDINGS ({len(self.findings)}):")
            for f in self.findings[:12]:
                print(f"   {f}")
        
        if self.threat_sources:
            print(f"\n🗄️  THREAT INTEL SOURCES:")
            for s in self.threat_sources:
                print(f"   - {s}")
        
        if self.new_threats:
            print(f"\n✨ NEW THREATS ADDED TO DATABASE:")
            for t in self.new_threats:
                print(f"   - {t['source']}: {t['confidence']}% ({t['severity']})")
        
        print(f"\n💡 RECOMMENDATION:")
        print(f"   {self.results['recommendation']}")
        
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
        print("\n📌 NOTE: Threat intelligence platforms (abuse.ch, etc.) are legitimate")
        print("   They are NOT malicious, but contain threat data. Score reflects context.")
        print("="*70)

def main():
    import sys
    if len(sys.argv) > 1:
        target = sys.argv[1]
    else:
        print("\n" + "="*60)
        print("🔍 CONTEXT-AWARE SECURITY CHECK TOOL")
        print("="*60)
        target = input("\nEnter target to analyze: ").strip()
    
    checker = ContextAwareSecurityCheck(target)
    checker.run_analysis()

if __name__ == '__main__':
    main()
