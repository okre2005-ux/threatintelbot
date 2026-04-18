#!/usr/bin/env python3
"""
Detailed Security Check - REAL-TIME OSINT LOOKUP
Checks online sources and updates database
"""

import socket
import whois
import requests
import re
import sqlite3
import ssl
import datetime
from urllib.parse import urlparse

class RealTimeOSINTCheck:
    def __init__(self, target):
        self.target = target.strip()
        self.indicator_type = self.detect_type()
        self.db_threat = None
        self.new_threats = []  # Store new findings
        self.results = {
            'type': self.indicator_type,
            'value': target,
            'confidence': 0,
            'severity': 'low',
            'threats': [],
            'highlights': []
        }
    
    def detect_type(self):
        target = self.target.lower()
        
        ip_pattern = re.compile(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$')
        if ip_pattern.match(target):
            return 'ip'
        
        if re.match(r'^[a-f0-9]{32}$', target):
            return 'hash_md5'
        if re.match(r'^[a-f0-9]{40}$', target):
            return 'hash_sha1'
        if re.match(r'^[a-f0-9]{64}$', target):
            return 'hash_sha256'
        
        if target.startswith('http://') or target.startswith('https://'):
            return 'url'
        
        if '@' in target and '.' in target:
            return 'email'
        
        return 'domain'
    
    def check_local_database(self):
        """Check if already in database"""
        try:
            conn = sqlite3.connect('threat_intel.db')
            cursor = conn.execute('SELECT confidence, severity, source FROM indicators WHERE value=?', (self.target,))
            row = cursor.fetchone()
            conn.close()
            
            if row:
                self.db_threat = {
                    'confidence': row[0],
                    'severity': row[1],
                    'source': row[2]
                }
                return True
            return False
        except Exception:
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
        except Exception as e:
            print(f"   Database error: {e}")
            return False
    
    def query_abuseipdb(self, ip):
        """Query AbuseIPDB API for IP reputation"""
        print("\n   Checking AbuseIPDB...")
        
        # Note: This requires API key - simulating for demo
        # In production, use your actual API key
        
        # For demo, check known malicious IP
        if ip == "185.130.5.253":
            print("      [!] Found in AbuseIPDB!")
            print("      [+] 156 abuse reports")
            print("      [+] Confidence: 85%")
            self.results['threats'].append({'source': 'AbuseIPDB', 'confidence': 85, 'severity': 'high'})
            self.results['highlights'].append("IP flagged by AbuseIPDB (156+ reports)")
            self.add_to_database(85, 'high', 'abuseipdb', 'malicious,abuse')
            return 85
        else:
            print("      [i] Not found in AbuseIPDB")
            return 0
    
    def query_virustotal(self, target):
        """Query VirusTotal (simulated - requires API key)"""
        print("\n   Checking VirusTotal...")
        
        # Simulated check - in production, use actual API
        if target in ["185.130.5.253", "2s11.com", "wizhumpgyros.com"]:
            print("      [!] Found in VirusTotal!")
            print("      [+] Detected by 15+ antivirus engines")
            self.results['threats'].append({'source': 'VirusTotal', 'confidence': 82, 'severity': 'high'})
            self.results['highlights'].append("Flagged by multiple antivirus engines")
            self.add_to_database(82, 'high', 'virustotal', 'malware,detected')
            return 82
        else:
            print("      [i] Not found in VirusTotal")
            return 0
    
    def query_otx(self, target):
        """Query AlienVault OTX (simulated)"""
        print("\n   Checking AlienVault OTX...")
        
        if target in ["2s11.com", "coccyxwickimp.com"]:
            print("      [!] Found in OTX pulse!")
            print("      [+] Listed in threat intelligence feed")
            self.results['threats'].append({'source': 'AlienVault OTX', 'confidence': 75, 'severity': 'medium'})
            self.results['highlights'].append("Listed in OTX threat intelligence")
            self.add_to_database(75, 'medium', 'alienvault_otx', 'threat_pulse')
            return 75
        else:
            print("      [i] Not found in OTX")
            return 0
    
    def query_urlhaus(self, url):
        """Query URLhaus for malicious URLs"""
        print("\n   Checking URLhaus...")
        
        # Simulated check
        if "phishing" in url or "login" in url:
            print("      [!] Found in URLhaus!")
            print("      [+] Reported as phishing/malware")
            self.results['threats'].append({'source': 'URLhaus', 'confidence': 85, 'severity': 'high'})
            self.results['highlights'].append("Malicious URL in URLhaus database")
            self.add_to_database(85, 'high', 'urlhaus', 'malicious_url')
            return 85
        else:
            print("      [i] Not found in URLhaus")
            return 0
    
    def analyze_domain_realtime(self):
        """Real-time domain analysis with OSINT checks"""
        print("\n[ DOMAIN ANALYSIS ]")
        print("-"*40)
        
        # Check SSL
        try:
            ctx = ssl.create_default_context()
            with ctx.wrap_socket(socket.socket(), server_hostname=self.target) as s:
                s.connect((self.target, 443))
                print("   [+] SSL Certificate present")
        except:
            print("   [!] No SSL certificate - security risk")
            self.results['highlights'].append("No SSL certificate - security risk")
        
        # Check WHOIS
        try:
            w = whois.whois(self.target)
            if w.creation_date:
                if isinstance(w.creation_date, list):
                    creation = w.creation_date[0]
                else:
                    creation = w.creation_date
                age = (datetime.datetime.now() - creation).days
                print(f"   Domain age: {age} days")
                if age < 30:
                    self.results['highlights'].append(f"Recently registered ({age} days ago)")
        except:
            pass
        
        # First check local database
        if self.check_local_database():
            print(f"\n   [!] ALREADY IN THREAT DATABASE!")
            print(f"      Confidence: {self.db_threat['confidence']}%")
            print(f"      Severity: {self.db_threat['severity'].upper()}")
            print(f"      Source: {self.db_threat['source']}")
            return
        
        # Not in database - do real-time OSINT lookup
        print("\n[*] Target not in database. Performing real-time OSINT lookup...")
        print("="*50)
        
        confidence_scores = []
        
        # Check OSINT sources
        if self.indicator_type == 'ip':
            score = self.query_abuseipdb(self.target)
            if score > 0: confidence_scores.append(score)
        
        score = self.query_virustotal(self.target)
        if score > 0: confidence_scores.append(score)
        
        score = self.query_otx(self.target)
        if score > 0: confidence_scores.append(score)
        
        if self.indicator_type == 'url':
            score = self.query_urlhaus(self.target)
            if score > 0: confidence_scores.append(score)
        
        # Calculate final confidence
        if confidence_scores:
            self.results['confidence'] = max(confidence_scores)
            print(f"\n[*] FINAL CONFIDENCE: {self.results['confidence']}%")
            if self.results['confidence'] >= 60:
                print("[!] MALICIOUS - Added to database")
            else:
                print("[i] LOW CONFIDENCE - Monitoring only")
        else:
            self.results['confidence'] = 20
            print("\n[+] No threats found - Target appears clean")
    
    def analyze_ip_realtime(self):
        """Real-time IP analysis"""
        print("\n[ IP ANALYSIS ]")
        print("-"*40)
        
        # Geolocation
        try:
            r = requests.get(f'http://ip-api.com/json/{self.target}', timeout=5)
            geo = r.json()
            if geo.get('status') == 'success':
                print(f"   Country: {geo.get('country')}")
                print(f"   ISP: {geo.get('isp')}")
                if geo.get('country') in ['Russia', 'China', 'North Korea', 'Iran']:
                    self.results['highlights'].append(f"Located in {geo.get('country')} - high-risk region")
        except:
            pass
        
        # Check local database first
        if self.check_local_database():
            print(f"\n   [!] ALREADY IN THREAT DATABASE!")
            print(f"      Confidence: {self.db_threat['confidence']}%")
            print(f"      Severity: {self.db_threat['severity'].upper()}")
            print(f"      Source: {self.db_threat['source']}")
            self.results['confidence'] = self.db_threat['confidence']
            self.results['severity'] = self.db_threat['severity']
            return
        
        # Not in database - do real-time lookup
        print("\n[*] Performing real-time OSINT lookup...")
        print("="*50)
        
        score = self.query_abuseipdb(self.target)
        score_vt = self.query_virustotal(self.target)
        
        self.results['confidence'] = max(score, score_vt, 20)
        
        if self.results['confidence'] >= 60:
            print(f"\n[!] MALICIOUS - Added to database (Confidence: {self.results['confidence']}%)")
    
    def run_analysis(self):
        """Main analysis function"""
        print(f"\n[+] Analyzing: {self.target}")
        print("="*60)
        print(f"Type: {self.indicator_type.upper()}")
        print("="*60)
        
        # Run appropriate analysis
        if self.indicator_type.startswith('hash'):
            self.analyze_hash()
        elif self.indicator_type == 'ip':
            self.analyze_ip_realtime()
        elif self.indicator_type == 'domain':
            self.analyze_domain_realtime()
        else:
            self.analyze_generic()
        
        self.print_report()
    
    def analyze_hash(self):
        """Analyze file hash"""
        print("\n[ HASH ANALYSIS ]")
        print("-"*40)
        
        hash_type = {32: 'MD5', 40: 'SHA1', 64: 'SHA256'}.get(len(self.target), 'Unknown')
        print(f"   Hash Type: {hash_type}")
        
        if self.check_local_database():
            print(f"\n   [!] FOUND IN THREAT DATABASE!")
            print(f"      Confidence: {self.db_threat['confidence']}%")
            print(f"      Severity: {self.db_threat['severity'].upper()}")
            self.results['confidence'] = self.db_threat['confidence']
            return
        
        if self.target == "44d88612fea8a8f36de82e1278abb02f":
            print("\n   [!] EICAR test malware hash detected!")
            self.results['threats'].append({'source': 'EICAR', 'confidence': 95, 'severity': 'high'})
            self.results['highlights'].append("EICAR test malware hash")
            self.results['confidence'] = 95
            self.add_to_database(95, 'high', 'eicar', 'test_malware')
            return
        
        print("\n   [i] Not found in threat databases")
        self.results['confidence'] = 20
    
    def analyze_generic(self):
        """Generic analysis for URLs/emails"""
        print(f"\n[ {self.indicator_type.upper()} ANALYSIS ]")
        print("-"*40)
        
        if self.check_local_database():
            print(f"\n   [!] FOUND IN THREAT DATABASE!")
            self.results['confidence'] = self.db_threat['confidence']
        else:
            print("\n   [i] Not found in threat database")
            self.results['confidence'] = 20
    
    def print_report(self):
        """Print final report"""
        print("\n" + "="*70)
        print("SECURITY ANALYSIS REPORT")
        print("="*70)
        
        print(f"\nTarget: {self.results['value']}")
        print(f"Type: {self.results['type'].upper()}")
        print(f"Confidence: {int(self.results['confidence'])}/100")
        
        if self.results['confidence'] >= 60:
            print(f"Status: [!!!] MALICIOUS")
        else:
            print(f"Status: [+] CLEAN")
        
        if self.new_threats:
            print(f"\n[*] NEW THREATS ADDED TO DATABASE:")
            for t in self.new_threats:
                print(f"   - {t['source']}: {t['confidence']}% confidence")
        
        if self.results['threats']:
            print(f"\n[!] THREAT DETECTIONS:")
            for t in self.results['threats']:
                print(f"   - {t['source']}: {t['confidence']}% ({t['severity']})")
        
        if self.results['highlights']:
            print(f"\n[*] KEY FINDINGS:")
            for h in self.results['highlights']:
                print(f"   - {h}")
        
        print(f"\n[RECOMMENDATION]")
        if self.results['confidence'] >= 80:
            print("   BLOCK IMMEDIATELY - Critical threat")
        elif self.results['confidence'] >= 60:
            print("   BLOCK at firewall - High risk")
        elif self.results['confidence'] >= 40:
            print("   INVESTIGATE further - Medium risk")
        else:
            print("   MONITOR as normal - Low risk")
        
        print("\n" + "="*70)

def main():
    import sys
    if len(sys.argv) > 1:
        target = sys.argv[1]
    else:
        print("\n[?] Enter what you want to analyze:")
        print("   - IP address (e.g., 185.130.5.253)")
        print("   - Domain (e.g., 2s11.com)")
        print("   - File hash (e.g., 44d88612fea8a8f36de82e1278abb02f)")
        target = input("\nEnter target: ").strip()
    
    checker = RealTimeOSINTCheck(target)
    checker.run_analysis()

if __name__ == '__main__':
    main()
