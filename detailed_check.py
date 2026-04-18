#!/usr/bin/env python3
"""
Detailed Security Check - Fixed for Windows Console
"""

import socket
import whois
import requests
import re
import sqlite3
import ssl
import datetime
from urllib.parse import urlparse

class DetailedSecurityCheck:
    def __init__(self, target):
        self.target = target.strip()
        self.indicator_type = self.detect_type()
        self.db_threat = None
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
                self.results['threats'].append({
                    'confidence': row[0],
                    'severity': row[1],
                    'source': row[2]
                })
                self.results['severity'] = row[1]
                return True
            return False
        except Exception:
            return False
    
    def analyze_hash(self):
        print("\n[ MALWARE HASH ANALYSIS ]")
        print("-"*40)
        
        hash_length = len(self.target)
        hash_type = {
            32: 'MD5',
            40: 'SHA1', 
            64: 'SHA256'
        }.get(hash_length, 'Unknown')
        
        print(f"   Hash Type: {hash_type}")
        print(f"   Length: {hash_length} characters")
        
        if self.check_local_database():
            print(f"\n   [!] FOUND IN THREAT DATABASE!")
            print(f"      Confidence: {self.db_threat['confidence']}%")
            print(f"      Severity: {self.db_threat['severity'].upper()}")
            print(f"      Source: {self.db_threat['source']}")
            self.results['highlights'].append(f"Malware hash detected - {self.db_threat['severity'].upper()} severity")
            return
        
        if self.target.lower() == "44d88612fea8a8f36de82e1278abb02f":
            print("\n   [!] EICAR test malware hash detected!")
            print("      This is a known antivirus test file")
            self.results['threats'].append({
                'confidence': 95,
                'severity': 'high',
                'source': 'EICAR'
            })
            self.results['highlights'].append("EICAR test malware hash - known antivirus test file")
            self.results['severity'] = 'high'
            return
        
        print("\n   [i] Not found in threat database")
    
    def analyze_domain(self):
        print("\n[ DOMAIN ANALYSIS ]")
        print("-"*40)
        
        try:
            ctx = ssl.create_default_context()
            with ctx.wrap_socket(socket.socket(), server_hostname=self.target) as s:
                s.connect((self.target, 443))
                print("   [+] SSL Certificate present")
        except:
            print("   [!] No SSL certificate - security risk")
            self.results['highlights'].append("No SSL certificate - security risk")
        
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
        
        if self.check_local_database():
            print(f"\n   [!] FOUND IN THREAT DATABASE!")
            print(f"      Confidence: {self.db_threat['confidence']}%")
            print(f"      Severity: {self.db_threat['severity'].upper()}")
    
    def analyze_ip(self):
        print("\n[ IP ANALYSIS ]")
        print("-"*40)
        
        try:
            r = requests.get(f'http://ip-api.com/json/{self.target}', timeout=5)
            geo = r.json()
            if geo.get('status') == 'success':
                print(f"   Country: {geo.get('country')}")
                print(f"   ISP: {geo.get('isp')}")
        except:
            pass
        
        if self.check_local_database():
            print(f"\n   [!] FOUND IN THREAT DATABASE!")
            print(f"      Confidence: {self.db_threat['confidence']}%")
            print(f"      Severity: {self.db_threat['severity'].upper()}")
            print(f"      Source: {self.db_threat['source']}")
            self.results['highlights'].append(f"IP flagged as {self.db_threat['severity'].upper()} severity")
    
    def calculate_confidence(self):
        confidence = 0
        
        if self.results['threats']:
            highest_confidence = max(t['confidence'] for t in self.results['threats'])
            confidence = highest_confidence
        else:
            confidence = 20
            
            for h in self.results['highlights']:
                if "No SSL certificate" in h:
                    confidence += 10
                if "recently registered" in h.lower():
                    confidence += 15
        
        self.results['confidence'] = min(100, max(0, confidence))
        
        if self.results['confidence'] >= 80:
            self.results['severity'] = 'critical'
        elif self.results['confidence'] >= 60:
            self.results['severity'] = 'high'
        elif self.results['confidence'] >= 40:
            self.results['severity'] = 'medium'
        elif self.results['confidence'] >= 20:
            self.results['severity'] = 'low'
    
    def run_analysis(self):
        print(f"\n[+] Analyzing: {self.target}")
        print("="*60)
        print(f"Type: {self.indicator_type.upper()}")
        print("="*60)
        
        if self.indicator_type.startswith('hash'):
            self.analyze_hash()
        elif self.indicator_type == 'ip':
            self.analyze_ip()
        elif self.indicator_type == 'domain':
            self.analyze_domain()
        elif self.indicator_type == 'url':
            print("\n[ URL ANALYSIS ]")
            print("-"*40)
            parsed = urlparse(self.target)
            print(f"   Protocol: {parsed.scheme}")
            print(f"   Domain: {parsed.netloc}")
        elif self.indicator_type == 'email':
            print("\n[ EMAIL ANALYSIS ]")
            print("-"*40)
            domain = self.target.split('@')[1]
            print(f"   Domain: {domain}")
        
        self.calculate_confidence()
        self.print_report()
    
    def print_report(self):
        print("\n" + "="*70)
        print("SECURITY ANALYSIS REPORT")
        print("="*70)
        
        print(f"\nTarget: {self.results['value']}")
        print(f"Type: {self.results['type'].upper()}")
        print(f"Confidence: {int(self.results['confidence'])}/100")
        print(f"Severity: {self.results['severity'].upper()}")
        
        if self.results['threats']:
            print(f"\n[!] THREAT DETECTIONS:")
            for t in self.results['threats']:
                print(f"   - {t['source']}: {t['confidence']}% confidence ({t['severity']})")
        
        if self.results['highlights']:
            print(f"\n[*] KEY FINDINGS:")
            for h in self.results['highlights']:
                print(f"   - {h}")
        
        print(f"\n[SUMMARY]")
        if self.results['confidence'] >= 80:
            print("   [!] This target shows strong indicators of malicious activity")
            print("   [ACTION] Block immediately")
        elif self.results['confidence'] >= 60:
            print("   [!] High-risk indicators detected")
            print("   [ACTION] Block at firewall level")
        elif self.results['confidence'] >= 40:
            print("   [i] Moderate risk indicators detected")
            print("   [ACTION] Investigate further")
        else:
            print("   [+] No significant threats detected")
            print("   [ACTION] Monitor as normal")
        
        print("\n" + "="*70)

def main():
    import sys
    if len(sys.argv) > 1:
        target = sys.argv[1]
    else:
        print("\n[?] Enter what you want to analyze:")
        print("   - IP address (e.g., 185.130.5.253)")
        print("   - Domain (e.g., google.com)")
        print("   - File hash (e.g., 44d88612fea8a8f36de82e1278abb02f)")
        target = input("\nEnter target: ").strip()
    
    checker = DetailedSecurityCheck(target)
    checker.run_analysis()

if __name__ == '__main__':
    main()
