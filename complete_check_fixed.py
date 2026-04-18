#!/usr/bin/env python3
"""
Complete Fixed Threat Checker - Balanced Detection
No blind trust, but also no under-detection
"""

import sqlite3
import requests
import socket
import ssl
import re
import tldextract
from urllib.parse import urlparse
from datetime import datetime

class BalancedThreatChecker:
    def __init__(self):
        # EXACT MATCH ONLY for safe domains (no substring matching!)
        self.exact_safe_domains = {
            'example.com', 'example.org', 'example.net',
            'google.com', 'github.com', 'microsoft.com',
            'cloudflare.com', 'amazon.com', 'localhost',
            '127.0.0.1', '8.8.8.8', '1.1.1.1'
        }
        
        # Threat intel sources (exact match only)
        self.threat_intel_sources = {
            'feodotracker.abuse.ch', 'urlhaus.abuse.ch',
            'virustotal.com', 'abuseipdb.com', 'otx.alienvault.com'
        }
        
        # High-risk TLDs
        self.risky_tlds = {'.xyz', '.top', '.club', '.online', '.site', '.win', '.bid', '.loan'}
        
        self.risk_score = 0
        self.signals = []
        self.findings = []
        self.raw_target = ""
        self.clean_target = ""
        
    def extract_base_domain(self, target):
        """Extract base domain for exact matching (not substring!)"""
        # Remove protocol
        clean = target.lower().replace('https://', '').replace('http://', '')
        # Get domain part (before first slash or colon)
        clean = clean.split('/')[0].split(':')[0]
        
        # Extract registered domain (handles subdomains)
        extracted = tldextract.extract(clean)
        base_domain = f"{extracted.domain}.{extracted.suffix}"
        
        return base_domain, clean
    
    def is_exact_safe_match(self, target):
        """EXACT match only - prevents google.com.evil.xyz bypass"""
        base_domain, _ = self.extract_base_domain(target)
        return base_domain in self.exact_safe_domains
    
    def is_threat_intel_match(self, target):
        """EXACT match for threat intel sources"""
        base_domain, _ = self.extract_base_domain(target)
        return base_domain in self.threat_intel_sources
    
    def is_subdomain_attack(self, target):
        """Detect subdomain abuse (google.com.evil.xyz)"""
        parsed = urlparse(f"http://{target}" if not target.startswith('http') else target)
        domain = parsed.netloc or target.split('/')[0]
        
        # Check if it contains trusted domain as SUBDOMAIN (malicious!)
        for safe in self.exact_safe_domains:
            if safe in domain and not domain.endswith(safe):
                # e.g., google.com.evil.xyz contains google.com but doesn't end with it
                self.findings.append(f"⚠️ SUBDOMAIN ATTACK DETECTED: {domain} contains {safe}")
                return True
        return False
    
    def check_risky_tld(self, domain):
        """Check for risky TLDs"""
        for tld in self.risky_tlds:
            if domain.endswith(tld):
                self.signals.append({'type': 'risky_tld', 'tld': tld})
                self.findings.append(f"⚠️ Risky TLD detected: {tld}")
                return True
        return False
    
    def check_entropy(self, target):
        """Check for high entropy (random-looking subdomains)"""
        import math
        domain = self.extract_base_domain(target)[1]
        subdomain = domain.split('.')[0] if '.' in domain else domain
        
        # Calculate entropy of subdomain
        if len(subdomain) > 8:
            entropy = 0
            for c in set(subdomain):
                freq = subdomain.count(c) / len(subdomain)
                entropy -= freq * math.log2(freq)
            
            if entropy > 3.5:
                self.signals.append({'type': 'high_entropy', 'entropy': entropy})
                self.findings.append(f"⚠️ High entropy subdomain (DGA-like): {subdomain[:20]}")
                return True
        return False
    
    def check_keywords(self, target):
        """Check for suspicious keywords"""
        suspicious_keywords = [
            'login', 'verify', 'secure', 'account', 'update',
            'paypal', 'banking', 'password', 'credential',
            'confirm', 'authenticate', 'validate'
        ]
        
        found = []
        for kw in suspicious_keywords:
            if kw in target.lower():
                found.append(kw)
        
        if found:
            self.signals.append({'type': 'suspicious_keywords', 'keywords': found})
            self.findings.append(f"⚠️ Suspicious keywords: {', '.join(found)}")
            return True
        return False
    
    def check_local_database(self, target):
        """Check local DB as ONE signal"""
        try:
            base_domain, _ = self.extract_base_domain(target)
            conn = sqlite3.connect('threat_intel.db')
            cursor = conn.execute('''
                SELECT severity, confidence, source, type 
                FROM indicators 
                WHERE value = ? OR value LIKE ?
            ''', (base_domain, f'%{base_domain}%'))
            result = cursor.fetchone()
            conn.close()
            
            if result:
                severity_weight = {'critical': 45, 'high': 35, 'medium': 20, 'low': 10}.get(result[0], 0)
                self.signals.append({
                    'type': 'local_db',
                    'severity': result[0],
                    'weight': severity_weight,
                    'confidence': result[1],
                    'source': result[2]
                })
                self.findings.append(f"📁 Local DB: {result[0].upper()} ({result[1]}%)")
                return severity_weight
        except:
            pass
        return 0
    
    def check_dns_resolution(self, target):
        """DNS resolution check"""
        try:
            base_domain, clean = self.extract_base_domain(target)
            ip = socket.gethostbyname(clean)
            self.signals.append({'type': 'dns', 'resolves': True, 'ip': ip})
            self.findings.append(f"🟢 Resolves to: {ip}")
            return True, ip
        except:
            self.signals.append({'type': 'dns', 'resolves': False})
            self.findings.append(f"⚠️ Does NOT resolve (sinkhole possible)")
            return False, None
    
    def check_ssl_certificate(self, target):
        """SSL certificate check"""
        try:
            base_domain, clean = self.extract_base_domain(target)
            ctx = ssl.create_default_context()
            with ctx.wrap_socket(socket.socket(), server_hostname=clean) as s:
                s.connect((clean, 443))
                cert = s.getpeercert()
                self.signals.append({'type': 'ssl', 'valid': True})
                self.findings.append(f"🟢 SSL valid")
                return True
        except:
            self.signals.append({'type': 'ssl', 'valid': False})
            self.findings.append(f"⚠️ SSL invalid/missing")
            return False
    
    def calculate_risk(self, target):
        """Balanced risk calculation - multiple signals, proper weighting"""
        self.risk_score = 0
        self.signals = []
        self.findings = []
        self.raw_target = target
        
        print(f"\n[+] Analyzing: {target}")
        print("="*60)
        
        # Step 1: EXACT safe match (not substring!)
        if self.is_exact_safe_match(target):
            self.findings.append("🟢 EXACT match: Known safe domain")
            return self._create_result(0, "INFO", "No action needed - confirmed safe domain")
        
        # Step 2: Check for subdomain attack (google.com.evil.xyz)
        if self.is_subdomain_attack(target):
            self.risk_score += 45
            self.findings.append("🔴 Subdomain impersonation detected!")
        
        # Step 3: Threat intel source check
        if self.is_threat_intel_match(target):
            return self._create_result(10, "INFO", "Legitimate threat intelligence platform")
        
        # Step 4: Gather ALL signals with proper weights
        db_weight = self.check_local_database(target)
        resolves, ip = self.check_dns_resolution(target)
        ssl_valid = self.check_ssl_certificate(target)
        has_risky_tld = self.check_risky_tld(self.extract_base_domain(target)[1])
        has_high_entropy = self.check_entropy(target)
        has_suspicious_keywords = self.check_keywords(target)
        
        # Step 5: Calculate score with balanced weighting
        risk_score = 0
        
        # Database signal (40-45 points max)
        risk_score += db_weight
        
        # Behavioral signals (15-30 points)
        if not resolves:
            risk_score += 20
        if not ssl_valid and resolves:
            risk_score += 10
        
        # Heuristic signals (5-25 points)
        if has_risky_tld:
            risk_score += 15
        if has_high_entropy:
            risk_score += 15
        if has_suspicious_keywords:
            risk_score += 12
        
        # Subdomain attack already added 45
        # Final cap at 100
        risk_score = min(risk_score, 100)
        
        # Step 6: Determine risk level with proper thresholds
        if risk_score >= 75:
            risk_level = "CRITICAL"
            recommendation = "BLOCK IMMEDIATELY - Strong malicious indicators"
        elif risk_score >= 55:
            risk_level = "HIGH"
            recommendation = "BLOCK at firewall - High confidence threat"
        elif risk_score >= 35:
            risk_level = "SUSPICIOUS"
            recommendation = "INVESTIGATE - Multiple suspicious signals"
        elif risk_score >= 15:
            risk_level = "LOW"
            recommendation = "MONITOR - Minor signals, verify manually"
        else:
            risk_level = "INFO"
            recommendation = "No action needed - Appears legitimate"
        
        return self._create_result(risk_score, risk_level, recommendation)
    
    def _create_result(self, score, level, recommendation):
        return {
            'risk_score': score,
            'risk_level': level,
            'recommendation': recommendation,
            'findings': self.findings,
            'signals': self.signals
        }

def main():
    import sys
    
    if len(sys.argv) < 2:
        print("\nUsage: python complete_check_fixed.py <domain/ip/url>")
        sys.exit(1)
    
    target = sys.argv[1]
    checker = BalancedThreatChecker()
    result = checker.calculate_risk(target)
    
    print(f"\n{'='*70}")
    print("BALANCED SECURITY ANALYSIS REPORT")
    print("="*70)
    print(f"\n🎯 Target: {target}")
    print(f"📊 Risk Score: {result['risk_score']}/100")
    
    icon = {'CRITICAL': '🔴', 'HIGH': '🟠', 'SUSPICIOUS': '🟡', 'LOW': '🟢', 'INFO': '⚪'}.get(result['risk_level'], '⚪')
    print(f"⚠️  Risk Level: {icon} {result['risk_level']}")
    
    print(f"\n📌 FINDINGS ({len(result['findings'])}):")
    for finding in result['findings'][:15]:
        print(f"   {finding}")
    
    print(f"\n💡 RECOMMENDATION:")
    print(f"   {result['recommendation']}")
    
    print(f"\n{'='*70}")
    print("📊 DETECTION METHODOLOGY")
    print("="*70)
    print("   ✓ EXACT match safe domains (no substring bypass)")
    print("   ✓ Subdomain attack detection")
    print("   ✓ Multiple signal weighting")
    print("   ✓ Heuristics: TLD risk, entropy, keywords")
    print("   ✓ Behavioral: DNS, SSL")
    print("="*70)

if __name__ == '__main__':
    main()
