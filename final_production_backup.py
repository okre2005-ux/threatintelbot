#!/usr/bin/env python3
"""
FINAL POLISHED PRODUCTION CHECKER - VIVA READY
All issues fixed: threat intel scoring, risky TLD weight, DB confidence
"""

import sqlite3
import socket
import ssl
import re
import math
import tldextract

class PolishedProductionChecker:
    def __init__(self):
        # ========== EXACT MATCH SAFE DOMAINS ==========
        self.exact_safe_domains = {
            'example.com', 'example.org', 'example.net',
            'google.com', 'github.com', 'microsoft.com',
            'cloudflare.com', 'amazon.com', 'localhost',
            '127.0.0.1', '8.8.8.8', '1.1.1.1'
        }
        
        # ========== THREAT INTEL SOURCES (Pattern matching for consistency) ==========
        self.threat_intel_patterns = [
            'abuse.ch', 'virustotal.com', 'abuseipdb.com', 
            'otx.alienvault.com', 'talosintelligence.com'
        ]
        
        # ========== RISKY TLDs (Increased weight) ==========
        self.risky_tlds = {'.xyz', '.top', '.club', '.online', '.site', 
                          '.win', '.bid', '.loan', '.ml', '.tk', '.cf', '.ga'}
        
        # ========== TYPOSQUATTING PATTERNS ==========
        self.typosquatting_patterns = [
            (r'go0gle', 'google'), (r'g00gle', 'google'),
            (r'faceb00k', 'facebook'), (r'faceb0ok', 'facebook'),
            (r'micr0soft', 'microsoft'), (r'micros0ft', 'microsoft'),
            (r'amaz0n', 'amazon'), (r'paypa1', 'paypal'), (r'paypall', 'paypal'),
        ]
        
        # ========== PHISHING KEYWORDS ==========
        self.phishing_keywords = [
            'login', 'verify', 'secure', 'account', 'update',
            'paypal', 'banking', 'password', 'credential',
            'confirm', 'authenticate', 'validate', 'signin'
        ]
        
        self.risk_score = 0
        self.min_floor = 0
        self.critical_signals = []
        self.findings = []
        self.is_threat_intel = False
        self.db_confidence = 0
        self.raw_target = ""
        
    def extract_base_domain(self, target):
        clean = target.lower().replace('https://', '').replace('http://', '')
        clean = clean.split('/')[0].split(':')[0]
        extracted = tldextract.extract(clean)
        base_domain = f"{extracted.domain}.{extracted.suffix}" if extracted.suffix else clean
        return base_domain, clean
    
    def is_exact_safe(self, target):
        base, _ = self.extract_base_domain(target)
        return base in self.exact_safe_domains
    
    def check_threat_intel_source(self, target):
        """Threat intel sources get +12 (pattern matching for consistency)"""
        base, clean = self.extract_base_domain(target)
        for pattern in self.threat_intel_patterns:
            if pattern in clean or pattern in base:
                self.is_threat_intel = True
                self.risk_score += 12
                self.findings.append(f"📡 Threat intelligence platform ({pattern}) (+12)")
                return True
        return False
    
    def detect_subdomain_attack(self, target):
        _, clean = self.extract_base_domain(target)
        for safe in self.exact_safe_domains:
            if safe in clean and not clean.endswith(safe):
                self.critical_signals.append('subdomain_attack')
                self.findings.append(f"🔴 CRITICAL: Subdomain attack - {clean} impersonates {safe}")
                return True
        return False
    
    def detect_typosquatting(self, target):
        _, clean = self.extract_base_domain(target)
        for pattern, original in self.typosquatting_patterns:
            if re.search(pattern, clean, re.IGNORECASE):
                self.critical_signals.append('typosquatting')
                self.findings.append(f"🔴 CRITICAL: Typosquatting - {clean} looks like {original}")
                return True
        return False
    
    def detect_phishing_path(self, target):
        path = ''
        if '/' in target:
            parts = target.split('/')
            if len(parts) > 3:
                path = '/'.join(parts[3:])
        
        phishing_paths = ['login', 'verify', 'signin', 'auth', 'webscr']
        for pp in phishing_paths:
            if pp in path.lower():
                self.critical_signals.append('phishing_path')
                self.findings.append(f"🔴 Phishing path detected: /{pp}/ (+35)")
                return True
        return False
    
    def detect_credential_keywords(self, target):
        found = []
        for kw in self.phishing_keywords:
            if kw in target.lower():
                found.append(kw)
        
        if found:
            self.findings.append(f"⚠️ Suspicious keywords: {', '.join(found[:3])} (+{len(found) * 3})")
            return len(found) * 3
        return 0
    
    def check_risky_tld(self, target):
        """Increased from 12 to 15 for better classification"""
        _, clean = self.extract_base_domain(target)
        for tld in self.risky_tlds:
            if clean.endswith(tld):
                self.findings.append(f"⚠️ Risky TLD: {tld} (+15)")
                return 15
        return 0
    
    def check_entropy(self, target):
        _, clean = self.extract_base_domain(target)
        subdomain = clean.split('.')[0]
        
        if len(subdomain) >= 8:
            entropy = 0
            for c in set(subdomain):
                freq = subdomain.count(c) / len(subdomain)
                entropy -= freq * math.log2(freq)
            
            if entropy > 3.8:
                self.findings.append(f"⚠️ High entropy subdomain (DGA-like) (+12)")
                return 12
        return 0
    
    def check_local_database(self, target):
        """Increased weight for high confidence DB entries"""
        try:
            base, _ = self.extract_base_domain(target)
            conn = sqlite3.connect('threat_intel.db')
            cursor = conn.execute('SELECT severity, confidence FROM indicators WHERE value = ?', (base,))
            result = cursor.fetchone()
            conn.close()
            
            if result:
                self.db_confidence = result[1]
                # Higher weight for high confidence (92%+)
                if result[1] >= 85:
                    weight = 45  # Increased from 40
                    self.findings.append(f"📁 Local DB: {result[0].upper()} ({result[1]}%) - HIGH CONFIDENCE (+45)")
                else:
                    weight = {'critical': 35, 'high': 25, 'medium': 15, 'low': 8}.get(result[0], 0)
                    self.findings.append(f"📁 Local DB: {result[0].upper()} ({result[1]}%) (+{weight})")
                return weight
        except:
            pass
        return 0
    
    def check_dns_ssl(self, target):
        try:
            base, clean = self.extract_base_domain(target)
            ip = socket.gethostbyname(clean)
            self.findings.append(f"🟢 DNS resolves: {ip}")
            
            try:
                ctx = ssl.create_default_context()
                with ctx.wrap_socket(socket.socket(), server_hostname=clean) as s:
                    s.connect((clean, 443))
                self.findings.append(f"🟢 SSL valid")
                return True, True
            except:
                self.findings.append(f"⚠️ SSL invalid (+8)")
                return True, False
        except:
            self.findings.append(f"⚠️ DNS does NOT resolve (+10)")
            return False, False
    
    def calculate_risk(self, target):
        self.risk_score = 0
        self.min_floor = 0
        self.critical_signals = []
        self.findings = []
        self.is_threat_intel = False
        self.db_confidence = 0
        self.raw_target = target
        
        print(f"\n[+] Analyzing: {target}")
        print("="*55)
        
        # STEP 1: EXACT SAFE CHECK
        if self.is_exact_safe(target):
            return self._finalize(0, "INFO", "Exact match: Known safe domain")
        
        # STEP 2: CHECK THREAT INTEL SOURCE (NOW WORKING)
        self.check_threat_intel_source(target)
        
        # STEP 3: CRITICAL PATTERN DETECTION
        self.detect_subdomain_attack(target)
        self.detect_typosquatting(target)
        self.detect_phishing_path(target)
        
        # STEP 4: SET MINIMUM FLOOR
        if self.critical_signals:
            self.min_floor = 50
            self.findings.insert(0, f"🔴 CRITICAL PATTERN: {', '.join(self.critical_signals)} (MIN 50)")
        
        # STEP 5: GATHER ALL SIGNALS
        if 'subdomain_attack' in self.critical_signals:
            self.risk_score += 45
        if 'typosquatting' in self.critical_signals:
            self.risk_score += 40
        if 'phishing_path' in self.critical_signals:
            self.risk_score += 35
        
        self.risk_score += self.check_local_database(target)
        self.risk_score += self.detect_credential_keywords(target)
        self.risk_score += self.check_risky_tld(target)
        self.risk_score += self.check_entropy(target)
        
        resolves, ssl_valid = self.check_dns_ssl(target)
        if not resolves:
            self.risk_score += 10
        if not ssl_valid and resolves:
            self.risk_score += 8
        
        # STEP 6: APPLY MINIMUM FLOOR
        final_score = max(self.risk_score, self.min_floor)
        final_score = min(final_score, 100)
        
        # STEP 7: DETERMINE RISK LEVEL
        if final_score >= 70:
            if self.is_threat_intel:
                level = "HIGH"
                rec = "HIGH - Threat intel platform with indicators"
            elif len(self.critical_signals) >= 2:
                level = "CRITICAL"
                rec = "BLOCK IMMEDIATELY - Multiple critical patterns confirmed"
            else:
                level = "HIGH"
                rec = "HIGH - Strong indicators, verify before blocking"
        elif final_score >= 50:
            level = "HIGH"
            rec = "BLOCK at firewall - Strong indicators of compromise"
        elif final_score >= 30:
            level = "SUSPICIOUS"
            rec = "INVESTIGATE - Multiple suspicious signals"
        elif final_score >= 15:
            level = "LOW"
            rec = "MONITOR - Minor signals, verify manually"
        else:
            level = "INFO"
            rec = "No action needed - Appears legitimate"
        
        return self._finalize(final_score, level, rec)
    
    def _finalize(self, score, level, recommendation):
        icon = {'CRITICAL': '🔴', 'HIGH': '🟠', 'SUSPICIOUS': '🟡', 
                'LOW': '🟢', 'INFO': '⚪'}.get(level, '⚪')
        
        print(f"\n{'='*60}")
        print("POLISHED PRODUCTION THREAT INTELLIGENCE REPORT")
        print("="*60)
        print(f"\n🎯 Target: {self.raw_target}")
        print(f"📊 Risk Score: {score}/100")
        print(f"⚠️  Risk Level: {icon} {level}")
        
        if self.min_floor > 0:
            print(f"📌 Minimum Floor Applied: {self.min_floor}")
        if self.is_threat_intel:
            print(f"📡 Threat Intel Source: Yes (+12 applied)")
        if self.db_confidence >= 85:
            print(f"📁 High Confidence DB Entry: {self.db_confidence}%")
        
        print(f"\n📌 SIGNALS DETECTED ({len(self.findings)}):")
        for finding in self.findings[:12]:
            print(f"   {finding}")
        
        print(f"\n💡 RECOMMENDATION: {recommendation}")
        
        print(f"\n{'='*60}")
        print("SCORING METHODOLOGY")
        print("="*60)
        print("   🔴 CRITICAL patterns: +35-45, MIN 50")
        print("   🟠 DB signals: +25-45 (high confidence = +45)")
        print("   🟡 Behavioral signals (DNS/SSL): +8-10")
        print("   🟢 Heuristics: risky TLD (+15), entropy (+12), keywords (+3 each)")
        print("   📡 Threat intel sources: +12 (pattern matched)")
        print("="*60)
        
        return {'score': score, 'level': level}

def main():
    import sys
    if len(sys.argv) < 2:
        print("\n🔍 Polished Production Threat Checker")
        print("="*50)
        print("Usage: python final_production.py <domain/ip/url>")
        print("\nExamples:")
        print("  python final_production.py feodotracker.abuse.ch  # Should show +12")
        print("  python final_production.py suspicious.xyz        # Should show 15-20 (LOW)")
        print("  python final_production.py malicious-site.com    # Should show HIGH")
        sys.exit(1)
    
    checker = PolishedProductionChecker()
    checker.calculate_risk(sys.argv[1])

if __name__ == '__main__':
    main()
