#!/usr/bin/env python3
"""
Professional Security Check - Final Version
- Fixed IP classification (TEST-NET before PRIVATE)
- Weighted scoring with caps
- URL behavior-based detection
- Optimized entropy thresholds
- ML-ready structure
"""

import socket
import whois
import re
import ssl
import datetime
import requests
import sqlite3
import ipaddress
import math
from collections import Counter
from urllib.parse import urlparse
from difflib import SequenceMatcher
import os
from dotenv import load_dotenv

load_dotenv()

class ProfessionalSecurityCheck:
    def __init__(self, target):
        self.raw_target = target.strip()
        self.target = self.extract_domain(target)
        self.indicator_type = self.detect_type()
        self.parsed_url = None
        self.ip_info = None
        self.resolved_ip = None
        
        # Weighted scoring system with multipliers
        self.risk_factors = {
            "reputation": 0,      # Threat intel sources
            "ssl": 0,             # SSL certificate issues
            "domain_age": 0,      # Domain age
            "heuristics": 0,      # Keywords, patterns, typosquatting
            "uncertainty": 0      # Penalty for unknown
        }
        
        # Scoring weights (makes scores realistic)
        self.weights = {
            "reputation": 0.5,    # Threat intel is most important
            "heuristics": 0.3,    # Behavioral patterns
            "ssl": 0.1,           # SSL issues are moderate
            "domain_age": 0.1,    # Age is a supporting factor
            "uncertainty": 0.1    # Uncertainty reduces confidence
        }
        
        self.context_flags = []
        self.findings = []
        self.threat_sources = []
        self.new_threats = []
        
        # Legitimate domains for typosquatting detection
        self.legitimate_domains = [
            "google.com", "facebook.com", "amazon.com", "microsoft.com",
            "apple.com", "paypal.com", "netflix.com", "instagram.com",
            "twitter.com", "linkedin.com", "github.com", "stackoverflow.com",
            "yahoo.com", "bing.com", "wikipedia.org", "youtube.com",
            "gmail.com", "outlook.com", "office.com", "adobe.com"
        ]
        
        # Whitelists
        self.trusted_intel_domains = [
            "abuse.ch", "feodotracker.abuse.ch", "sslbl.abuse.ch", "urlhaus.abuse.ch",
            "virustotal.com", "otx.alienvault.com", "alienvault.com",
            "talosintelligence.com", "cisco.com", "sans.edu", "mitre.org",
            "nist.gov", "cisa.gov", "cert.org", "github.com", "gitlab.com"
        ]
        
        # Suspicious URL paths
        self.suspicious_paths = [
            'login', 'verify', 'secure', 'account', 'update', 'confirm',
            'signin', 'auth', 'bank', 'payment', 'billing', 'invoice',
            'password', 'reset', 'forgot', 'recover', 'validate', 'authenticate'
        ]
        
        self.results = {
            'type': self.indicator_type,
            'value': target,
            'score': 0,
            'raw_score': 0,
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
            self.parsed_url = parsed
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
        if self.raw_target.startswith('http://') or self.raw_target.startswith('https://'):
            return 'url'
        if '@' in target and '.' in target:
            return 'email'
        return 'domain'
    
    def calculate_entropy(self, s):
        """Calculate Shannon entropy for DGA detection"""
        if not s:
            return 0
        prob = [n / len(s) for n in Counter(s).values()]
        return -sum(p * math.log2(p) for p in prob)
    
    def normalize_domain(self, domain):
        """Normalize domain for better detection"""
        normalized = re.sub(r'[^a-z0-9]', '', domain.lower())
        return normalized
    
    def detect_typosquatting(self, domain):
        """Advanced typosquatting detection"""
        domain_lower = domain.lower()
        domain_name = domain_lower.split('.')[0]
        
        for legit in self.legitimate_domains:
            legit_base = legit.split('.')[0]
            
            # Method 1: Exact base name match with extra words
            if legit_base in domain_name and domain_name != legit_base:
                self.risk_factors["heuristics"] += 30
                self.findings.append(f"🔴 Possible typosquatting: '{domain}' contains '{legit_base}'")
                return True
            
            # Method 2: Similarity score
            similarity = SequenceMatcher(None, domain_name, legit_base).ratio()
            if similarity > 0.85 and domain_name != legit_base:
                self.risk_factors["heuristics"] += 35
                self.findings.append(f"🔴 Typosquatting: '{domain}' similar to '{legit}' ({int(similarity*100)}% match)")
                return True
            
            # Method 3: Homograph detection
            if 'rn' in domain_name and 'm' in legit_base:
                self.risk_factors["heuristics"] += 25
                self.findings.append(f"🔴 Possible homograph: 'rn' in '{domain}' looks like 'm'")
                return True
        
        return False
    
    def detect_subdomain_abuse(self, domain):
        """Detect subdomain abuse"""
        domain_lower = domain.lower()
        
        for legit in self.legitimate_domains:
            if legit in domain_lower and not domain_lower.endswith(legit):
                self.risk_factors["heuristics"] += 35
                self.findings.append(f"🔴 Subdomain abuse: '{domain}' contains '{legit}'")
                return True
            
            if f"{legit}." in domain_lower and not domain_lower.endswith(legit):
                self.risk_factors["heuristics"] += 40
                self.findings.append(f"🔴 Subdomain spoofing: '{domain}' contains '{legit}.'")
                return True
        
        return False
    
    def analyze_url_path(self):
        """Analyze URL path for suspicious patterns"""
        if self.indicator_type != 'url' or not self.parsed_url:
            return
        
        path = self.parsed_url.path.lower()
        query = self.parsed_url.query.lower()
        
        for susp in self.suspicious_paths:
            if susp in path:
                self.risk_factors["heuristics"] += 15
                self.findings.append(f"🔴 Suspicious URL path: '/{susp}'")
                break
        
        if 'redirect' in query or 'return' in query or 'next' in query:
            self.risk_factors["heuristics"] += 10
            self.findings.append("🔴 URL contains redirect parameter")
    
    def classify_ip(self):
        """Proper IP classification - TEST-NET BEFORE PRIVATE"""
        if self.indicator_type != 'ip':
            return None
        
        try:
            ip = ipaddress.ip_address(self.target)
            ip_str = str(ip)
            
            # STEP 1: Check TEST-NET ranges first (RFC 5737)
            if ip_str.startswith('192.0.2.') or ip_str.startswith('198.51.100.') or ip_str.startswith('203.0.113.'):
                self.context_flags.append("TEST_NET")
                self.findings.append(f"🔵 TEST-NET IP (RFC 5737) - Documentation/Lab use only")
                return "TEST_NET"
            
            # STEP 2: Check reserved range 240.0.0.0/4
            if ip in ipaddress.ip_network('240.0.0.0/4'):
                self.context_flags.append("RESERVED")
                self.findings.append(f"🔵 Reserved IP (240.0.0.0/4)")
                return "RESERVED"
            
            # STEP 3: Check other special types
            if ip.is_loopback:
                self.context_flags.append("LOOPBACK")
                self.findings.append(f"🔵 Loopback IP - Local machine only")
                return "LOOPBACK"
            
            if ip.is_multicast:
                self.context_flags.append("MULTICAST")
                self.findings.append(f"🔵 Multicast IP")
                return "MULTICAST"
            
            if ip.is_private:
                self.context_flags.append("PRIVATE")
                self.findings.append(f"🔵 Private IP (RFC 1918)")
                return "PRIVATE"
            
            if ip.is_unspecified:
                self.context_flags.append("UNSPECIFIED")
                self.findings.append(f"🔵 Unspecified IP")
                return "UNSPECIFIED"
            
            if ip.is_reserved:
                self.context_flags.append("RESERVED")
                self.findings.append(f"🔵 Reserved IP")
                return "RESERVED"
            
            self.context_flags.append("PUBLIC")
            return "PUBLIC"
                
        except ValueError:
            self.context_flags.append("INVALID")
            self.findings.append(f"❌ Invalid IP address format")
            return "INVALID"
    
    def check_context(self):
        """Check if target is a known threat intel source"""
        if self.indicator_type == 'ip':
            return
        
        domain_lower = self.target.lower()
        
        for trusted in self.trusted_intel_domains:
            if trusted in domain_lower or domain_lower.endswith(trusted):
                self.context_flags.append("THREAT_INTEL_SOURCE")
                self.findings.append(f"📡 Known threat intelligence platform: {self.target}")
                self.risk_factors["heuristics"] += 25
                return
        
        security_keywords = ['security', 'threat', 'malware', 'virus', 'tracker', 
                            'abuse', 'cyber', 'research', 'intel', 'analysis']
        for kw in security_keywords:
            if kw in domain_lower:
                self.context_flags.append("SECURITY_CONTEXT")
                self.findings.append(f"🔍 Security/research context: '{kw}'")
                self.risk_factors["heuristics"] += 15
                break
    
    def check_dns_resolution(self):
        """Check DNS resolution"""
        if self.indicator_type != 'domain':
            return None
        
        try:
            self.resolved_ip = socket.gethostbyname(self.target)
            self.findings.append(f"🟢 Domain resolves to: {self.resolved_ip}")
            return self.resolved_ip
        except socket.gaierror:
            self.findings.append("🟡 Domain does not resolve")
            self.risk_factors["uncertainty"] += 10
            return None
        except Exception:
            self.findings.append("🟡 DNS lookup failed")
            self.risk_factors["uncertainty"] += 5
            return None
    
    def should_skip_checks(self):
        """Determine if we should skip OSINT/SSL checks"""
        if self.indicator_type == 'ip' and self.context_flags:
            ip_type = self.context_flags[-1]
            special_types = ['LOOPBACK', 'MULTICAST', 'PRIVATE', 'TEST_NET', 'RESERVED', 'UNSPECIFIED', 'INVALID']
            if ip_type in special_types:
                return True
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
                self.risk_factors["reputation"] += row[0]
                self.threat_sources.append(f"{row[2]} ({row[0]}%)")
                self.findings.append(f"🔴 Found in local threat database: {row[2]} ({row[0]}% confidence)")
                return True
            return False
        except:
            return False
    
    def query_virustotal_live(self):
        """Live VirusTotal API check"""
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
                    self.risk_factors["reputation"] += confidence
                    self.threat_sources.append(f"VirusTotal ({confidence}%)")
                    self.findings.append(f"🔴 VirusTotal: {malicious}/{total} engines detected")
                    self.add_to_database(confidence, 'high', 'virustotal', f'detected_by_{malicious}')
                    return confidence
                else:
                    self.findings.append(f"🟡 VirusTotal: No records")
                    self.risk_factors["uncertainty"] += 5
            elif response.status_code == 404:
                self.findings.append(f"🟡 VirusTotal: No records")
                self.risk_factors["uncertainty"] += 5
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
                        self.risk_factors["reputation"] += confidence
                        self.threat_sources.append(f"AlienVault OTX ({confidence}%)")
                        self.findings.append(f"🔴 OTX: Found in {pulse_count} threat pulses")
                        self.add_to_database(confidence, 'medium', 'alienvault_otx', f'in_{pulse_count}_pulses')
                        return confidence
                    else:
                        self.findings.append(f"🟡 OTX: No records")
                        self.risk_factors["uncertainty"] += 5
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
                    self.risk_factors["reputation"] += confidence_score
                    self.threat_sources.append(f"AbuseIPDB ({confidence_score}%)")
                    self.findings.append(f"🔴 AbuseIPDB: {confidence_score}% confidence, {total_reports} reports")
                    self.add_to_database(confidence_score, 'high', 'abuseipdb', f'{total_reports}_reports')
                    return confidence_score
                else:
                    self.findings.append(f"🟡 AbuseIPDB: No reports")
                    self.risk_factors["uncertainty"] += 5
        except Exception:
            pass
        return 0
    
    def check_ssl(self):
        """Only check SSL if domain resolved"""
        if self.indicator_type != 'domain':
            return
        
        if not self.resolved_ip:
            self.findings.append("🟡 SSL check skipped - Domain does not resolve")
            return
        
        try:
            ctx = ssl.create_default_context()
            with ctx.wrap_socket(socket.socket(), server_hostname=self.target) as s:
                s.connect((self.target, 443))
                cert = s.getpeercert()
                
                expiry = datetime.datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z')
                days_left = (expiry - datetime.datetime.now()).days
                
                if days_left < 0:
                    self.risk_factors["ssl"] += 35
                    self.findings.append(f"🔴 SSL CERTIFICATE EXPIRED")
                elif days_left < 7:
                    self.risk_factors["ssl"] += 25
                    self.findings.append(f"🟠 SSL expires in {days_left} days")
                elif days_left < 30:
                    self.risk_factors["ssl"] += 15
                    self.findings.append(f"🟡 SSL expires in {days_left} days")
                else:
                    self.findings.append(f"🟢 SSL valid ({days_left} days)")
                    
        except ssl.SSLCertVerificationError as e:
            if "self-signed" in str(e).lower():
                self.risk_factors["ssl"] += 30
                self.findings.append("🔴 SELF-SIGNED SSL CERTIFICATE")
            elif "certificate has expired" in str(e).lower():
                self.risk_factors["ssl"] += 35
                self.findings.append("🔴 SSL CERTIFICATE EXPIRED")
            else:
                self.risk_factors["ssl"] += 25
                self.findings.append(f"🟠 SSL CERTIFICATE INVALID")
        except Exception:
            self.risk_factors["ssl"] += 10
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
                    self.risk_factors["domain_age"] += 30
                    self.findings.append(f"🔴 Domain created {age} days ago (BRAND NEW)")
                elif age < 30:
                    self.risk_factors["domain_age"] += 20
                    self.findings.append(f"🟠 Domain created {age} days ago (RECENT)")
                elif age < 90:
                    self.risk_factors["domain_age"] += 10
                    self.findings.append(f"🟡 Domain created {age} days ago")
                else:
                    self.findings.append(f"🟢 Domain age: {age} days")
        except Exception:
            pass
    
    def check_suspicious_keywords(self):
        """Check for suspicious keywords with normalization"""
        malicious_keywords = [
            'login', 'verify', 'secure', 'account', 'update', 'confirm',
            'signin', 'auth', 'bank', 'paypal', 'amazon', 'apple',
            'microsoft', 'google', 'facebook', 'instagram', 'whatsapp'
        ]
        
        normalized = self.normalize_domain(self.target)
        found_keywords = []
        
        for kw in malicious_keywords:
            if kw in normalized:
                found_keywords.append(kw)
        
        if found_keywords:
            self.risk_factors["heuristics"] += 20
            self.findings.append(f"🔴 Suspicious keywords: {', '.join(found_keywords[:3])}")
    
    def check_entropy(self):
        """Optimized entropy detection with thresholds"""
        normalized = self.normalize_domain(self.target)
        parts = self.target.split('.')
        main_name = parts[0] if parts else normalized
        
        entropy_value = self.calculate_entropy(main_name)
        
        # Optimized thresholds
        if entropy_value > 4.0:
            self.risk_factors["heuristics"] += 35
            self.findings.append(f"🔴 Very high entropy (score: {entropy_value:.2f}) - Strong DGA indicator")
        elif entropy_value > 3.5:
            self.risk_factors["heuristics"] += 20
            self.findings.append(f"🟡 High entropy (score: {entropy_value:.2f}) - Possible DGA")
        else:
            self.findings.append(f"🟢 Normal entropy (score: {entropy_value:.2f})")
        
        if re.search(r'[a-f0-9]{10,}', main_name):
            self.risk_factors["heuristics"] += 15
            self.findings.append("🔴 Random hex pattern - typical malware C2")
    
    def calculate_weighted_score(self):
        """Calculate weighted score with realistic multipliers"""
        raw_total = sum(self.risk_factors.values())
        
        # Apply weights
        weighted = (
            self.risk_factors["reputation"] * self.weights["reputation"] +
            self.risk_factors["heuristics"] * self.weights["heuristics"] +
            self.risk_factors["ssl"] * self.weights["ssl"] +
            self.risk_factors["domain_age"] * self.weights["domain_age"] +
            self.risk_factors["uncertainty"] * self.weights["uncertainty"]
        )
        
        # Cap at 100
        return min(100, weighted)
    
    def classify_risk(self):
        """Classify with caps for URL behavior-based detection"""
        
        # Special handling for IP types
        if self.indicator_type == 'ip':
            ip_type = self.context_flags[-1] if self.context_flags else "UNKNOWN"
            
            ip_type_map = {
                'TEST_NET': ('TEST-NET', '🔵 TEST-NET', 'Documentation/Lab IP - Not routable'),
                'LOOPBACK': ('LOOPBACK', '🔵 LOOPBACK', 'Local machine only'),
                'MULTICAST': ('MULTICAST', '🔵 MULTICAST', 'Network group communication'),
                'PRIVATE': ('PRIVATE', '🔵 PRIVATE', 'Internal network IP'),
                'RESERVED': ('RESERVED', '🔵 RESERVED', 'Reserved IP range'),
                'UNSPECIFIED': ('INVALID', '⚪ INVALID', 'Invalid target'),
                'INVALID': ('INVALID', '⚪ INVALID', 'Invalid IP format')
            }
            
            if ip_type in ip_type_map:
                status, level, recommendation = ip_type_map[ip_type]
                self.results['status'] = status
                self.results['risk_level'] = level
                self.results['recommendation'] = recommendation
                self.results['score'] = self.calculate_weighted_score()
                self.results['raw_score'] = sum(self.risk_factors.values())
                return
        
        # Threat intel source handling
        if "THREAT_INTEL_SOURCE" in self.context_flags:
            self.results['status'] = 'THREAT INTELLIGENCE SOURCE'
            self.results['risk_level'] = '📡 INFO'
            self.results['recommendation'] = 'Legitimate threat intelligence platform'
            self.results['score'] = self.calculate_weighted_score()
            self.results['raw_score'] = sum(self.risk_factors.values())
            return
        
        total_score = self.calculate_weighted_score()
        raw_score = sum(self.risk_factors.values())
        has_threat_intel = self.risk_factors["reputation"] > 0
        
        # URL behavior-based cap: if no threat intel, max score is 60
        if self.indicator_type == 'url' and not has_threat_intel:
            total_score = min(total_score, 60)
        
        if total_score >= 70 and has_threat_intel:
            self.results['status'] = 'MALICIOUS'
            self.results['risk_level'] = '🔴 CRITICAL'
            self.results['recommendation'] = 'BLOCK IMMEDIATELY - Confirmed by threat intelligence'
        elif total_score >= 70:
            self.results['status'] = 'HIGH RISK'
            self.results['risk_level'] = '🟠 HIGH'
            self.results['recommendation'] = 'BLOCK at firewall - Strong behavioral indicators'
        elif total_score >= 50:
            self.results['status'] = 'HIGH RISK'
            self.results['risk_level'] = '🟠 HIGH'
            self.results['recommendation'] = 'INVESTIGATE - Multiple anomalies detected'
        elif total_score >= 35:
            self.results['status'] = 'SUSPICIOUS'
            self.results['risk_level'] = '🟡 MEDIUM'
            self.results['recommendation'] = 'INVESTIGATE - Anomalies detected'
        elif total_score >= 20:
            self.results['status'] = 'LOW RISK'
            self.results['risk_level'] = '🟢 LOW'
            self.results['recommendation'] = 'MONITOR - Minor issues'
        elif total_score >= 10:
            self.results['status'] = 'VERY LOW RISK'
            self.results['risk_level'] = '🟢 VERY LOW'
            self.results['recommendation'] = 'OBSERVE - Minimal indicators'
        else:
            self.results['status'] = 'INFORMATIONAL'
            self.results['risk_level'] = '⚪ INFO'
            self.results['recommendation'] = 'No evidence of threat - Monitor'
        
        self.results['score'] = total_score
        self.results['raw_score'] = raw_score
    
    def run_analysis(self):
        """Run all checks with proper order"""
        print(f"\n[+] Analyzing: {self.raw_target}")
        print("="*60)
        print(f"Type: {self.indicator_type.upper()}")
        print("="*60)
        
        # STEP 1: Classify IP first
        if self.indicator_type == 'ip':
            ip_class = self.classify_ip()
            print(f"\n[*] IP Classification: {ip_class}")
            
            if self.should_skip_checks():
                print(f"\n[*] Skipping OSINT checks - Special IP type")
                self.classify_risk()
                self.print_report()
                return
        
        # STEP 2: URL path analysis
        self.analyze_url_path()
        
        # STEP 3: Context check
        self.check_context()
        
        # STEP 4: DNS resolution
        if self.indicator_type == 'domain':
            self.check_dns_resolution()
        
        # STEP 5: Advanced detection
        if self.indicator_type == 'domain':
            self.detect_typosquatting(self.target)
            self.detect_subdomain_abuse(self.target)
        
        # STEP 6: Local security checks
        self.check_ssl()
        self.check_whois()
        self.check_suspicious_keywords()
        self.check_entropy()
        
        # STEP 7: Check local threat database
        print("\n[*] Checking local threat database...")
        in_local_db = self.check_local_database()
        
        # STEP 8: Query live APIs
        if not in_local_db and "THREAT_INTEL_SOURCE" not in self.context_flags:
            if not self.should_skip_checks():
                print("\n[*] Querying OSINT APIs...")
                print("-"*40)
                
                print("   🌐 VirusTotal...")
                self.query_virustotal_live()
                
                print("   📡 AlienVault OTX...")
                self.query_otx_live()
                
                if self.indicator_type == 'ip':
                    print("   🛡️ AbuseIPDB...")
                    self.query_abuseipdb_live()
        
        self.classify_risk()
        self.print_report()
    
    def print_report(self):
        """Print detailed report"""
        print("\n" + "="*70)
        print("SECURITY ANALYSIS REPORT")
        print("="*70)
        
        print(f"\n🎯 Target: {self.raw_target}")
        print(f"📁 Type: {self.results['type'].upper()}")
        print(f"📊 Weighted Score: {self.results['score']}/100")
        print(f"📈 Raw Score: {self.results['raw_score']}/100")
        print(f"⚠️  Risk Level: {self.results['risk_level']} ({self.results['status']})")
        
        print(f"\n📊 SCORING BREAKDOWN:")
        print(f"   • Reputation (threat intel): {self.risk_factors['reputation']} (weight: {self.weights['reputation']})")
        print(f"   • Heuristics (patterns): {self.risk_factors['heuristics']} (weight: {self.weights['heuristics']})")
        print(f"   • SSL Issues: {self.risk_factors['ssl']} (weight: {self.weights['ssl']})")
        print(f"   • Domain Age: {self.risk_factors['domain_age']} (weight: {self.weights['domain_age']})")
        print(f"   • Uncertainty: {self.risk_factors['uncertainty']} (weight: {self.weights['uncertainty']})")
        
        if self.context_flags:
            print(f"\n📌 CONTEXT:")
            for ctx in self.context_flags:
                print(f"   - {ctx}")
        
        if self.findings:
            print(f"\n📋 FINDINGS ({len(self.findings)}):")
            for f in self.findings[:15]:
                print(f"   {f}")
        
        if self.threat_sources:
            print(f"\n🗄️  THREAT INTEL SOURCES:")
            for s in self.threat_sources:
                print(f"   - {s}")
        
        if self.new_threats:
            print(f"\n✨ NEW THREATS ADDED:")
            for t in self.new_threats:
                print(f"   - {t['source']}: {t['confidence']}% ({t['severity']})")
        
        print(f"\n💡 RECOMMENDATION:")
        print(f"   {self.results['recommendation']}")
        
        print("\n" + "="*70)

def main():
    import sys
    if len(sys.argv) > 1:
        target = sys.argv[1]
    else:
        print("\n" + "="*60)
        print("🔍 PROFESSIONAL SECURITY CHECK TOOL")
        print("="*60)
        target = input("\nEnter target: ").strip()
    
    checker = ProfessionalSecurityCheck(target)
    checker.run_analysis()

if __name__ == '__main__':
    main()
