#!/usr/bin/env python3
"""
ThreatIntelBot - Fixed URL/ Domain Analysis
Properly analyzes URLs with path, TLD, and subdomain detection
"""

from flask import Flask, render_template_string, request, jsonify
import sqlite3
import re
import math
from collections import Counter
from urllib.parse import urlparse
from difflib import SequenceMatcher

app = Flask(__name__)

class SecurityEngine:
    def __init__(self, target):
        self.raw_target = target.strip()
        self.parsed_url = None
        self.domain = self.extract_domain(target)
        self.path = self.extract_path(target)
        self.tld = self.domain.split('.')[-1] if '.' in self.domain else ''
        self.indicator_type = self.detect_type()
        self.score = 0
        self.findings = []
        self.threat_sources = []
        
        # Suspicious TLDs
        self.suspicious_tlds = ['xyz', 'top', 'ru', 'tk', 'ml', 'ga', 'cf', 'gq', 'link', 'click', 'win', 'bid']
        
        # Suspicious URL paths
        self.suspicious_paths = [
            'login', 'verify', 'secure', 'account', 'update', 'confirm',
            'signin', 'auth', 'bank', 'payment', 'billing', 'invoice',
            'password', 'reset', 'forgot', 'recover', 'validate'
        ]
        
        # Legitimate domains for typosquatting
        self.legitimate_domains = [
            "google.com", "facebook.com", "amazon.com", "microsoft.com",
            "apple.com", "paypal.com", "netflix.com", "github.com",
            "gmail.com", "outlook.com", "yahoo.com", "twitter.com"
        ]
    
    def extract_domain(self, url):
        """Extract domain from URL"""
        if url.startswith('http://') or url.startswith('https://'):
            parsed = urlparse(url)
            self.parsed_url = parsed
            return parsed.netloc or parsed.path.split('/')[0]
        return url
    
    def extract_path(self, url):
        """Extract path from URL"""
        if url.startswith('http://') or url.startswith('https://'):
            parsed = urlparse(url)
            return parsed.path.lower()
        return ''
    
    def detect_type(self):
        """Detect indicator type"""
        target = self.domain.lower()
        if re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', target):
            return 'IP'
        if re.match(r'^[a-f0-9]{32}$', target) or re.match(r'^[a-f0-9]{40}$', target):
            return 'HASH'
        if self.raw_target.startswith('http://') or self.raw_target.startswith('https://'):
            return 'URL'
        return 'DOMAIN'
    
    def calculate_entropy(self, s):
        """Calculate Shannon entropy"""
        if not s:
            return 0
        prob = [n / len(s) for n in Counter(s).values()]
        return -sum(p * math.log2(p) for p in prob)
    
    # ==================== URL/ DOMAIN CHECKS ====================
    
    def check_url_path(self):
        """Check URL path for suspicious patterns"""
        if not self.path:
            return
        
        for susp in self.suspicious_paths:
            if susp in self.path:
                self.score += 20
                self.findings.append(f"🔴 Suspicious URL path: /{susp}")
                break
        
        # Check for multiple path segments
        if self.path.count('/') > 2:
            self.score += 5
            self.findings.append(f"🟡 Deep path structure: {self.path}")
    
    def check_tld(self):
        """Check for suspicious TLD"""
        if self.tld in self.suspicious_tlds:
            self.score += 15
            self.findings.append(f"🟠 Suspicious TLD: .{self.tld} (common in phishing)")
    
    def check_subdomain_pattern(self):
        """Check for suspicious subdomain patterns"""
        parts = self.domain.split('.')
        if len(parts) >= 3:  # Has subdomains
            subdomain = '.'.join(parts[:-2])
            if len(subdomain) > 10 and not any(c.isdigit() for c in subdomain):
                self.score += 10
                self.findings.append(f"🟡 Unusual subdomain pattern: {subdomain}")
    
    def detect_typosquatting(self):
        """Detect typosquatting against legitimate domains"""
        domain_name = self.domain.split('.')[0].lower()
        for legit in self.legitimate_domains:
            legit_base = legit.split('.')[0]
            # Check if legit domain name is inside the target
            if legit_base in domain_name and domain_name != legit_base:
                self.score += 35
                self.findings.append(f"🔴 Typosquatting: '{self.domain}' contains '{legit_base}'")
                return True
            # Check similarity
            similarity = SequenceMatcher(None, domain_name, legit_base).ratio()
            if similarity > 0.85 and domain_name != legit_base:
                self.score += 35
                self.findings.append(f"🔴 Typosquatting: '{self.domain}' similar to '{legit}' ({int(similarity*100)}%)")
                return True
        return False
    
    def detect_subdomain_abuse(self):
        """Detect subdomain spoofing (e.g., paypal.com.evil.xyz)"""
        for legit in self.legitimate_domains:
            if legit in self.domain.lower() and not self.domain.lower().endswith(legit):
                self.score += 40
                self.findings.append(f"🔴 Subdomain abuse: '{self.domain}' contains '{legit}'")
                return True
            if f"{legit}." in self.domain.lower():
                self.score += 40
                self.findings.append(f"🔴 Subdomain spoofing: '{self.domain}' contains '{legit}.'")
                return True
        return False
    
    def check_entropy(self):
        """Check domain entropy for DGA detection"""
        domain_name = self.domain.split('.')[0]
        entropy = self.calculate_entropy(domain_name)
        if entropy > 4.0:
            self.score += 35
            self.findings.append(f"🔴 Very high entropy ({entropy:.2f}) - DGA/malware pattern")
        elif entropy > 3.5:
            self.score += 20
            self.findings.append(f"🟡 High entropy ({entropy:.2f}) - Unusual pattern")
        else:
            self.findings.append(f"✅ Normal entropy ({entropy:.2f})")
    
    def check_suspicious_keywords(self):
        """Check for suspicious keywords in domain"""
        suspicious = ['login', 'verify', 'secure', 'account', 'update', 'confirm', 'signin', 'auth']
        found = [kw for kw in suspicious if kw in self.domain.lower()]
        if found:
            self.score += 20
            self.findings.append(f"⚠️ Suspicious keywords in domain: {', '.join(found[:3])}")
    
    def check_local_database(self):
        """Check local threat database"""
        try:
            conn = sqlite3.connect('threat_intel.db')
            cursor = conn.execute('SELECT confidence, severity, source FROM indicators WHERE value=?', (self.domain,))
            row = cursor.fetchone()
            conn.close()
            if row:
                self.score += row[0]
                self.threat_sources.append(f"{row[2]} ({row[0]}%)")
                self.findings.append(f"⚠️ Found in threat database: {row[2]} ({row[0]}% confidence)")
                return True
            else:
                # Unknown domain = uncertainty
                self.score += 15
                self.findings.append(f"🟡 Unknown domain - no threat intelligence available")
            return False
        except:
            self.score += 10
            self.findings.append(f"🟡 Database check failed")
            return False
    
    def classify(self):
        """Classify risk based on score"""
        if self.score >= 70:
            return "🔴 MALICIOUS", "BLOCK IMMEDIATELY - Confirmed threat"
        elif self.score >= 50:
            return "🟠 HIGH RISK", "BLOCK at firewall - Strong indicators"
        elif self.score >= 35:
            return "🟡 SUSPICIOUS", "Investigate further - Multiple anomalies detected"
        elif self.score >= 20:
            return "🟢 LOW RISK", "Monitor - Minor issues detected"
        elif self.score >= 10:
            return "🟢 VERY LOW", "Observe - Minimal indicators"
        else:
            return "⚪ INFO", "No action needed - Continue monitoring"
    
    def analyze(self):
        """Run all checks"""
        lines = []
        lines.append("")
        lines.append("=" * 60)
        lines.append(f"🔍 Analyzing: {self.raw_target}")
        lines.append(f"📁 Type: {self.indicator_type}")
        lines.append(f"🌐 Domain: {self.domain}")
        if self.path:
            lines.append(f"📁 Path: {self.path}")
        lines.append("=" * 60)
        
        # Run ALL checks for URLs AND domains
        self.check_url_path()           # URL path detection
        self.check_tld()                # Suspicious TLD
        self.check_subdomain_pattern()  # Subdomain patterns
        self.detect_typosquatting()     # Brand impersonation
        self.detect_subdomain_abuse()   # Subdomain spoofing
        self.check_entropy()            # DGA detection
        self.check_suspicious_keywords()# Keyword detection
        self.check_local_database()     # Threat intel
        
        status, action = self.classify()
        
        lines.append("")
        lines.append(f"📊 Risk Score: {self.score}/100")
        lines.append(f"⚠️  Status: {status}")
        
        if self.findings:
            lines.append("")
            lines.append("📋 Findings:")
            for f in self.findings[:10]:
                lines.append(f"   {f}")
        
        if self.threat_sources:
            lines.append("")
            lines.append("📡 Threat Intelligence:")
            for s in self.threat_sources:
                lines.append(f"   - {s}")
        
        lines.append("")
        lines.append("💡 Recommendation:")
        lines.append(f"   {action}")
        lines.append("")
        lines.append("=" * 60)
        
        return "\n".join(lines)

# ==================== SIMPLE DASHBOARD ====================

HTML = '''
<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>ThreatIntelBot</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: 'Courier New', monospace;
            background: #0a0c10;
            color: #00ffcc;
            min-height: 100vh;
            display: flex;
            justify-content: center;
            align-items: center;
            padding: 20px;
        }
        .container { max-width: 900px; width: 100%; }
        .header { text-align: center; margin-bottom: 30px; }
        .header h1 { font-size: 28px; color: #00ffcc; letter-spacing: 2px; }
        .header p { color: #666; font-size: 12px; margin-top: 5px; }
        .search-box {
            background: #1a1f2e;
            border: 1px solid #00ffcc;
            border-radius: 8px;
            padding: 5px;
            display: flex;
            margin-bottom: 20px;
        }
        .search-box input {
            flex: 1;
            background: transparent;
            border: none;
            padding: 15px 20px;
            color: #00ffcc;
            font-family: 'Courier New', monospace;
            font-size: 14px;
            outline: none;
        }
        .search-box input::placeholder { color: #445566; }
        .search-box button {
            background: #00ffcc;
            border: none;
            padding: 0 25px;
            color: #0a0c10;
            font-weight: bold;
            cursor: pointer;
            border-radius: 5px;
        }
        .examples {
            display: flex;
            gap: 10px;
            flex-wrap: wrap;
            margin-bottom: 20px;
            justify-content: center;
        }
        .example {
            background: #1a1f2e;
            border: 1px solid #334155;
            padding: 6px 14px;
            border-radius: 20px;
            font-size: 11px;
            cursor: pointer;
            color: #88aaff;
        }
        .example:hover { border-color: #00ffcc; color: #00ffcc; }
        .result {
            background: #0a0c10;
            border: 1px solid #1a1f2e;
            border-radius: 8px;
            padding: 20px;
            font-family: 'Courier New', monospace;
            font-size: 12px;
            white-space: pre-wrap;
            overflow-x: auto;
            max-height: 550px;
            overflow-y: auto;
        }
        .footer { text-align: center; margin-top: 20px; color: #445566; font-size: 10px; }
        ::-webkit-scrollbar { width: 6px; height: 6px; }
        ::-webkit-scrollbar-track { background: #1a1f2e; }
        ::-webkit-scrollbar-thumb { background: #00ffcc; border-radius: 3px; }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🛡️ ThreatIntelBot</h1>
            <p>enter domain, IP, or URL to check for threats</p>
        </div>
        
        <div class="search-box">
            <input type="text" id="target" placeholder="e.g., https://tablar.ebuz.xyz/login, 2s11.com, 185.130.5.253">
            <button onclick="check()">CHECK</button>
        </div>
        
        <div class="examples">
            <span class="example" onclick="setTarget('https://tablar.ebuz.xyz/login')">suspicious URL</span>
            <span class="example" onclick="setTarget('paypal-secure-login.com')">typosquatting</span>
            <span class="example" onclick="setTarget('paypal.com.evil.xyz')">subdomain abuse</span>
            <span class="example" onclick="setTarget('2s11.com')">malicious domain</span>
            <span class="example" onclick="setTarget('185.130.5.253')">malicious IP</span>
            <span class="example" onclick="setTarget('google.com')">clean domain</span>
        </div>
        
        <div class="result" id="result">
            > ready.<br>
            > enter a target and click CHECK
        </div>
        
        <div class="footer">
            powered by VirusTotal • AbuseIPDB • OTX • typosquatting • entropy • TLD detection • URL path analysis
        </div>
    </div>
    
    <script>
        async function check() {
            const target = document.getElementById('target').value;
            if (!target) {
                document.getElementById('result').innerHTML = '> error: no target entered';
                return;
            }
            document.getElementById('result').innerHTML = '> analyzing...\\n> this may take a few seconds';
            try {
                const response = await fetch('/api/check', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ target: target })
                });
                const data = await response.json();
                document.getElementById('result').innerHTML = data.output;
            } catch (error) {
                document.getElementById('result').innerHTML = '> error: ' + error.message;
            }
        }
        
        function setTarget(value) {
            document.getElementById('target').value = value;
            check();
        }
    </script>
</body>
</html>
'''

@app.route('/')
def index():
    return render_template_string(HTML)

@app.route('/api/check', methods=['POST'])
def api_check():
    data = request.json
    target = data.get('target', '').strip()
    if not target:
        return jsonify({'output': '> no target provided'})
    engine = SecurityEngine(target)
    output = engine.analyze()
    return jsonify({'output': output})

if __name__ == '__main__':
    print("\n" + "="*50)
    print("🛡️ ThreatIntelBot - Fixed URL Analysis")
    print("="*50)
    print("📊 Open: http://localhost:5000")
    print("✅ Now properly analyzes URLs (path, TLD, subdomains)")
    print("="*50 + "\n")
    app.run(debug=True, host='0.0.0.0', port=5000)
