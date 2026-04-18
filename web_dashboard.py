#!/usr/bin/env python3
"""
ThreatIntelBot - Accurate Domain/IP Analysis Dashboard
No scoring - Only actual threat detection
"""

from flask import Flask, render_template_string, request, jsonify
import socket
import ssl
import re
import tldextract
import subprocess
import json

app = Flask(__name__)

# ========== ACCURATE ANALYSIS ENGINE ==========
class ThreatAnalyzer:
    def __init__(self):
        # Known legitimate domains (never flag as malicious)
        self.legitimate_domains = {
            'google.com', 'github.com', 'microsoft.com', 'cloudflare.com',
            'amazon.com', 'apple.com', 'netflix.com', 'spotify.com',
            'facebook.com', 'instagram.com', 'twitter.com', 'linkedin.com',
            'youtube.com', 'reddit.com', 'wikipedia.org', 'stackoverflow.com',
            'example.com', 'localhost', '127.0.0.1', '8.8.8.8', '1.1.1.1'
        }
        
        # Threat intel sources (legitimate security platforms)
        self.threat_intel_sources = {
            'abuse.ch', 'virustotal.com', 'abuseipdb.com', 
            'otx.alienvault.com', 'talosintelligence.com'
        }
        
        # Suspicious patterns for actual threats
        self.suspicious_patterns = {
            'subdomain_attack': r'[a-z]+\.com\.[a-z]+\.[a-z]+',
            'typosquatting': ['go0gle', 'g00gle', 'faceb00k', 'micr0soft', 'paypa1'],
            'phishing_paths': ['/login', '/verify', '/secure', '/account', '/signin', '/auth'],
            'risky_tlds': ['.xyz', '.top', '.club', '.online', '.site', '.win', '.bid', '.loan']
        }
    
    def analyze(self, target):
        """Analyze target and return findings (no scoring)"""
        result = {
            'target': target,
            'is_threat': False,
            'threat_type': None,
            'findings': [],
            'recommendation': 'No action needed',
            'details': {}
        }
        
        # Clean the target
        clean = target.lower().replace('https://', '').replace('http://', '')
        domain = clean.split('/')[0].split(':')[0]
        
        # Check if legitimate domain
        if domain in self.legitimate_domains:
            result['findings'].append(f"✅ {domain} is a legitimate, known safe domain")
            result['recommendation'] = "No action needed - This is a legitimate domain"
            return result
        
        # Check if threat intel source
        for source in self.threat_intel_sources:
            if source in domain:
                result['findings'].append(f"📡 {domain} is a legitimate threat intelligence platform")
                result['recommendation'] = "This is a security research platform - No action needed"
                return result
        
        # Check for subdomain attack (google.com.evil.xyz)
        for legit in self.legitimate_domains:
            if legit in domain and not domain.endswith(legit):
                result['is_threat'] = True
                result['threat_type'] = 'SUBDOMAIN ATTACK'
                result['findings'].append(f"⚠️ CRITICAL: {domain} impersonates {legit}")
                result['findings'].append(f"   This is a phishing domain trying to look like {legit}")
                result['recommendation'] = "BLOCK THIS DOMAIN - It's impersonating a legitimate site"
                return result
        
        # Check for typosquatting
        for pattern in self.suspicious_patterns['typosquatting']:
            if pattern in domain:
                result['is_threat'] = True
                result['threat_type'] = 'TYPOSQUATTING'
                result['findings'].append(f"⚠️ Suspicious: {domain} contains typo of popular domain")
                result['recommendation'] = "BLOCK - This appears to be a typosquatting domain"
                return result
        
        # Check for risky TLDs
        for tld in self.suspicious_patterns['risky_tlds']:
            if domain.endswith(tld):
                # Check if it has suspicious path
                path = clean.split('/')[1] if '/' in clean else ''
                if any(p in path.lower() for p in self.suspicious_patterns['phishing_paths']):
                    result['is_threat'] = True
                    result['threat_type'] = 'PHISHING URL'
                    result['findings'].append(f"⚠️ Phishing URL detected: {target}")
                    result['findings'].append(f"   Suspicious path: {path}")
                    result['recommendation'] = "BLOCK - This appears to be a phishing URL"
                    return result
                else:
                    result['findings'].append(f"⚠️ Suspicious TLD: {tld} - Monitor this domain")
                    result['recommendation'] = "MONITOR - Domain uses suspicious TLD"
                    return result
        
        # Check DNS resolution
        try:
            ip = socket.gethostbyname(domain)
            result['details']['ip'] = ip
            result['findings'].append(f"🔍 Domain resolves to: {ip}")
        except:
            result['findings'].append(f"⚠️ Domain does not resolve - Possible sinkhole or inactive")
            return result
        
        # Check SSL certificate
        try:
            ctx = ssl.create_default_context()
            with ctx.wrap_socket(socket.socket(), server_hostname=domain) as s:
                s.connect((domain, 443))
                cert = s.getpeercert()
                result['findings'].append(f"✅ SSL Certificate valid")
                result['details']['ssl'] = 'valid'
        except:
            result['findings'].append(f"⚠️ No SSL certificate - Site may be insecure")
            result['details']['ssl'] = 'invalid'
        
        # Check local threat database
        try:
            import sqlite3
            conn = sqlite3.connect('threat_intel.db')
            cursor = conn.execute('SELECT severity FROM indicators WHERE value = ?', (domain,))
            db_result = cursor.fetchone()
            conn.close()
            if db_result:
                result['is_threat'] = True
                result['threat_type'] = 'KNOWN MALICIOUS'
                result['findings'].append(f"⚠️ This domain is in threat database as: {db_result[0].upper()}")
                result['recommendation'] = "BLOCK - Known malicious domain in database"
                return result
        except:
            pass
        
        # No threats detected
        result['findings'].append(f"✅ No threats detected for {domain}")
        result['recommendation'] = "Domain appears legitimate - No action needed"
        
        return result

analyzer = ThreatAnalyzer()

# ========== BEAUTIFUL HTML TEMPLATE ==========
HTML_TEMPLATE = '''
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>ThreatIntelBot | Threat Intelligence Platform</title>
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700;800&display=swap" rel="stylesheet">
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        
        body {
            font-family: 'Inter', sans-serif;
            background: linear-gradient(135deg, #0a0a2a 0%, #1a1a3a 100%);
            min-height: 100vh;
            color: #fff;
        }
        
        /* Floating particles */
        .particle {
            position: fixed;
            background: rgba(59, 130, 246, 0.3);
            border-radius: 50%;
            pointer-events: none;
            animation: float 15s infinite linear;
            z-index: 0;
        }
        
        @keyframes float {
            0% { transform: translateY(100vh) rotate(0deg); opacity: 0; }
            10% { opacity: 0.5; }
            90% { opacity: 0.5; }
            100% { transform: translateY(-100vh) rotate(360deg); opacity: 0; }
        }
        
        .container {
            position: relative;
            z-index: 10;
            max-width: 1200px;
            margin: 0 auto;
            padding: 20px;
        }
        
        .header {
            text-align: center;
            padding: 40px;
            background: rgba(15, 23, 42, 0.4);
            backdrop-filter: blur(20px);
            border-radius: 30px;
            margin-bottom: 30px;
            border: 1px solid rgba(59, 130, 246, 0.3);
        }
        
        .glow-text {
            font-size: 3em;
            font-weight: 800;
            background: linear-gradient(135deg, #60a5fa, #a78bfa, #f472b6);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
        }
        
        .subtitle { color: #94a3b8; margin-top: 10px; }
        
        .search-box {
            background: rgba(15, 23, 42, 0.4);
            backdrop-filter: blur(20px);
            border-radius: 30px;
            padding: 35px;
            margin-bottom: 30px;
            border: 1px solid rgba(59, 130, 246, 0.3);
        }
        
        .input-group {
            display: flex;
            gap: 15px;
            margin-bottom: 20px;
            flex-wrap: wrap;
        }
        
        input {
            flex: 1;
            padding: 18px 25px;
            font-size: 16px;
            background: rgba(30, 41, 59, 0.8);
            border: 2px solid rgba(59, 130, 246, 0.3);
            color: #fff;
            border-radius: 20px;
            font-family: monospace;
        }
        
        input:focus {
            outline: none;
            border-color: #3b82f6;
            box-shadow: 0 0 20px rgba(59, 130, 246, 0.3);
        }
        
        button {
            padding: 18px 40px;
            font-size: 16px;
            font-weight: 600;
            background: linear-gradient(135deg, #3b82f6, #8b5cf6);
            border: none;
            color: white;
            border-radius: 20px;
            cursor: pointer;
            transition: all 0.3s;
        }
        
        button:hover {
            transform: translateY(-2px);
            box-shadow: 0 10px 30px rgba(59, 130, 246, 0.4);
        }
        
        .examples {
            display: flex;
            flex-wrap: wrap;
            gap: 10px;
            align-items: center;
        }
        
        .example-chip {
            background: rgba(59, 130, 246, 0.15);
            padding: 8px 18px;
            border-radius: 30px;
            font-size: 13px;
            cursor: pointer;
            border: 1px solid rgba(59, 130, 246, 0.3);
            transition: all 0.3s;
        }
        
        .example-chip:hover {
            background: rgba(59, 130, 246, 0.3);
            transform: scale(1.05);
        }
        
        .loading {
            text-align: center;
            padding: 50px;
            display: none;
        }
        
        .spinner {
            width: 50px;
            height: 50px;
            border: 3px solid rgba(59, 130, 246, 0.3);
            border-top-color: #3b82f6;
            border-radius: 50%;
            animation: spin 1s linear infinite;
            margin: 0 auto 20px;
        }
        
        @keyframes spin { to { transform: rotate(360deg); } }
        
        .results { display: none; }
        
        .result-card {
            background: rgba(15, 23, 42, 0.4);
            backdrop-filter: blur(20px);
            border-radius: 30px;
            padding: 35px;
            margin-bottom: 20px;
            border: 1px solid rgba(59, 130, 246, 0.3);
        }
        
        .threat-badge {
            display: inline-block;
            padding: 8px 20px;
            border-radius: 30px;
            font-weight: bold;
            margin-bottom: 20px;
        }
        
        .badge-critical { background: #ef4444; color: white; }
        .badge-high { background: #f97316; color: white; }
        .badge-suspicious { background: #eab308; color: black; }
        .badge-safe { background: #22c55e; color: white; }
        .badge-info { background: #3b82f6; color: white; }
        
        .findings-list {
            list-style: none;
            margin-top: 20px;
        }
        
        .findings-list li {
            padding: 12px;
            margin: 8px 0;
            background: rgba(0, 0, 0, 0.3);
            border-radius: 12px;
            font-family: monospace;
            font-size: 13px;
            border-left: 3px solid;
        }
        
        .recommendation-text {
            font-size: 1.1em;
            line-height: 1.6;
            margin-top: 10px;
            padding: 15px;
            background: rgba(0, 0, 0, 0.3);
            border-radius: 15px;
        }
        
        .footer {
            text-align: center;
            padding: 30px;
            color: #64748b;
            font-size: 12px;
        }
        
        @media (max-width: 768px) {
            .glow-text { font-size: 2em; }
            .input-group { flex-direction: column; }
        }
    </style>
</head>
<body>
    <div id="particles"></div>
    
    <div class="container">
        <div class="header">
            <h1 class="glow-text">🛡️ ThreatIntelBot</h1>
            <p class="subtitle">Intelligent Threat Intelligence Platform | OSINT Analysis</p>
        </div>
        
        <div class="search-box">
            <div class="input-group">
                <input type="text" id="targetInput" placeholder="Enter domain, IP, or URL...">
                <button onclick="analyze()">🔍 Analyze</button>
            </div>
            <div class="examples">
                <span style="color:#64748b;">Quick test:</span>
                <span class="example-chip" onclick="setExample('google.com.evil.xyz')">🚨 Subdomain Attack</span>
                <span class="example-chip" onclick="setExample('go0gle.com')">⚠️ Typosquatting</span>
                <span class="example-chip" onclick="setExample('malicious-site.com')">📁 In Database</span>
                <span class="example-chip" onclick="setExample('feodotracker.abuse.ch')">📡 Threat Intel</span>
                <span class="example-chip" onclick="setExample('google.com')">✅ Safe Domain</span>
            </div>
        </div>
        
        <div class="loading" id="loading">
            <div class="spinner"></div>
            <p>Analyzing target...</p>
        </div>
        
        <div class="results" id="results">
            <div class="result-card">
                <div id="threatBadge"></div>
                <h3>🔍 Analysis Results</h3>
                <div id="targetDisplay" style="margin: 10px 0; font-family: monospace; color: #60a5fa;"></div>
                <ul class="findings-list" id="findingsList"></ul>
            </div>
            
            <div class="result-card">
                <h3>💡 Recommendation</h3>
                <div class="recommendation-text" id="recText"></div>
            </div>
        </div>
        
        <div class="footer">
            <p>Powered by OSINT Framework | Real-time Threat Intelligence</p>
        </div>
    </div>
    
    <script>
        // Create particles
        for (let i = 0; i < 50; i++) {
            const particle = document.createElement('div');
            particle.classList.add('particle');
            particle.style.width = Math.random() * 5 + 2 + 'px';
            particle.style.height = particle.style.width;
            particle.style.left = Math.random() * 100 + '%';
            particle.style.animationDuration = Math.random() * 20 + 10 + 's';
            particle.style.animationDelay = Math.random() * 10 + 's';
            document.getElementById('particles').appendChild(particle);
        }
        
        function setExample(target) {
            document.getElementById('targetInput').value = target;
            analyze();
        }
        
        async function analyze() {
            const target = document.getElementById('targetInput').value.trim();
            if (!target) {
                alert('Please enter a domain, IP, or URL');
                return;
            }
            
            document.getElementById('loading').style.display = 'block';
            document.getElementById('results').style.display = 'none';
            
            try {
                const response = await fetch('/analyze', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ target: target })
                });
                
                const data = await response.json();
                displayResults(data);
            } catch (error) {
                alert('Analysis failed: ' + error.message);
            } finally {
                document.getElementById('loading').style.display = 'none';
                document.getElementById('results').style.display = 'block';
            }
        }
        
        function displayResults(data) {
            // Display threat badge
            const badgeDiv = document.getElementById('threatBadge');
            if (data.is_threat) {
                let badgeClass = 'threat-badge badge-critical';
                let badgeText = '⚠️ THREAT DETECTED';
                if (data.threat_type === 'TYPOSQUATTING') {
                    badgeClass = 'threat-badge badge-high';
                    badgeText = '⚠️ TYPOSQUATTING DETECTED';
                } else if (data.threat_type === 'PHISHING URL') {
                    badgeClass = 'threat-badge badge-high';
                    badgeText = '⚠️ PHISHING URL DETECTED';
                }
                badgeDiv.innerHTML = `<span class="${badgeClass}">${badgeText}</span>`;
            } else {
                badgeDiv.innerHTML = '<span class="threat-badge badge-safe">✅ NO THREAT DETECTED</span>';
            }
            
            document.getElementById('targetDisplay').innerHTML = `Target: <strong>${escapeHtml(data.target)}</strong>`;
            
            const findingsList = document.getElementById('findingsList');
            findingsList.innerHTML = '';
            data.findings.forEach(finding => {
                const li = document.createElement('li');
                if (finding.includes('⚠️') || finding.includes('CRITICAL')) {
                    li.style.borderLeftColor = '#ef4444';
                } else if (finding.includes('✅') || finding.includes('legitimate')) {
                    li.style.borderLeftColor = '#22c55e';
                } else if (finding.includes('📡')) {
                    li.style.borderLeftColor = '#8b5cf6';
                } else {
                    li.style.borderLeftColor = '#3b82f6';
                }
                li.textContent = finding;
                findingsList.appendChild(li);
            });
            
            document.getElementById('recText').innerHTML = data.recommendation;
        }
        
        function escapeHtml(text) {
            const div = document.createElement('div');
            div.textContent = text;
            return div.innerHTML;
        }
        
        document.getElementById('targetInput').addEventListener('keypress', function(e) {
            if (e.key === 'Enter') analyze();
        });
    </script>
</body>
</html>
'''

@app.route('/')
def index():
    return render_template_string(HTML_TEMPLATE)

@app.route('/analyze', methods=['POST'])
def analyze():
    data = request.get_json()
    target = data.get('target', '')
    
    if not target:
        return jsonify({'error': 'No target provided'}), 400
    
    result = analyzer.analyze(target)
    return jsonify(result)

if __name__ == '__main__':
    print("\n" + "="*60)
    print("🛡️ ThreatIntelBot - Threat Intelligence Platform")
    print("="*60)
    print("\n🌐 Open in browser: http://localhost:5000")
    print("\n✅ No scoring system - Only accurate threat detection")
    print("="*60)
    
    app.run(debug=True, host='0.0.0.0', port=5000)
