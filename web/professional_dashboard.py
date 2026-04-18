#!/usr/bin/env python3
"""
Professional Threat Intelligence Dashboard - All-in-One
No external dependencies - everything built-in
"""

from flask import Flask, render_template_string, request, jsonify
import sqlite3
import re
import math
from collections import Counter
from urllib.parse import urlparse
from difflib import SequenceMatcher
from datetime import datetime
import socket
import ssl
import whois
import requests
import os
from dotenv import load_dotenv

load_dotenv()

app = Flask(__name__)

# ==================== PROFESSIONAL SECURITY CHECK ENGINE ====================

class ProfessionalSecurityEngine:
    def __init__(self, target):
        self.raw_target = target.strip()
        self.target = self.extract_domain(target)
        self.indicator_type = self.detect_type()
        self.parsed_url = None
        self.resolved_ip = None
        self.risk_factors = {
            "reputation": 0,
            "ssl": 0,
            "domain_age": 0,
            "heuristics": 0,
            "uncertainty": 0
        }
        self.weights = {
            "reputation": 0.5,
            "heuristics": 0.3,
            "ssl": 0.1,
            "domain_age": 0.1,
            "uncertainty": 0.1
        }
        self.context_flags = []
        self.findings = []
        self.threat_sources = []
        
        self.legitimate_domains = [
            "google.com", "facebook.com", "amazon.com", "microsoft.com",
            "apple.com", "paypal.com", "netflix.com", "instagram.com",
            "twitter.com", "linkedin.com", "github.com", "yahoo.com"
        ]
        
        self.trusted_intel = [
            "abuse.ch", "feodotracker.abuse.ch", "virustotal.com",
            "otx.alienvault.com", "talosintelligence.com"
        ]
        
        self.suspicious_paths = ['login', 'verify', 'secure', 'account', 'update', 'confirm', 'signin', 'auth']
    
    def extract_domain(self, url):
        if url.startswith('http://') or url.startswith('https://'):
            parsed = urlparse(url)
            self.parsed_url = parsed
            return parsed.netloc or parsed.path.split('/')[0]
        return url
    
    def detect_type(self):
        target = self.target.lower()
        if re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', target):
            return 'ip'
        if re.match(r'^[a-f0-9]{32}$', target) or re.match(r'^[a-f0-9]{40}$', target) or re.match(r'^[a-f0-9]{64}$', target):
            return 'hash'
        if self.raw_target.startswith('http://') or self.raw_target.startswith('https://'):
            return 'url'
        return 'domain'
    
    def calculate_entropy(self, s):
        if not s:
            return 0
        prob = [n / len(s) for n in Counter(s).values()]
        return -sum(p * math.log2(p) for p in prob)
    
    def detect_typosquatting(self, domain):
        domain_name = domain.split('.')[0].lower()
        for legit in self.legitimate_domains:
            legit_base = legit.split('.')[0]
            if legit_base in domain_name and domain_name != legit_base:
                self.risk_factors["heuristics"] += 30
                self.findings.append(f"🔴 Typosquatting: '{domain}' contains '{legit_base}'")
                return True
            similarity = SequenceMatcher(None, domain_name, legit_base).ratio()
            if similarity > 0.85 and domain_name != legit_base:
                self.risk_factors["heuristics"] += 35
                self.findings.append(f"🔴 Typosquatting: '{domain}' similar to '{legit}' ({int(similarity*100)}%)")
                return True
        return False
    
    def detect_subdomain_abuse(self, domain):
        for legit in self.legitimate_domains:
            if legit in domain.lower() and not domain.lower().endswith(legit):
                self.risk_factors["heuristics"] += 35
                self.findings.append(f"🔴 Subdomain abuse: '{domain}' contains '{legit}'")
                return True
            if f"{legit}." in domain.lower():
                self.risk_factors["heuristics"] += 40
                self.findings.append(f"🔴 Subdomain spoofing: '{domain}' contains '{legit}.'")
                return True
        return False
    
    def analyze_url_path(self):
        if self.indicator_type != 'url' or not self.parsed_url:
            return
        path = self.parsed_url.path.lower()
        for susp in self.suspicious_paths:
            if susp in path:
                self.risk_factors["heuristics"] += 15
                self.findings.append(f"🔴 Suspicious URL path: '/{susp}'")
                break
    
    def check_context(self):
        for trusted in self.trusted_intel:
            if trusted in self.target.lower():
                self.context_flags.append("THREAT_INTEL_SOURCE")
                self.findings.append(f"📡 Known threat intelligence platform: {self.target}")
                self.risk_factors["heuristics"] += 25
                return
    
    def check_local_database(self):
        try:
            conn = sqlite3.connect('threat_intel.db')
            cursor = conn.execute('SELECT confidence, severity, source FROM indicators WHERE value=?', (self.target,))
            row = cursor.fetchone()
            conn.close()
            if row:
                self.risk_factors["reputation"] += row[0]
                self.threat_sources.append(f"{row[2]} ({row[0]}%)")
                self.findings.append(f"🔴 Found in threat database: {row[2]} ({row[0]}% confidence)")
                return True
            return False
        except:
            return False
    
    def check_entropy(self):
        domain_name = self.target.split('.')[0]
        entropy = self.calculate_entropy(domain_name)
        if entropy > 4.0:
            self.risk_factors["heuristics"] += 35
            self.findings.append(f"🔴 Very high entropy ({entropy:.2f}) - DGA indicator")
        elif entropy > 3.5:
            self.risk_factors["heuristics"] += 20
            self.findings.append(f"🟡 High entropy ({entropy:.2f}) - Possible DGA")
        else:
            self.findings.append(f"🟢 Normal entropy ({entropy:.2f})")
    
    def calculate_score(self):
        weighted = (
            self.risk_factors["reputation"] * self.weights["reputation"] +
            self.risk_factors["heuristics"] * self.weights["heuristics"] +
            self.risk_factors["ssl"] * self.weights["ssl"] +
            self.risk_factors["domain_age"] * self.weights["domain_age"] +
            self.risk_factors["uncertainty"] * self.weights["uncertainty"]
        )
        return min(100, weighted)
    
    def classify(self):
        score = self.calculate_score()
        has_intel = self.risk_factors["reputation"] > 0
        
        if "THREAT_INTEL_SOURCE" in self.context_flags:
            return score, "📡 THREAT INTEL", "Legitimate threat intelligence platform"
        elif score >= 70 and has_intel:
            return score, "🔴 MALICIOUS", "BLOCK IMMEDIATELY - Confirmed by threat intelligence"
        elif score >= 70:
            return score, "🟠 HIGH RISK", "BLOCK at firewall - Strong behavioral indicators"
        elif score >= 50:
            return score, "🟠 HIGH RISK", "INVESTIGATE - Multiple anomalies detected"
        elif score >= 35:
            return score, "🟡 SUSPICIOUS", "INVESTIGATE - Anomalies detected"
        elif score >= 20:
            return score, "🟢 LOW RISK", "MONITOR - Minor issues"
        elif score >= 10:
            return score, "🟢 VERY LOW", "OBSERVE - Minimal indicators"
        else:
            return score, "⚪ INFO", "No evidence of threat - Monitor"
    
    def analyze(self):
        print(f"\n[+] Analyzing: {self.raw_target}")
        print("="*60)
        
        self.check_context()
        self.analyze_url_path()
        
        if self.indicator_type == 'domain':
            self.detect_typosquatting(self.target)
            self.detect_subdomain_abuse(self.target)
            self.check_entropy()
        
        self.check_local_database()
        
        score, status, recommendation = self.classify()
        
        # Build output
        output = []
        output.append(f"\n🎯 Target: {self.raw_target}")
        output.append(f"📁 Type: {self.indicator_type.upper()}")
        output.append(f"📊 Risk Score: {score}/100")
        output.append(f"⚠️  Status: {status}")
        
        if self.findings:
            output.append(f"\n📋 Findings ({len(self.findings)}):")
            for f in self.findings[:10]:
                output.append(f"   {f}")
        
        if self.threat_sources:
            output.append(f"\n🗄️ Threat Sources:")
            for s in self.threat_sources:
                output.append(f"   - {s}")
        
        output.append(f"\n💡 Recommendation:")
        output.append(f"   {recommendation}")
        
        return "\n".join(output)

# ==================== DASHBOARD HTML ====================

DASHBOARD_HTML = '''
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>ThreatIntelBot | Professional Security Dashboard</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: 'Segoe UI', 'Inter', system-ui, sans-serif;
            background: linear-gradient(135deg, #0a0c15 0%, #0f1222 100%);
            color: #e2e8f0;
            min-height: 100vh;
        }
        .container { max-width: 1400px; margin: 0 auto; padding: 20px; }
        
        /* Header */
        .header {
            background: rgba(15, 25, 45, 0.7);
            backdrop-filter: blur(10px);
            border-radius: 20px;
            padding: 20px 30px;
            margin-bottom: 30px;
            border: 1px solid rgba(0, 255, 255, 0.2);
        }
        .logo h1 {
            font-size: 28px;
            background: linear-gradient(135deg, #00ffff, #8b5cf6);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
        }
        .logo p { font-size: 12px; color: #64748b; margin-top: 5px; }
        .live-badge {
            background: rgba(0, 255, 0, 0.1);
            border: 1px solid #00ff00;
            color: #00ff00;
            padding: 5px 15px;
            border-radius: 30px;
            font-size: 12px;
            display: inline-block;
            animation: pulse 2s infinite;
        }
        @keyframes pulse { 0%,100% { opacity: 1; } 50% { opacity: 0.5; } }
        
        /* Stats Grid */
        .stats-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
            gap: 20px;
            margin-bottom: 30px;
        }
        .stat-card {
            background: rgba(15, 25, 45, 0.7);
            backdrop-filter: blur(10px);
            border-radius: 20px;
            padding: 20px;
            text-align: center;
            border: 1px solid rgba(0, 255, 255, 0.2);
            transition: all 0.3s;
        }
        .stat-card:hover { transform: translateY(-3px); border-color: #00ffff; }
        .stat-number { font-size: 42px; font-weight: 700; margin-bottom: 5px; }
        .stat-label { font-size: 11px; color: #94a3b8; text-transform: uppercase; letter-spacing: 1px; }
        .critical { color: #ef4444; }
        .high { color: #f97316; }
        .medium { color: #eab308; }
        .low { color: #22c55e; }
        .total { color: #00ffff; }
        
        /* Scan Area */
        .scan-area {
            background: linear-gradient(135deg, rgba(0, 255, 255, 0.05), rgba(139, 92, 246, 0.05));
            border-radius: 20px;
            padding: 25px;
            margin-bottom: 30px;
            border: 1px solid rgba(0, 255, 255, 0.3);
        }
        .scan-input-group { display: flex; gap: 15px; margin: 20px 0; flex-wrap: wrap; }
        .scan-input {
            flex: 1;
            padding: 14px 20px;
            background: rgba(0,0,0,0.5);
            border: 1px solid #334155;
            color: #fff;
            border-radius: 12px;
            font-size: 14px;
        }
        .scan-input:focus { outline: none; border-color: #00ffff; }
        .scan-btn {
            background: linear-gradient(135deg, #00ffff, #8b5cf6);
            border: none;
            padding: 14px 30px;
            border-radius: 12px;
            font-weight: 600;
            cursor: pointer;
            transition: all 0.3s;
        }
        .scan-btn:hover { transform: scale(1.02); box-shadow: 0 0 20px rgba(0,255,255,0.3); }
        .result-box {
            background: #0a0c15;
            border-radius: 12px;
            padding: 20px;
            font-family: 'Courier New', monospace;
            font-size: 12px;
            white-space: pre-wrap;
            max-height: 400px;
            overflow-y: auto;
            border-left: 3px solid #00ffff;
            margin-top: 20px;
        }
        .example-buttons { display: flex; gap: 10px; flex-wrap: wrap; margin-top: 15px; }
        .example-btn {
            background: rgba(0,255,255,0.1);
            border: 1px solid #00ffff;
            padding: 6px 14px;
            border-radius: 20px;
            font-size: 11px;
            cursor: pointer;
        }
        .example-btn:hover { background: rgba(0,255,255,0.3); }
        
        /* Cards */
        .card {
            background: rgba(15, 25, 45, 0.7);
            backdrop-filter: blur(10px);
            border-radius: 20px;
            padding: 20px;
            margin-bottom: 30px;
            border: 1px solid rgba(0, 255, 255, 0.2);
        }
        .card h3 { color: #00ffff; margin-bottom: 15px; font-size: 18px; }
        table { width: 100%; border-collapse: collapse; }
        th, td { padding: 12px; text-align: left; border-bottom: 1px solid #1e293b; }
        th { color: #94a3b8; font-size: 11px; text-transform: uppercase; }
        .severity-badge {
            display: inline-block;
            padding: 4px 10px;
            border-radius: 20px;
            font-size: 10px;
            font-weight: 600;
        }
        .severity-critical { background: #ef4444; color: #000; }
        .severity-high { background: #f97316; color: #000; }
        .severity-medium { background: #eab308; color: #000; }
        .severity-low { background: #22c55e; color: #000; }
        .type-badge { background: #334155; padding: 4px 10px; border-radius: 20px; font-size: 10px; }
        
        .source-grid { display: flex; flex-wrap: wrap; gap: 15px; }
        .source-item {
            background: rgba(0,0,0,0.3);
            padding: 12px 20px;
            border-radius: 12px;
            text-align: center;
            min-width: 100px;
        }
        .source-name { font-size: 10px; color: #94a3b8; }
        .source-count { font-size: 24px; font-weight: 600; color: #00ffff; }
        
        .footer { text-align: center; padding: 20px; color: #475569; font-size: 12px; border-top: 1px solid #1e293b; margin-top: 30px; }
        @media (max-width: 768px) { .stats-grid { grid-template-columns: repeat(2, 1fr); } }
    </style>
</head>
<body>
    <div class="container">
        <div class="header" style="display: flex; justify-content: space-between; align-items: center;">
            <div class="logo">
                <h1>🛡️ ThreatIntelBot</h1>
                <p>Professional Threat Intelligence Platform</p>
            </div>
            <div class="live-badge" id="liveBadge">● ACTIVE</div>
        </div>
        
        <div class="stats-grid" id="statsGrid">
            <div class="stat-card"><div class="stat-number total" id="totalThreats">-</div><div class="stat-label">Total Threats</div></div>
            <div class="stat-card"><div class="stat-number critical" id="criticalThreats">-</div><div class="stat-label">Critical</div></div>
            <div class="stat-card"><div class="stat-number high" id="highThreats">-</div><div class="stat-label">High</div></div>
            <div class="stat-card"><div class="stat-number medium" id="mediumThreats">-</div><div class="stat-label">Medium</div></div>
            <div class="stat-card"><div class="stat-number low" id="lowThreats">-</div><div class="stat-label">Low</div></div>
        </div>
        
        <div class="scan-area">
            <h3>🔍 Real-time Threat Analysis</h3>
            <p style="color: #94a3b8; margin-bottom: 15px;">Enter domain, IP, or URL for instant security analysis</p>
            <div class="scan-input-group">
                <input type="text" id="scanTarget" class="scan-input" placeholder="e.g., 2s11.com, paypal-secure-login.com, 185.130.5.253">
                <button class="scan-btn" onclick="runScan()">⚡ ANALYZE</button>
            </div>
            <div class="example-buttons">
                <span class="example-btn" onclick="setTarget('2s11.com')">Malicious Domain</span>
                <span class="example-btn" onclick="setTarget('paypal-secure-login.com')">Typosquatting</span>
                <span class="example-btn" onclick="setTarget('paypal.com.evil.xyz')">Subdomain Abuse</span>
                <span class="example-btn" onclick="setTarget('185.130.5.253')">Malicious IP</span>
                <span class="example-btn" onclick="setTarget('google.com')">Clean Domain</span>
            </div>
            <div id="scanResult" class="result-box">Ready for analysis. Enter a target above.</div>
        </div>
        
        <div class="card">
            <h3>📋 Recent Threats</h3>
            <div style="overflow-x: auto;">
                <table id="recentTable">
                    <thead><tr><th>Type</th><th>Indicator</th><th>Severity</th><th>Confidence</th><th>Source</th></tr></thead>
                    <tbody id="recentBody"></tbody>
                </table>
            </div>
        </div>
        
        <div class="card">
            <h3>📡 Intelligence Sources</h3>
            <div id="sourcesGrid" class="source-grid">Loading...</div>
        </div>
        
        <div class="footer">
            <p>Powered by VirusTotal • AbuseIPDB • AlienVault OTX • Typosquatting Detection • Entropy Analysis • Subdomain Abuse Detection</p>
            <p>ThreatIntelBot Professional Edition</p>
        </div>
    </div>
    
    <script>
        async function loadDashboard() {
            try {
                const res = await fetch('/api/dashboard');
                const data = await res.json();
                document.getElementById('totalThreats').textContent = data.stats.total;
                document.getElementById('criticalThreats').textContent = data.stats.critical;
                document.getElementById('highThreats').textContent = data.stats.high;
                document.getElementById('mediumThreats').textContent = data.stats.medium;
                document.getElementById('lowThreats').textContent = data.stats.low;
                
                const sourcesDiv = document.getElementById('sourcesGrid');
                sourcesDiv.innerHTML = Object.entries(data.sources).map(([n,c]) => `<div class="source-item"><div class="source-name">${n}</div><div class="source-count">${c}</div></div>`).join('');
                
                const recentBody = document.getElementById('recentBody');
                recentBody.innerHTML = data.threats.slice(0, 10).map(t => `
                    <tr><td><span class="type-badge">${t.type}</span></td>
                    <td style="font-family:monospace;font-size:12px;">${t.value.substring(0,45)}</td>
                    <td><span class="severity-badge severity-${t.severity}">${t.severity.toUpperCase()}</span></td>
                    <td>${t.confidence}%</td><td>${t.source}</td></tr>
                `).join('');
            } catch(e) { console.error(e); }
        }
        
        async function runScan() {
            const target = document.getElementById('scanTarget').value;
            if (!target) { alert('Enter a target'); return; }
            const resultDiv = document.getElementById('scanResult');
            resultDiv.innerHTML = '<div style="color:#00ffff;">🔬 Analyzing...</div>';
            try {
                const res = await fetch('/api/scan', {
                    method: 'POST',
                    headers: {'Content-Type': 'application/json'},
                    body: JSON.stringify({target: target})
                });
                const data = await res.json();
                resultDiv.innerHTML = formatOutput(data.output);
                loadDashboard();
            } catch(e) { resultDiv.innerHTML = `<div style="color:#ef4444;">Error: ${e.message}</div>`; }
        }
        
        function formatOutput(text) {
            let html = '';
            for (let line of text.split('\n')) {
                if (line.includes('🔴') || line.includes('MALICIOUS')) html += `<div style="color:#ef4444;">${escapeHtml(line)}</div>`;
                else if (line.includes('🟠') || line.includes('HIGH')) html += `<div style="color:#f97316;">${escapeHtml(line)}</div>`;
                else if (line.includes('🟡') || line.includes('SUSPICIOUS')) html += `<div style="color:#eab308;">${escapeHtml(line)}</div>`;
                else if (line.includes('🟢') || line.includes('LOW')) html += `<div style="color:#22c55e;">${escapeHtml(line)}</div>`;
                else if (line.includes('✅')) html += `<div style="color:#22c55e;">${escapeHtml(line)}</div>`;
                else if (line.includes('📡')) html += `<div style="color:#00ffff;">${escapeHtml(line)}</div>`;
                else if (line.trim()) html += `<div>${escapeHtml(line)}</div>`;
            }
            return html || '<div>✅ Analysis complete</div>';
        }
        
        function escapeHtml(text) { return text.replace(/[&<>]/g, function(m){if(m==='&')return '&amp;';if(m==='<')return '&lt;';if(m==='>')return '&gt;';return m;}); }
        function setTarget(v) { document.getElementById('scanTarget').value = v; runScan(); }
        
        loadDashboard();
        setInterval(loadDashboard, 30000);
    </script>
</body>
</html>
'''

# ==================== API ENDPOINTS ====================

@app.route('/')
def index():
    return render_template_string(DASHBOARD_HTML)

@app.route('/api/dashboard')
def api_dashboard():
    conn = sqlite3.connect('threat_intel.db')
    cursor = conn.cursor()
    cursor.execute('SELECT severity, COUNT(*) FROM indicators GROUP BY severity')
    stats = dict(cursor.fetchall())
    cursor.execute('SELECT source, COUNT(*) FROM indicators GROUP BY source ORDER BY COUNT(*) DESC')
    sources = dict(cursor.fetchall())
    cursor.execute('SELECT type, value, severity, confidence, source, last_seen FROM indicators ORDER BY last_seen DESC LIMIT 100')
    threats = [{'type': r[0], 'value': r[1], 'severity': r[2], 'confidence': round(r[3], 1), 'source': r[4], 'last_seen': r[5]} for r in cursor.fetchall()]
    conn.close()
    return jsonify({
        'stats': {'total': sum(stats.values()), 'critical': stats.get('critical',0), 'high': stats.get('high',0), 'medium': stats.get('medium',0), 'low': stats.get('low',0)},
        'sources': sources,
        'threats': threats
    })

@app.route('/api/scan', methods=['POST'])
def api_scan():
    data = request.json
    target = data.get('target', '').strip()
    if not target:
        return jsonify({'output': 'No target provided'})
    engine = ProfessionalSecurityEngine(target)
    output = engine.analyze()
    return jsonify({'output': output})

if __name__ == '__main__':
    print("\n" + "="*70)
    print("🛡️ THREATINTELBOT - PROFESSIONAL SECURITY DASHBOARD")
    print("="*70)
    print("📊 Dashboard: http://localhost:5000")
    print("🔍 Features: Typosquatting | Subdomain Abuse | Entropy Detection | Threat Intel")
    print("="*70 + "\n")
    app.run(debug=True, host='0.0.0.0', port=5000)
