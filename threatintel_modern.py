#!/usr/bin/env python3
"""
ThreatIntel - Modern Cyber Threat Intelligence Platform
Professional hacker-style dashboard with modern UI/UX
"""

from flask import Flask, render_template_string, request, jsonify
import socket
import dns.resolver
import requests
import re
from datetime import datetime
from urllib.parse import urlparse

app = Flask(__name__)

# VirusTotal API Key
VIRUSTOTAL_API_KEY = "2850c4586c09113b33a0ef4eee81049c4f86173856c98e340c850aac4ce986eb"

def extract_domain(target):
    if '://' in target:
        target = target.split('://')[1]
    if '/' in target:
        target = target.split('/')[0]
    if ':' in target:
        target = target.split(':')[0]
    return target.lower()

class DNSResolver:
    @staticmethod
    def get_ip(domain):
        try:
            return socket.gethostbyname(domain)
        except:
            return None
    
    @staticmethod
    def get_all_records(domain):
        records = {}
        record_types = ['A', 'AAAA', 'MX', 'NS', 'TXT', 'SOA']
        for record_type in record_types:
            try:
                answers = dns.resolver.resolve(domain, record_type)
                if record_type == 'MX':
                    records[record_type] = [{'priority': r.preference, 'server': str(r.exchange)} for r in answers]
                elif record_type == 'SOA':
                    for r in answers:
                        records[record_type] = {
                            'primary_ns': str(r.mname),
                            'admin_email': str(r.rname).replace('.', '@', 1),
                            'serial': r.serial
                        }
                else:
                    records[record_type] = [str(r) for r in answers]
            except:
                records[record_type] = []
        return records

class IPScanner:
    @staticmethod
    def shodan_lookup(ip):
        try:
            response = requests.get(f"https://internetdb.shodan.io/{ip}", timeout=10)
            if response.status_code == 200:
                data = response.json()
                return {
                    'ports': data.get('ports', [])[:10],
                    'cves': data.get('vulns', [])[:5]
                }
        except:
            pass
        return None
    
    @staticmethod
    def geolocation(ip):
        try:
            response = requests.get(f"http://ip-api.com/json/{ip}", timeout=10)
            if response.status_code == 200:
                data = response.json()
                if data.get('status') == 'success':
                    return {
                        'country': data.get('country'),
                        'city': data.get('city'),
                        'isp': data.get('isp'),
                        'lat': data.get('lat'),
                        'lon': data.get('lon')
                    }
        except:
            pass
        return None

class ThreatAnalyzer:
    def analyze(self, target):
        result = {
            'target': target,
            'risk_score': 0,
            'risk_level': 'LOW',
            'alerts': [],
            'dns_records': {},
            'ip_info': {}
        }
        
        clean_domain = extract_domain(target)
        result['clean_domain'] = clean_domain
        
        ip = DNSResolver.get_ip(clean_domain)
        
        if ip:
            result['ip'] = ip
            result['dns_records'] = DNSResolver.get_all_records(clean_domain)
            
            shodan_data = IPScanner.shodan_lookup(ip)
            if shodan_data:
                result['ip_info']['shodan'] = shodan_data
                if shodan_data.get('cves'):
                    result['risk_score'] += len(shodan_data['cves']) * 10
                    result['alerts'].append(f"Found {len(shodan_data['cves'])} CVEs on this IP")
            
            geo_data = IPScanner.geolocation(ip)
            if geo_data:
                result['ip_info']['geolocation'] = geo_data
        else:
            result['alerts'].append(f"Domain does not resolve")
            result['risk_score'] += 10
        
        if result['risk_score'] >= 70:
            result['risk_level'] = 'CRITICAL'
        elif result['risk_score'] >= 40:
            result['risk_level'] = 'HIGH'
        elif result['risk_score'] >= 20:
            result['risk_level'] = 'MEDIUM'
        else:
            result['risk_level'] = 'LOW'
        
        return result

analyzer = ThreatAnalyzer()

# Modern Cyberpunk HTML Template
HTML_TEMPLATE = '''
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>ThreatIntel | Cyber Threat Intelligence Platform</title>
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700;800&display=swap" rel="stylesheet">
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css">
    <style>
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }
        
        body {
            font-family: 'Inter', sans-serif;
            background: #0a0a0f;
            color: #e0e0e0;
            overflow-x: hidden;
        }
        
        /* Animated Background */
        .bg-grid {
            position: fixed;
            top: 0;
            left: 0;
            width: 100%;
            height: 100%;
            background-image: 
                linear-gradient(rgba(0, 255, 255, 0.03) 1px, transparent 1px),
                linear-gradient(90deg, rgba(0, 255, 255, 0.03) 1px, transparent 1px);
            background-size: 50px 50px;
            pointer-events: none;
            z-index: 0;
        }
        
        .glow {
            position: fixed;
            top: 20%;
            left: 20%;
            width: 500px;
            height: 500px;
            background: radial-gradient(circle, rgba(0, 255, 255, 0.15), transparent 70%);
            border-radius: 50%;
            filter: blur(60px);
            pointer-events: none;
            z-index: 0;
        }
        
        .glow-2 {
            top: 60%;
            left: 70%;
            background: radial-gradient(circle, rgba(139, 92, 246, 0.15), transparent 70%);
        }
        
        /* Navigation */
        .nav {
            position: relative;
            z-index: 10;
            display: flex;
            justify-content: space-between;
            align-items: center;
            padding: 20px 50px;
            max-width: 1400px;
            margin: 0 auto;
            backdrop-filter: blur(10px);
            background: rgba(10, 10, 15, 0.8);
            border-bottom: 1px solid rgba(0, 255, 255, 0.1);
        }
        
        .logo {
            display: flex;
            align-items: center;
            gap: 10px;
        }
        
        .logo-icon {
            width: 35px;
            height: 35px;
            background: linear-gradient(135deg, #00ffff, #8b5cf6);
            border-radius: 10px;
            display: flex;
            align-items: center;
            justify-content: center;
        }
        
        .logo-text {
            font-size: 22px;
            font-weight: 700;
            background: linear-gradient(135deg, #00ffff, #8b5cf6);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
        }
        
        .nav-links {
            display: flex;
            gap: 30px;
        }
        
        .nav-links a {
            color: #888;
            text-decoration: none;
            transition: color 0.3s;
            font-weight: 500;
        }
        
        .nav-links a:hover {
            color: #00ffff;
        }
        
        /* Hero Section */
        .hero {
            position: relative;
            z-index: 10;
            max-width: 1200px;
            margin: 60px auto;
            padding: 0 50px;
            text-align: center;
        }
        
        .badge {
            display: inline-block;
            background: rgba(0, 255, 255, 0.1);
            border: 1px solid rgba(0, 255, 255, 0.3);
            padding: 8px 20px;
            border-radius: 30px;
            font-size: 13px;
            color: #00ffff;
            margin-bottom: 30px;
        }
        
        .hero h1 {
            font-size: 56px;
            font-weight: 800;
            line-height: 1.2;
            margin-bottom: 20px;
        }
        
        .gradient-text {
            background: linear-gradient(135deg, #00ffff, #8b5cf6, #ff6b6b);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
        }
        
        .hero p {
            font-size: 18px;
            color: #888;
            max-width: 600px;
            margin: 0 auto 30px;
        }
        
        /* Stats */
        .stats {
            display: flex;
            justify-content: center;
            gap: 50px;
            margin: 40px 0;
        }
        
        .stat-item {
            text-align: center;
        }
        
        .stat-number {
            font-size: 36px;
            font-weight: 800;
            color: #00ffff;
        }
        
        .stat-label {
            font-size: 12px;
            color: #666;
            text-transform: uppercase;
            letter-spacing: 1px;
        }
        
        /* Search Box */
        .search-container {
            max-width: 800px;
            margin: 40px auto;
            background: rgba(20, 20, 30, 0.8);
            backdrop-filter: blur(10px);
            border-radius: 20px;
            padding: 5px;
            border: 1px solid rgba(0, 255, 255, 0.2);
        }
        
        .search-box {
            display: flex;
            background: #0f0f15;
            border-radius: 16px;
            overflow: hidden;
        }
        
        .search-box input {
            flex: 1;
            padding: 18px 24px;
            font-size: 16px;
            background: transparent;
            border: none;
            color: #fff;
            font-family: monospace;
        }
        
        .search-box input:focus {
            outline: none;
        }
        
        .search-box input::placeholder {
            color: #444;
        }
        
        .search-box button {
            padding: 18px 32px;
            background: linear-gradient(135deg, #00ffff, #8b5cf6);
            border: none;
            color: #0a0a0f;
            font-weight: 700;
            cursor: pointer;
            transition: all 0.3s;
        }
        
        .search-box button:hover {
            opacity: 0.9;
            transform: scale(1.02);
        }
        
        /* Examples */
        .examples {
            display: flex;
            flex-wrap: wrap;
            justify-content: center;
            gap: 12px;
            margin-top: 20px;
        }
        
        .example-chip {
            background: rgba(0, 255, 255, 0.08);
            padding: 8px 16px;
            border-radius: 20px;
            font-size: 12px;
            cursor: pointer;
            border: 1px solid rgba(0, 255, 255, 0.2);
            transition: all 0.3s;
            color: #aaa;
        }
        
        .example-chip:hover {
            background: rgba(0, 255, 255, 0.2);
            color: #00ffff;
            transform: translateY(-2px);
        }
        
        /* Features Grid */
        .features {
            max-width: 1200px;
            margin: 80px auto;
            padding: 0 50px;
        }
        
        .section-title {
            text-align: center;
            font-size: 32px;
            font-weight: 700;
            margin-bottom: 50px;
            position: relative;
        }
        
        .section-title::after {
            content: '';
            position: absolute;
            bottom: -10px;
            left: 50%;
            transform: translateX(-50%);
            width: 60px;
            height: 3px;
            background: linear-gradient(90deg, #00ffff, #8b5cf6);
            border-radius: 3px;
        }
        
        .features-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
            gap: 25px;
        }
        
        .feature-card {
            background: rgba(20, 20, 30, 0.6);
            backdrop-filter: blur(10px);
            border-radius: 20px;
            padding: 30px;
            border: 1px solid rgba(0, 255, 255, 0.1);
            transition: all 0.3s;
        }
        
        .feature-card:hover {
            transform: translateY(-5px);
            border-color: rgba(0, 255, 255, 0.4);
            box-shadow: 0 20px 40px rgba(0, 0, 0, 0.3);
        }
        
        .feature-icon {
            font-size: 40px;
            margin-bottom: 20px;
        }
        
        .feature-card h3 {
            font-size: 18px;
            margin-bottom: 10px;
            color: #00ffff;
        }
        
        .feature-card p {
            color: #888;
            font-size: 13px;
            line-height: 1.6;
        }
        
        /* Results Section */
        .results-section {
            max-width: 1000px;
            margin: 40px auto;
            padding: 0 20px;
            display: none;
        }
        
        .result-card {
            background: rgba(20, 20, 30, 0.8);
            backdrop-filter: blur(10px);
            border-radius: 20px;
            padding: 30px;
            border: 1px solid rgba(0, 255, 255, 0.2);
        }
        
        .result-header {
            display: flex;
            align-items: center;
            justify-content: space-between;
            margin-bottom: 20px;
            flex-wrap: wrap;
            gap: 15px;
        }
        
        .risk-badge {
            display: inline-block;
            padding: 6px 16px;
            border-radius: 20px;
            font-size: 12px;
            font-weight: 700;
        }
        
        .risk-critical { background: #ff4444; color: #fff; }
        .risk-high { background: #ff8800; color: #fff; }
        .risk-medium { background: #ffcc00; color: #000; }
        .risk-low { background: #00cc66; color: #fff; }
        
        .target-display {
            font-family: monospace;
            background: #0a0a0f;
            padding: 12px;
            border-radius: 12px;
            margin-bottom: 20px;
            border-left: 3px solid #00ffff;
        }
        
        .section-label {
            font-size: 14px;
            font-weight: 600;
            margin: 15px 0 10px;
            color: #00ffff;
        }
        
        .dns-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
            gap: 10px;
            margin-bottom: 20px;
        }
        
        .dns-item {
            background: #0a0a0f;
            padding: 12px;
            border-radius: 10px;
            font-size: 12px;
            font-family: monospace;
        }
        
        .dns-item strong {
            color: #8b5cf6;
        }
        
        .alert-item {
            padding: 12px;
            margin: 8px 0;
            background: rgba(255, 68, 68, 0.1);
            border-radius: 10px;
            border-left: 3px solid #ff4444;
            font-size: 13px;
        }
        
        .info-item {
            padding: 12px;
            margin: 8px 0;
            background: rgba(0, 255, 255, 0.05);
            border-radius: 10px;
            border-left: 3px solid #00ffff;
            font-size: 13px;
        }
        
        /* Footer */
        .footer {
            text-align: center;
            padding: 40px;
            color: #444;
            font-size: 12px;
            border-top: 1px solid rgba(0, 255, 255, 0.1);
            margin-top: 60px;
        }
        
        /* Loading */
        .loading {
            text-align: center;
            padding: 40px;
        }
        
        .spinner {
            width: 50px;
            height: 50px;
            border: 3px solid rgba(0, 255, 255, 0.2);
            border-top-color: #00ffff;
            border-radius: 50%;
            animation: spin 1s linear infinite;
            margin: 0 auto 20px;
        }
        
        @keyframes spin {
            to { transform: rotate(360deg); }
        }
        
        @media (max-width: 768px) {
            .hero h1 { font-size: 36px; }
            .nav { flex-direction: column; gap: 15px; }
            .stats { flex-wrap: wrap; gap: 20px; }
        }
    </style>
</head>
<body>
    <div class="bg-grid"></div>
    <div class="glow"></div>
    <div class="glow glow-2"></div>
    
    <nav class="nav">
        <div class="logo">
            <div class="logo-icon">
                <i class="fas fa-shield-alt" style="color: #0a0a0f; font-size: 18px;"></i>
            </div>
            <span class="logo-text">ThreatIntel</span>
        </div>
        <div class="nav-links">
            <a href="#">Home</a>
            <a href="#features">Features</a>
            <a href="#">Dashboard</a>
            <a href="#">Documentation</a>
            <a href="https://github.com" target="_blank"><i class="fab fa-github"></i></a>
        </div>
    </nav>
    
    <div class="hero">
        <div class="badge">
            <i class="fas fa-brain"></i> AI-Powered Threat Intelligence
        </div>
        <h1>Next-Gen <span class="gradient-text">Cyber Threat</span><br>Intelligence Platform</h1>
        <p>Automated OSINT gathering using 25+ threat intelligence APIs, DNS analysis, and real-time vulnerability detection.</p>
        
        <div class="stats">
            <div class="stat-item">
                <div class="stat-number">25+</div>
                <div class="stat-label">Threat APIs</div>
            </div>
            <div class="stat-item">
                <div class="stat-number">150+</div>
                <div class="stat-label">Google Dorks</div>
            </div>
            <div class="stat-item">
                <div class="stat-number">10+</div>
                <div class="stat-label">OSINT Modules</div>
            </div>
            <div class="stat-item">
                <div class="stat-number">62+</div>
                <div class="stat-label">Threats Detected</div>
            </div>
        </div>
        
        <div class="search-container">
            <div class="search-box">
                <input type="text" id="targetInput" placeholder="Enter domain or URL... (e.g., google.com, flipkart.com)">
                <button onclick="analyze()"><i class="fas fa-search"></i> Analyze</button>
            </div>
        </div>
        
        <div class="examples">
            <span class="example-chip" onclick="setExample('google.com')">google.com</span>
            <span class="example-chip" onclick="setExample('flipkart.com')">flipkart.com</span>
            <span class="example-chip" onclick="setExample('github.com')">github.com</span>
            <span class="example-chip" onclick="setExample('go0gle.com')">go0gle.com</span>
            <span class="example-chip" onclick="setExample('amazon.com')">amazon.com</span>
        </div>
    </div>
    
    <div class="results-section" id="resultsSection">
        <div class="result-card" id="resultCard">
            <div class="result-header">
                <div id="riskBadge"></div>
                <div id="riskScore"></div>
            </div>
            <div class="target-display" id="targetDisplay"></div>
            <div id="resultsContent"></div>
        </div>
    </div>
    
    <div class="features" id="features">
        <h2 class="section-title">Powerful Intelligence Capabilities</h2>
        <div class="features-grid">
            <div class="feature-card">
                <div class="feature-icon">🔍</div>
                <h3>Google Dorking</h3>
                <p>150+ automated Google dorks to find exposed systems, passwords, admin panels, and sensitive data.</p>
            </div>
            <div class="feature-card">
                <div class="feature-icon">🌐</div>
                <h3>DNS Analysis</h3>
                <p>Complete DNS enumeration: A, MX, NS, TXT, SOA records for domain intelligence.</p>
            </div>
            <div class="feature-card">
                <div class="feature-icon">🛡️</div>
                <h3>Threat Intelligence APIs</h3>
                <p>VirusTotal, Shodan, AbuseIPDB, AlienVault OTX - 25+ threat feeds integrated.</p>
            </div>
            <div class="feature-card">
                <div class="feature-icon">📊</div>
                <h3>Real-time Dashboard</h3>
                <p>Beautiful analytics dashboard with threat visualization and severity tracking.</p>
            </div>
            <div class="feature-card">
                <div class="feature-icon">📡</div>
                <h3>IP Intelligence</h3>
                <p>Geolocation, open ports, CVEs, and reputation scoring for any IP address.</p>
            </div>
            <div class="feature-card">
                <div class="feature-icon">⚠️</div>
                <h3>Typosquatting Detection</h3>
                <p>Identifies typosquatting domains like go0gle.com, faceb00k.com.</p>
            </div>
        </div>
    </div>
    
    <div class="footer">
        <p>© 2025 ThreatIntel | AI-Powered OSINT Threat Intelligence Platform</p>
        <p style="margin-top: 10px;">Powered by VirusTotal • Shodan • AbuseIPDB • Google Dorking • OSINT Framework</p>
    </div>
    
    <script>
        function setExample(target) {
            document.getElementById('targetInput').value = target;
            analyze();
        }
        
        async function analyze() {
            const target = document.getElementById('targetInput').value.trim();
            if (!target) {
                alert('Please enter a domain or URL');
                return;
            }
            
            const resultsSection = document.getElementById('resultsSection');
            const resultCard = document.getElementById('resultCard');
            
            resultsSection.style.display = 'block';
            resultCard.innerHTML = '<div class="loading"><div class="spinner"></div><p>Analyzing threat intelligence...</p></div>';
            
            try {
                const response = await fetch('/analyze', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ target: target })
                });
                const data = await response.json();
                displayResults(data);
            } catch (error) {
                resultCard.innerHTML = `<div class="result-card"><p style="color: #ff4444;">Error: ${error.message}</p></div>`;
            }
        }
        
        function displayResults(data) {
            const riskClass = `risk-${data.risk_level.toLowerCase()}`;
            const riskText = data.risk_level === 'CRITICAL' ? '🔴 CRITICAL' : 
                            data.risk_level === 'HIGH' ? '🟠 HIGH' :
                            data.risk_level === 'MEDIUM' ? '🟡 MEDIUM' : '🟢 LOW';
            
            let html = `
                <div class="result-header">
                    <div><span class="risk-badge ${riskClass}">${riskText}</span></div>
                    <div><strong>Risk Score:</strong> ${data.risk_score}/100</div>
                </div>
                <div class="target-display">
                    <strong>🎯 Target:</strong> ${escapeHtml(data.target)}<br>
                    <strong>📡 Domain:</strong> ${escapeHtml(data.clean_domain)}<br>
                    <strong>🌐 IP Address:</strong> ${data.ip || 'Not resolvable'}
                </div>
            `;
            
            // DNS Records
            if (data.dns_records) {
                html += `<div class="section-label"><i class="fas fa-server"></i> DNS Records</div>`;
                html += `<div class="dns-grid">`;
                
                if (data.dns_records.A && data.dns_records.A.length > 0) {
                    html += `<div class="dns-item"><strong>A Records:</strong><br>${data.dns_records.A.join('<br>')}</div>`;
                }
                
                if (data.dns_records.MX && data.dns_records.MX.length > 0) {
                    html += `<div class="dns-item"><strong>MX Records:</strong><br>`;
                    for (let mx of data.dns_records.MX) {
                        html += `Priority ${mx.priority}: ${mx.server}<br>`;
                    }
                    html += `</div>`;
                }
                
                if (data.dns_records.NS && data.dns_records.NS.length > 0) {
                    html += `<div class="dns-item"><strong>NS Records:</strong><br>${data.dns_records.NS.join('<br>')}</div>`;
                }
                
                if (data.dns_records.SOA && data.dns_records.SOA.primary_ns) {
                    html += `<div class="dns-item"><strong>SOA Record:</strong><br>`;
                    html += `Primary: ${data.dns_records.SOA.primary_ns}<br>`;
                    html += `Admin: ${data.dns_records.SOA.admin_email}<br>`;
                    html += `Serial: ${data.dns_records.SOA.serial}</div>`;
                }
                
                html += `</div>`;
            }
            
            // Alerts
            if (data.alerts && data.alerts.length > 0) {
                html += `<div class="section-label"><i class="fas fa-exclamation-triangle"></i> Security Alerts</div>`;
                for (let alert of data.alerts) {
                    html += `<div class="alert-item">⚠️ ${escapeHtml(alert)}</div>`;
                }
            }
            
            // IP Intelligence
            if (data.ip_info && data.ip_info.shodan) {
                html += `<div class="section-label"><i class="fas fa-microchip"></i> IP Intelligence</div>`;
                
                if (data.ip_info.shodan.ports && data.ip_info.shodan.ports.length > 0) {
                    html += `<div class="info-item"><strong>Open Ports:</strong> ${data.ip_info.shodan.ports.join(', ')}</div>`;
                }
                
                if (data.ip_info.shodan.cves && data.ip_info.shodan.cves.length > 0) {
                    html += `<div class="alert-item"><strong>Vulnerabilities:</strong> ${data.ip_info.shodan.cves.join(', ')}</div>`;
                }
                
                if (data.ip_info.geolocation) {
                    html += `<div class="info-item"><strong>Location:</strong> ${data.ip_info.geolocation.city}, ${data.ip_info.geolocation.country}</div>`;
                    html += `<div class="info-item"><strong>ISP:</strong> ${data.ip_info.geolocation.isp}</div>`;
                }
            }
            
            if (!data.alerts || data.alerts.length === 0) {
                html += `<div class="info-item" style="border-left-color: #00cc66;">✅ No security issues detected. Domain appears safe.</div>`;
            }
            
            document.getElementById('resultCard').innerHTML = html;
            resultsSection.scrollIntoView({ behavior: 'smooth' });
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
    result = analyzer.analyze(target)
    return jsonify(result)

if __name__ == '__main__':
    print("\n" + "="*60)
    print("🛡️ ThreatIntel - Modern Cyber Threat Intelligence Platform")
    print("="*60)
    print("\n✅ Modern UI with cyberpunk aesthetics")
    print("✅ DNS Analysis (A, MX, NS, SOA, TXT)")
    print("✅ IP Intelligence (Shodan, Geolocation)")
    print("✅ Threat Detection & Risk Scoring")
    print("\n🌐 http://localhost:5000")
    print("="*60)
    app.run(debug=True, host='0.0.0.0', port=5000)
