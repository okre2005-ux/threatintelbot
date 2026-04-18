#!/usr/bin/env python3
"""
ThreatIntelBot - Complete IDS Platform (CLEAN VERSION)
Security headers warnings removed from dashboard
"""

import socket
import dns.resolver
import requests
import json
import sqlite3
import re
from datetime import datetime
from urllib.parse import urlparse
from flask import Flask, render_template_string, request, jsonify

app = Flask(__name__)

def extract_domain(target):
    """Extract clean domain name from URL or domain"""
    if '://' in target:
        target = target.split('://')[1]
    if '/' in target:
        target = target.split('/')[0]
    if ':' in target:
        target = target.split(':')[0]
    return target.lower()

# ============ DNS RESOLVER ============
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

# ============ IP SCANNER ============
class IPScanner:
    @staticmethod
    def shodan_lookup(ip):
        try:
            response = requests.get(f"https://internetdb.shodan.io/{ip}", timeout=10)
            if response.status_code == 200:
                data = response.json()
                return {
                    'ports': data.get('ports', [])[:10],
                    'cves': data.get('vulns', [])[:5],
                    'has_vulnerabilities': len(data.get('vulns', [])) > 0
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
                        'org': data.get('org')
                    }
        except:
            pass
        return None

# ============ WEB VULNERABILITY SCANNER (NO HEADER CHECKS) ============
class WebScanner:
    @staticmethod
    def check_critical_vulnerabilities(url):
        """Only check critical vulnerabilities, not minor headers"""
        issues = []
        
        try:
            response = requests.get(url, timeout=10, verify=False)
            
            # Only check for REAL vulnerabilities, not missing headers
            # Check for SQL injection patterns in response
            sql_patterns = ['sql syntax', 'mysql_fetch', 'unclosed quotation', 'odbc driver']
            for pattern in sql_patterns:
                if pattern.lower() in response.text.lower():
                    issues.append(f"🔴 Possible SQL Injection vulnerability detected")
                    break
            
            # Check for directory listing
            if "Index of /" in response.text:
                issues.append("🔴 Directory listing enabled - sensitive files may be exposed")
            
            # Check for exposed sensitive info
            if "internal server error" in response.text.lower():
                issues.append("⚠️ Server exposes internal error details")
                
        except:
            pass
        
        return issues

# ============ MAIN ANALYSIS ENGINE ============
class ThreatAnalyzer:
    def analyze(self, target):
        result = {
            'target': target,
            'risk_score': 0,
            'risk_level': 'LOW',
            'alerts': [],
            'dns_records': {},
            'ip_info': {},
            'web_issues': []
        }
        
        clean_domain = extract_domain(target)
        result['clean_domain'] = clean_domain
        
        ip = DNSResolver.get_ip(clean_domain)
        
        if ip:
            result['ip'] = ip
            result['dns_records'] = DNSResolver.get_all_records(clean_domain)
            
            # IP Intelligence
            shodan_data = IPScanner.shodan_lookup(ip)
            if shodan_data:
                result['ip_info']['shodan'] = shodan_data
                if shodan_data.get('cves'):
                    result['risk_score'] += len(shodan_data['cves']) * 10
                    result['alerts'].append(f"Found {len(shodan_data['cves'])} potential CVEs on this IP")
            
            geo_data = IPScanner.geolocation(ip)
            if geo_data:
                result['ip_info']['geolocation'] = geo_data
        else:
            result['alerts'].append(f"Domain {clean_domain} does not resolve")
            result['risk_score'] += 10
        
        # Web vulnerability scan (critical issues only)
        if ip:
            critical_issues = WebScanner.check_critical_vulnerabilities(f"https://{clean_domain}")
            if critical_issues:
                result['web_issues'] = critical_issues
                result['risk_score'] += len(critical_issues) * 15
        
        # Determine Risk Level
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

# ============ FLASK WEB INTERFACE ============
HTML_TEMPLATE = '''
<!DOCTYPE html>
<html>
<head>
    <title>ThreatIntelBot - IDS Platform</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: 'Segoe UI', monospace;
            background: linear-gradient(135deg, #0a0f1a 0%, #0d1117 100%);
            color: white;
            min-height: 100vh;
        }
        .container { max-width: 1200px; margin: 0 auto; padding: 20px; }
        .header { text-align: center; padding: 30px; background: rgba(15,23,42,0.8); border-radius: 20px; margin-bottom: 30px; }
        .logo { font-size: 36px; font-weight: 800; background: linear-gradient(135deg, #60a5fa, #a78bfa); -webkit-background-clip: text; -webkit-text-fill-color: transparent; }
        .search-box {
            background: rgba(30,41,59,0.5);
            border-radius: 20px;
            padding: 8px;
            margin-bottom: 30px;
        }
        .search-box input {
            width: 70%;
            padding: 15px;
            background: transparent;
            border: none;
            color: white;
        }
        .search-box button {
            width: 28%;
            padding: 15px;
            background: linear-gradient(135deg, #3b82f6, #8b5cf6);
            border: none;
            color: white;
            border-radius: 15px;
            cursor: pointer;
        }
        .result-card {
            background: rgba(30,41,59,0.6);
            border-radius: 20px;
            padding: 25px;
            margin-top: 20px;
        }
        .risk-critical { color: #ef4444; }
        .risk-high { color: #f97316; }
        .risk-medium { color: #eab308; }
        .risk-low { color: #22c55e; }
        .alert-item {
            padding: 10px;
            margin: 8px 0;
            background: rgba(0,0,0,0.3);
            border-radius: 10px;
            border-left: 4px solid #ef4444;
        }
        .info-item {
            padding: 10px;
            margin: 8px 0;
            background: rgba(0,0,0,0.3);
            border-radius: 10px;
            border-left: 4px solid #3b82f6;
        }
        .footer { text-align: center; padding: 30px; color: #64748b; font-size: 12px; }
        code { background: #1e293b; padding: 2px 6px; border-radius: 6px; }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <div class="logo">🛡️ ThreatIntelBot</div>
            <div class="subtitle">Intrusion Detection System | DNS Analysis | Threat Intelligence</div>
        </div>
        
        <div class="search-box">
            <input type="text" id="target" placeholder="Enter domain or URL (e.g., amazon.co.uk, https://google.com)">
            <button onclick="analyze()">🔍 Analyze</button>
        </div>
        
        <div id="result"></div>
        
        <div class="footer">
            <p>Analyzes: DNS Records (A, MX, NS, TXT, SOA) | IP Intelligence | Critical Vulnerabilities</p>
        </div>
    </div>
    
    <script>
        async function analyze() {
            const target = document.getElementById('target').value.trim();
            if (!target) return;
            
            const resultDiv = document.getElementById('result');
            resultDiv.innerHTML = '<div class="result-card">🔄 Analyzing...</div>';
            
            const response = await fetch('/analyze', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ target: target })
            });
            const data = await response.json();
            
            let riskClass = '';
            if (data.risk_level === 'CRITICAL') riskClass = 'risk-critical';
            else if (data.risk_level === 'HIGH') riskClass = 'risk-high';
            else if (data.risk_level === 'MEDIUM') riskClass = 'risk-medium';
            else riskClass = 'risk-low';
            
            let html = `<div class="result-card">
                <h2>🎯 Analysis Result: <span class="${riskClass}">${data.risk_level}</span></h2>
                <p><strong>Risk Score:</strong> ${data.risk_score}/100</p>
                <p><strong>Domain:</strong> ${data.clean_domain}</p>
                <p><strong>IP Address:</strong> ${data.ip || 'Not resolvable'}</p>`;
            
            // DNS Records
            if (data.dns_records) {
                html += `<h3>📡 DNS Records:</h3>`;
                
                if (data.dns_records.A && data.dns_records.A.length > 0) {
                    html += `<div class="info-item"><strong>A Records:</strong> ${data.dns_records.A.join(', ')}</div>`;
                }
                
                if (data.dns_records.MX && data.dns_records.MX.length > 0) {
                    html += `<div class="info-item"><strong>MX Records (Mail):</strong><br>`;
                    for (let mx of data.dns_records.MX) {
                        html += `&nbsp;&nbsp;Priority ${mx.priority}: ${mx.server}<br>`;
                    }
                    html += `</div>`;
                }
                
                if (data.dns_records.NS && data.dns_records.NS.length > 0) {
                    html += `<div class="info-item"><strong>NS Records:</strong> ${data.dns_records.NS.join(', ')}</div>`;
                }
                
                if (data.dns_records.SOA && data.dns_records.SOA.primary_ns) {
                    html += `<div class="info-item"><strong>SOA Record:</strong><br>`;
                    html += `&nbsp;&nbsp;Primary NS: ${data.dns_records.SOA.primary_ns}<br>`;
                    html += `&nbsp;&nbsp;Admin Email: ${data.dns_records.SOA.admin_email}<br>`;
                    html += `&nbsp;&nbsp;Serial: ${data.dns_records.SOA.serial}</div>`;
                }
            }
            
            // Alerts (only real threats)
            if (data.alerts && data.alerts.length > 0) {
                html += `<h3>⚠️ Security Alerts:</h3>`;
                for (let alert of data.alerts) {
                    html += `<div class="alert-item">${alert}</div>`;
                }
            }
            
            // Web Issues (critical only - no header warnings)
            if (data.web_issues && data.web_issues.length > 0) {
                html += `<h3>🔴 Critical Vulnerabilities:</h3>`;
                for (let issue of data.web_issues) {
                    html += `<div class="alert-item">${issue}</div>`;
                }
            }
            
            // IP Intelligence
            if (data.ip_info && data.ip_info.shodan) {
                html += `<h3>🌐 IP Intelligence:</h3>`;
                if (data.ip_info.shodan.ports && data.ip_info.shodan.ports.length > 0) {
                    html += `<div class="info-item"><strong>Open Ports:</strong> ${data.ip_info.shodan.ports.join(', ')}</div>`;
                }
                if (data.ip_info.shodan.cves && data.ip_info.shodan.cves.length > 0) {
                    html += `<div class="alert-item"><strong>Vulnerabilities on this IP:</strong> ${data.ip_info.shodan.cves.join(', ')}</div>`;
                }
                if (data.ip_info.geolocation) {
                    html += `<div class="info-item"><strong>Location:</strong> ${data.ip_info.geolocation.city}, ${data.ip_info.geolocation.country}</div>`;
                    html += `<div class="info-item"><strong>ISP:</strong> ${data.ip_info.geolocation.isp}</div>`;
                }
            }
            
            if (!data.alerts && !data.web_issues && (!data.ip_info?.shodan?.cves)) {
                html += `<div class="info-item">✅ No security issues detected</div>`;
            }
            
            html += `</div>`;
            resultDiv.innerHTML = html;
        }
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
    print("🛡️ ThreatIntelBot - Clean Dashboard Version")
    print("="*60)
    print("\n✅ REMOVED: Missing header warnings (X-Frame-Options, etc.)")
    print("✅ KEPT: Only real vulnerabilities and threats")
    print("\n🌐 http://localhost:5000")
    print("="*60)
    app.run(debug=True, host='0.0.0.0', port=5000)
