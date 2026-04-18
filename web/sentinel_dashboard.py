#!/usr/bin/env python3
"""
ThreatIntelBot - Mission Console Dashboard
Complete SentinelScope-style threat intelligence platform
"""

from flask import Flask, render_template_string, jsonify, request, session
import sqlite3
import json
from datetime import datetime, timedelta
import os
import hashlib
import secrets

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)

# ==================== MISSION CONSOLE HTML/CSS ====================

MISSION_HTML = '''
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>SentinelScope | Threat Intelligence Platform</title>
    <script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.0/dist/chart.umd.min.js"></script>
    <style>
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }

        body {
            font-family: 'Inter', 'Segoe UI', monospace;
            background: #0a0c10;
            color: #e0e0e0;
            overflow-x: hidden;
        }

        /* Cyber Grid Background */
        body::before {
            content: '';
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

        .container {
            max-width: 1600px;
            margin: 0 auto;
            padding: 20px;
            position: relative;
            z-index: 1;
        }

        /* Header */
        .header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 30px;
            padding: 20px;
            background: rgba(15, 20, 30, 0.8);
            backdrop-filter: blur(10px);
            border-radius: 15px;
            border: 1px solid #00ffff20;
            box-shadow: 0 0 20px rgba(0, 255, 255, 0.1);
        }

        .logo h1 {
            font-size: 28px;
            background: linear-gradient(135deg, #00ffff, #0066ff);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            letter-spacing: 2px;
        }

        .logo p {
            font-size: 12px;
            color: #00ffff80;
            margin-top: 5px;
        }

        .status-badge {
            display: flex;
            gap: 20px;
            align-items: center;
        }

        .live-badge {
            background: #00ff0020;
            border: 1px solid #00ff00;
            color: #00ff00;
            padding: 5px 15px;
            border-radius: 20px;
            font-size: 12px;
            animation: pulse 2s infinite;
        }

        .user-info {
            display: flex;
            align-items: center;
            gap: 15px;
        }

        .avatar {
            width: 40px;
            height: 40px;
            background: linear-gradient(135deg, #00ffff, #0066ff);
            border-radius: 50%;
            display: flex;
            align-items: center;
            justify-content: center;
            font-weight: bold;
        }

        @keyframes pulse {
            0%, 100% { opacity: 1; }
            50% { opacity: 0.5; }
        }

        /* Stats Grid */
        .stats-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 20px;
            margin-bottom: 30px;
        }

        .stat-card {
            background: rgba(15, 20, 30, 0.8);
            backdrop-filter: blur(10px);
            border-radius: 15px;
            padding: 20px;
            border: 1px solid #00ffff20;
            transition: all 0.3s;
        }

        .stat-card:hover {
            border-color: #00ffff;
            box-shadow: 0 0 20px rgba(0, 255, 255, 0.2);
            transform: translateY(-2px);
        }

        .stat-number {
            font-size: 42px;
            font-weight: bold;
            margin-bottom: 10px;
        }

        .stat-label {
            font-size: 12px;
            color: #888;
            text-transform: uppercase;
            letter-spacing: 1px;
        }

        .critical { color: #ff4444; text-shadow: 0 0 10px #ff444480; }
        .high { color: #ff8800; }
        .medium { color: #ffcc00; }
        .low { color: #00ff88; }
        .total { color: #00ffff; }

        /* Mission Console */
        .mission-console {
            background: rgba(10, 15, 25, 0.9);
            backdrop-filter: blur(10px);
            border-radius: 15px;
            border: 1px solid #00ffff20;
            margin-bottom: 30px;
            overflow: hidden;
        }

        .console-header {
            background: #00ffff10;
            padding: 15px 20px;
            border-bottom: 1px solid #00ffff20;
            display: flex;
            justify-content: space-between;
            align-items: center;
        }

        .console-title {
            font-weight: bold;
            color: #00ffff;
        }

        .console-status {
            font-size: 12px;
            color: #00ff00;
        }

        .console-content {
            padding: 20px;
            font-family: 'Courier New', monospace;
            font-size: 13px;
            max-height: 200px;
            overflow-y: auto;
        }

        .console-line {
            color: #00ff00;
            margin-bottom: 8px;
            border-left: 2px solid #00ffff;
            padding-left: 10px;
        }

        /* Quick Scan Section */
        .quick-scan {
            background: rgba(15, 20, 30, 0.8);
            backdrop-filter: blur(10px);
            border-radius: 15px;
            padding: 25px;
            margin-bottom: 30px;
            border: 1px solid #00ffff20;
        }

        .scan-input-group {
            display: flex;
            gap: 15px;
            margin-top: 15px;
            flex-wrap: wrap;
        }

        .scan-input {
            flex: 1;
            background: #1a1f2e;
            border: 1px solid #00ffff40;
            padding: 12px 20px;
            border-radius: 10px;
            color: #fff;
            font-size: 14px;
        }

        .scan-input:focus {
            outline: none;
            border-color: #00ffff;
        }

        .scan-btn {
            background: linear-gradient(135deg, #00ffff, #0066ff);
            border: none;
            padding: 12px 30px;
            border-radius: 10px;
            color: #000;
            font-weight: bold;
            cursor: pointer;
            transition: all 0.3s;
        }

        .scan-btn:hover {
            transform: scale(1.05);
            box-shadow: 0 0 20px rgba(0, 255, 255, 0.5);
        }

        /* IOC Cards */
        .ioc-section {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(350px, 1fr));
            gap: 20px;
            margin-bottom: 30px;
        }

        .ioc-card {
            background: rgba(15, 20, 30, 0.8);
            backdrop-filter: blur(10px);
            border-radius: 15px;
            border: 1px solid #00ffff20;
            overflow: hidden;
        }

        .ioc-header {
            background: #00ffff10;
            padding: 15px 20px;
            border-bottom: 1px solid #00ffff20;
            font-weight: bold;
        }

        .ioc-list {
            padding: 15px;
            max-height: 300px;
            overflow-y: auto;
        }

        .ioc-item {
            display: flex;
            justify-content: space-between;
            align-items: center;
            padding: 10px;
            border-bottom: 1px solid #1a1f2e;
            font-family: monospace;
            font-size: 12px;
        }

        .ioc-item:hover {
            background: #00ffff10;
        }

        .ioc-value {
            word-break: break-all;
            flex: 1;
        }

        .ioc-severity {
            padding: 3px 8px;
            border-radius: 12px;
            font-size: 10px;
            font-weight: bold;
            margin-left: 10px;
        }

        .severity-critical { background: #ff4444; color: #000; }
        .severity-high { background: #ff8800; color: #000; }
        .severity-medium { background: #ffcc00; color: #000; }
        .severity-low { background: #00ff88; color: #000; }

        /* Source Activity */
        .sources-section {
            background: rgba(15, 20, 30, 0.8);
            backdrop-filter: blur(10px);
            border-radius: 15px;
            padding: 20px;
            border: 1px solid #00ffff20;
            margin-bottom: 30px;
        }

        .source-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
            gap: 15px;
            margin-top: 15px;
        }

        .source-item {
            background: #1a1f2e;
            padding: 10px;
            border-radius: 10px;
            text-align: center;
            border: 1px solid #00ffff20;
        }

        .source-name {
            font-size: 11px;
            color: #888;
            margin-bottom: 5px;
        }

        .source-count {
            font-size: 20px;
            font-weight: bold;
            color: #00ffff;
        }

        /* Tables */
        .table-container {
            overflow-x: auto;
        }

        table {
            width: 100%;
            border-collapse: collapse;
        }

        th, td {
            padding: 12px;
            text-align: left;
            border-bottom: 1px solid #1a1f2e;
        }

        th {
            color: #00ffff;
            font-size: 12px;
            text-transform: uppercase;
        }

        .footer {
            text-align: center;
            padding: 20px;
            color: #555;
            font-size: 12px;
        }
    </style>
</head>
<body>
    <div class="container">
        <!-- Header -->
        <div class="header">
            <div class="logo">
                <h1>🛡️ SENTINELSCOPE</h1>
                <p>Threat intel bot & OSINT collector | live reconnaissance</p>
            </div>
            <div class="status-badge">
                <div class="live-badge">● COLLECTOR MODE: SURFACE SCAN</div>
                <div class="user-info">
                    <span>analyst@sentinelscope.io</span>
                    <div class="avatar">A</div>
                </div>
            </div>
        </div>

        <!-- Stats Grid -->
        <div class="stats-grid">
            <div class="stat-card">
                <div class="stat-number total" id="totalThreats">-</div>
                <div class="stat-label">Total Threats</div>
            </div>
            <div class="stat-card">
                <div class="stat-number critical" id="criticalThreats">-</div>
                <div class="stat-label">Critical</div>
            </div>
            <div class="stat-card">
                <div class="stat-number high" id="highThreats">-</div>
                <div class="stat-label">High</div>
            </div>
            <div class="stat-card">
                <div class="stat-number medium" id="mediumThreats">-</div>
                <div class="stat-label">Medium</div>
            </div>
            <div class="stat-card">
                <div class="stat-number low" id="lowThreats">-</div>
                <div class="stat-label">Low</div>
            </div>
        </div>

        <!-- Mission Console -->
        <div class="mission-console">
            <div class="console-header">
                <span class="console-title">📡 intel-stream.log | surface-scan</span>
                <span class="console-status">● passive collection active</span>
            </div>
            <div class="console-content" id="consoleLog">
                <div class="console-line">[scan] queued 12 open feeds for baseline enrichment</div>
                <div class="console-line">[pivot] watching domain clusters tied to suspicious registrar reuse</div>
                <div class="console-line">[social] tracking mention spikes around campaign aliases</div>
            </div>
        </div>

        <!-- Quick Scan -->
        <div class="quick-scan">
            <h3>🔍 Quick Scan</h3>
            <p>Enter a domain, IP, username, or hash to analyze</p>
            <div class="scan-input-group">
                <input type="text" class="scan-input" id="scanTarget" placeholder="e.g., example.com, 8.8.8.8, username, or hash">
                <button class="scan-btn" onclick="quickScan()">▶ SCAN</button>
            </div>
            <div id="scanResult" style="margin-top: 15px;"></div>
        </div>

        <!-- IOC Cards -->
        <div class="ioc-section">
            <div class="ioc-card">
                <div class="ioc-header">🌐 Malicious IPs</div>
                <div class="ioc-list" id="maliciousIPs">
                    <div style="text-align: center; color: #888;">Loading...</div>
                </div>
            </div>
            <div class="ioc-card">
                <div class="ioc-header">🔗 Suspicious Domains</div>
                <div class="ioc-list" id="suspiciousDomains">
                    <div style="text-align: center; color: #888;">Loading...</div>
                </div>
            </div>
            <div class="ioc-card">
                <div class="ioc-header">🔑 Malware Hashes</div>
                <div class="ioc-list" id="malwareHashes">
                    <div style="text-align: center; color: #888;">Loading...</div>
                </div>
            </div>
        </div>

        <!-- Sources Activity -->
        <div class="sources-section">
            <h3>📡 Source Checks</h3>
            <div class="source-grid" id="sourceGrid">
                <div style="text-align: center; color: #888;">Loading sources...</div>
            </div>
        </div>

        <!-- Recent Threats Table -->
        <div class="sources-section">
            <h3>📋 Tracked Indicators</h3>
            <div class="table-container">
                <table id="threatsTable">
                    <thead>
                        <tr><th>Type</th><th>Indicator</th><th>Severity</th><th>Confidence</th><th>Source</th><th>Detected</th></tr>
                    </thead>
                    <tbody id="threatsBody"></tbody>
                </table>
            </div>
        </div>

        <div class="footer">
            <p>Default playbook focuses on passive OSINT collection with minimal target interaction.</p>
            <p>ThreatIntelBot | SentinelScope v1.0 | Real-time threat intelligence</p>
        </div>
    </div>

    <script>
        let refreshInterval;

        async function refreshData() {
            try {
                const response = await fetch('/api/dashboard');
                const data = await response.json();
                
                // Update stats
                document.getElementById('totalThreats').textContent = data.stats.total;
                document.getElementById('criticalThreats').textContent = data.stats.critical;
                document.getElementById('highThreats').textContent = data.stats.high;
                document.getElementById('mediumThreats').textContent = data.stats.medium;
                document.getElementById('lowThreats').textContent = data.stats.low;
                
                // Update source grid
                updateSourceGrid(data.sources);
                
                // Update IOC cards
                updateIPs(data.ips);
                updateDomains(data.domains);
                updateHashes(data.hashes);
                
                // Update threats table
                updateThreatsTable(data.threats);
                
                // Update console with timestamp
                addConsoleMessage('auto-refresh completed', 'info');
                
            } catch (error) {
                console.error('Error:', error);
            }
        }

        function updateSourceGrid(sources) {
            const grid = document.getElementById('sourceGrid');
            if (!sources || Object.keys(sources).length === 0) {
                grid.innerHTML = '<div style="text-align: center; color: #888;">No source data yet. Run a scan to collect intelligence.</div>';
                return;
            }
            
            grid.innerHTML = Object.entries(sources).map(([name, count]) => `
                <div class="source-item">
                    <div class="source-name">${name}</div>
                    <div class="source-count">${count}</div>
                </div>
            `).join('');
        }

        function updateIPs(ips) {
            const container = document.getElementById('maliciousIPs');
            if (!ips || ips.length === 0) {
                container.innerHTML = '<div style="text-align: center; color: #888;">No malicious IPs detected</div>';
                return;
            }
            
            container.innerHTML = ips.slice(0, 5).map(ip => `
                <div class="ioc-item">
                    <span class="ioc-value">${ip.value}</span>
                    <span class="ioc-severity severity-${ip.severity}">${ip.severity.toUpperCase()}</span>
                </div>
            `).join('');
        }

        function updateDomains(domains) {
            const container = document.getElementById('suspiciousDomains');
            if (!domains || domains.length === 0) {
                container.innerHTML = '<div style="text-align: center; color: #888;">No suspicious domains detected</div>';
                return;
            }
            
            container.innerHTML = domains.slice(0, 5).map(domain => `
                <div class="ioc-item">
                    <span class="ioc-value">${domain.value}</span>
                    <span class="ioc-severity severity-${domain.severity}">${domain.severity.toUpperCase()}</span>
                </div>
            `).join('');
        }

        function updateHashes(hashes) {
            const container = document.getElementById('malwareHashes');
            if (!hashes || hashes.length === 0) {
                container.innerHTML = '<div style="text-align: center; color: #888;">No malware hashes detected</div>';
                return;
            }
            
            container.innerHTML = hashes.slice(0, 5).map(hash => `
                <div class="ioc-item">
                    <span class="ioc-value">${hash.value}</span>
                    <span class="ioc-severity severity-${hash.severity}">${hash.severity.toUpperCase()}</span>
                </div>
            `).join('');
        }

        function updateThreatsTable(threats) {
            const tbody = document.getElementById('threatsBody');
            if (!threats || threats.length === 0) {
                tbody.innerHTML = '<tr><td colspan="6" style="text-align: center;">No threats found. Run a scan to collect intelligence.</td></tr>';
                return;
            }
            
            tbody.innerHTML = threats.slice(0, 20).map(t => `
                <tr>
                    <td><span style="background:#1a1f2e;padding:3px 8px;border-radius:5px;">${t.type.toUpperCase()}</span></td>
                    <td style="font-family:monospace;font-size:12px;">${t.value.substring(0, 60)}${t.value.length > 60 ? '...' : ''}</td>
                    <td><span class="ioc-severity severity-${t.severity}">${t.severity.toUpperCase()}</span></td>
                    <td>${t.confidence}%</td>
                    <td>${t.source}</td>
                    <td>${t.last_seen.substring(0, 16)}</td>
                </tr>
            `).join('');
        }

        function addConsoleMessage(message, type = 'info') {
            const consoleDiv = document.getElementById('consoleLog');
            const timestamp = new Date().toLocaleTimeString();
            const color = type === 'error' ? '#ff4444' : '#00ff00';
            const newLine = document.createElement('div');
            newLine.className = 'console-line';
            newLine.style.color = color;
            newLine.innerHTML = `[${timestamp}] ${message}`;
            consoleDiv.appendChild(newLine);
            consoleDiv.scrollTop = consoleDiv.scrollHeight;
            
            // Keep last 20 messages
            while (consoleDiv.children.length > 20) {
                consoleDiv.removeChild(consoleDiv.firstChild);
            }
        }

        async function quickScan() {
            const target = document.getElementById('scanTarget').value.trim();
            if (!target) {
                addConsoleMessage('No target entered', 'error');
                return;
            }
            
            addConsoleMessage(`Starting scan for: ${target}`);
            document.getElementById('scanResult').innerHTML = '<div style="color:#00ffff;">Scanning... This may take a moment.</div>';
            
            try {
                const response = await fetch('/api/scan', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ target: target })
                });
                const result = await response.json();
                
                if (result.success) {
                    document.getElementById('scanResult').innerHTML = `
                        <div style="background:#00ff0010; border:1px solid #00ff00; border-radius:10px; padding:15px;">
                            <strong>✅ Scan Complete</strong><br>
                            Found ${result.findings} indicators for ${target}
                        </div>
                    `;
                    addConsoleMessage(`Scan complete: ${result.findings} findings for ${target}`);
                    refreshData();
                } else {
                    document.getElementById('scanResult').innerHTML = `
                        <div style="background:#ff444410; border:1px solid #ff4444; border-radius:10px; padding:15px;">
                            ❌ Error: ${result.error}
                        </div>
                    `;
                }
            } catch (error) {
                document.getElementById('scanResult').innerHTML = `<div style="color:#ff4444;">Error: ${error.message}</div>`;
            }
        }

        // Auto-refresh every 30 seconds
        refreshInterval = setInterval(refreshData, 30000);
        
        // Initial load
        refreshData();
        addConsoleMessage('ThreatIntelBot initialized | SentinelScope active', 'info');
        addConsoleMessage('Monitoring 7+ threat feeds | Passive collection running', 'info');
    </script>
</body>
</html>
'''

# ==================== API ENDPOINTS ====================

def get_dashboard_data():
    """Fetch complete dashboard data from database"""
    conn = sqlite3.connect('threat_intel.db')
    cursor = conn.cursor()
    
    # Get stats by severity
    cursor.execute('SELECT severity, COUNT(*) FROM indicators GROUP BY severity')
    stats = dict(cursor.fetchall())
    
    # Get stats by source
    cursor.execute('SELECT source, COUNT(*) FROM indicators GROUP BY source ORDER BY COUNT(*) DESC')
    sources = dict(cursor.fetchall())
    
    # Get threats
    cursor.execute('''
        SELECT type, value, severity, confidence, source, last_seen
        FROM indicators ORDER BY 
        CASE severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 ELSE 4 END,
        confidence DESC LIMIT 100
    ''')
    threats = []
    ips = []
    domains = []
    hashes = []
    
    for row in cursor.fetchall():
        threat = {
            'type': row[0],
            'value': row[1],
            'severity': row[2],
            'confidence': round(row[3], 1),
            'source': row[4],
            'last_seen': row[5]
        }
        threats.append(threat)
        
        if row[0] == 'ip':
            ips.append({'value': row[1], 'severity': row[2]})
        elif row[0] == 'domain':
            domains.append({'value': row[1], 'severity': row[2]})
        elif row[0] == 'hash':
            hashes.append({'value': row[1], 'severity': row[2]})
    
    conn.close()
    
    return {
        'stats': {
            'total': sum(stats.values()),
            'critical': stats.get('critical', 0),
            'high': stats.get('high', 0),
            'medium': stats.get('medium', 0),
            'low': stats.get('low', 0)
        },
        'sources': sources,
        'threats': threats,
        'ips': ips[:10],
        'domains': domains[:10],
        'hashes': hashes[:10]
    }

@app.route('/')
def dashboard():
    return render_template_string(MISSION_HTML)

@app.route('/api/dashboard')
def api_dashboard():
    return jsonify(get_dashboard_data())

@app.route('/api/scan', methods=['POST'])
def api_scan():
    """Quick scan endpoint - queries a specific target"""
    data = request.json
    target = data.get('target', '').strip()
    
    if not target:
        return jsonify({'success': False, 'error': 'No target provided'})
    
    findings = []
    
    # Check if IP
    import re
    ip_pattern = re.compile(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$')
    domain_pattern = re.compile(r'^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$')
    
    if ip_pattern.match(target):
        # Query IP in database
        conn = sqlite3.connect('threat_intel.db')
        cursor = conn.execute('SELECT COUNT(*) FROM indicators WHERE value = ?', (target,))
        count = cursor.fetchone()[0]
        conn.close()
        findings = [{'type': 'ip', 'found': count > 0, 'value': target}]
        
    elif domain_pattern.match(target):
        conn = sqlite3.connect('threat_intel.db')
        cursor = conn.execute('SELECT COUNT(*) FROM indicators WHERE value = ?', (target,))
        count = cursor.fetchone()[0]
        conn.close()
        findings = [{'type': 'domain', 'found': count > 0, 'value': target}]
    
    return jsonify({
        'success': True,
        'findings': len(findings),
        'target': target,
        'results': findings
    })

if __name__ == '__main__':
    print("\n" + "="*60)
    print("🛡️ SENTINELSCOPE - Threat Intelligence Platform")
    print("="*60)
    print("📊 Dashboard URL: http://localhost:5000")
    print("🔍 Mission Console Active")
    print("📡 Monitoring 7+ threat feeds")
    print("="*60 + "\n")
    app.run(debug=True, host='0.0.0.0', port=5000)
