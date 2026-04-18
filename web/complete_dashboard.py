#!/usr/bin/env python3
"""
ThreatIntelBot - Complete Professional Dashboard
Combines all features: Threat Intel, Security Check, OSINT, Reports
"""

from flask import Flask, render_template_string, request, jsonify
import sqlite3
import subprocess
import json
from datetime import datetime

app = Flask(__name__)

# Complete Dashboard HTML/CSS/JS
DASHBOARD_HTML = '''
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>ThreatIntelBot - Threat Intelligence Platform</title>
    <script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.0/dist/chart.umd.min.js"></script>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        
        body {
            font-family: 'Segoe UI', 'Inter', monospace;
            background: linear-gradient(135deg, #0f0c29, #302b63, #24243e);
            color: #fff;
            min-height: 100vh;
        }
        
        /* Navigation */
        .navbar {
            background: rgba(10, 15, 25, 0.95);
            backdrop-filter: blur(10px);
            padding: 15px 30px;
            border-bottom: 1px solid #00ffcc;
            position: sticky;
            top: 0;
            z-index: 1000;
        }
        
        .nav-container {
            max-width: 1400px;
            margin: 0 auto;
            display: flex;
            justify-content: space-between;
            align-items: center;
        }
        
        .logo {
            font-size: 24px;
            font-weight: bold;
            background: linear-gradient(135deg, #00ffcc, #0066ff);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
        }
        
        .nav-links {
            display: flex;
            gap: 20px;
        }
        
        .nav-link {
            color: #fff;
            text-decoration: none;
            padding: 8px 16px;
            border-radius: 8px;
            transition: all 0.3s;
        }
        
        .nav-link:hover, .nav-link.active {
            background: rgba(0,255,204,0.2);
            color: #00ffcc;
        }
        
        .container {
            max-width: 1400px;
            margin: 0 auto;
            padding: 20px;
        }
        
        /* Stats Grid */
        .stats-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 20px;
            margin-bottom: 30px;
        }
        
        .stat-card {
            background: rgba(255,255,255,0.1);
            backdrop-filter: blur(10px);
            border-radius: 15px;
            padding: 20px;
            text-align: center;
            border: 1px solid rgba(0,255,204,0.3);
            transition: all 0.3s;
        }
        
        .stat-card:hover {
            transform: translateY(-5px);
            border-color: #00ffcc;
            box-shadow: 0 0 20px rgba(0,255,204,0.2);
        }
        
        .stat-number {
            font-size: 42px;
            font-weight: bold;
            margin-bottom: 10px;
        }
        
        .stat-label {
            font-size: 12px;
            color: #aaa;
            text-transform: uppercase;
            letter-spacing: 1px;
        }
        
        .critical { color: #ff4444; }
        .high { color: #ff8800; }
        .medium { color: #ffcc00; }
        .low { color: #00ff88; }
        .total { color: #00ffcc; }
        
        /* Cards */
        .card {
            background: rgba(255,255,255,0.1);
            backdrop-filter: blur(10px);
            border-radius: 15px;
            padding: 20px;
            margin-bottom: 30px;
            border: 1px solid rgba(0,255,204,0.3);
        }
        
        .card h3 {
            color: #00ffcc;
            margin-bottom: 15px;
            display: flex;
            align-items: center;
            gap: 10px;
        }
        
        /* Quick Scan */
        .scan-box {
            display: flex;
            gap: 15px;
            margin: 20px 0;
        }
        
        .scan-input {
            flex: 1;
            padding: 12px 20px;
            background: rgba(0,0,0,0.5);
            border: 1px solid #00ffcc;
            color: #fff;
            border-radius: 8px;
            font-size: 14px;
            font-family: monospace;
        }
        
        .scan-btn {
            background: linear-gradient(135deg, #00ffcc, #0066ff);
            border: none;
            padding: 12px 30px;
            border-radius: 8px;
            cursor: pointer;
            font-weight: bold;
            transition: all 0.3s;
        }
        
        .scan-btn:hover {
            transform: scale(1.05);
            box-shadow: 0 0 20px rgba(0,255,204,0.5);
        }
        
        .result-box {
            background: #0a0c10;
            border-radius: 10px;
            padding: 15px;
            font-family: 'Courier New', monospace;
            font-size: 12px;
            white-space: pre-wrap;
            max-height: 400px;
            overflow-y: auto;
            border-left: 3px solid #00ffcc;
        }
        
        /* Tables */
        .threats-table {
            width: 100%;
            border-collapse: collapse;
        }
        
        .threats-table th, .threats-table td {
            padding: 12px;
            text-align: left;
            border-bottom: 1px solid #333;
        }
        
        .threats-table th {
            color: #00ffcc;
            font-size: 12px;
            text-transform: uppercase;
        }
        
        .severity-badge {
            display: inline-block;
            padding: 4px 10px;
            border-radius: 20px;
            font-size: 11px;
            font-weight: bold;
        }
        
        .severity-critical { background: #ff4444; color: #fff; }
        .severity-high { background: #ff8800; color: #000; }
        .severity-medium { background: #ffcc00; color: #000; }
        .severity-low { background: #00ff88; color: #000; }
        
        .footer {
            text-align: center;
            padding: 20px;
            color: #666;
            font-size: 12px;
        }
        
        .example-buttons {
            display: flex;
            gap: 10px;
            flex-wrap: wrap;
            margin-top: 10px;
        }
        
        .example-btn {
            background: rgba(0,255,204,0.2);
            border: 1px solid #00ffcc;
            padding: 5px 12px;
            border-radius: 20px;
            font-size: 11px;
            cursor: pointer;
        }
        
        .example-btn:hover {
            background: rgba(0,255,204,0.4);
        }
        
        .live-badge {
            background: #00ff0010;
            border: 1px solid #00ff00;
            color: #00ff00;
            padding: 3px 10px;
            border-radius: 20px;
            font-size: 10px;
            animation: pulse 2s infinite;
        }
        
        @keyframes pulse {
            0%, 100% { opacity: 1; }
            50% { opacity: 0.5; }
        }
        
        .tabs {
            display: flex;
            gap: 5px;
            margin-bottom: 20px;
            border-bottom: 1px solid #333;
        }
        
        .tab {
            padding: 10px 20px;
            cursor: pointer;
            border-radius: 8px 8px 0 0;
        }
        
        .tab.active {
            background: rgba(0,255,204,0.2);
            color: #00ffcc;
            border-bottom: 2px solid #00ffcc;
        }
        
        .tab-content {
            display: none;
        }
        
        .tab-content.active {
            display: block;
        }
    </style>
</head>
<body>
    <div class="navbar">
        <div class="nav-container">
            <div class="logo">🛡️ ThreatIntelBot</div>
            <div class="nav-links">
                <a href="#" class="nav-link active" data-tab="dashboard">Dashboard</a>
                <a href="#" class="nav-link" data-tab="scan">Quick Scan</a>
                <a href="#" class="nav-link" data-tab="threats">Threats</a>
                <a href="#" class="nav-link" data-tab="reports">Reports</a>
            </div>
            <div class="live-badge">● LIVE</div>
        </div>
    </div>
    
    <div class="container">
        <!-- Dashboard Tab -->
        <div id="dashboard" class="tab-content active">
            <div class="stats-grid" id="statsGrid">
                <div class="stat-card"><div class="stat-number total" id="totalThreats">-</div><div class="stat-label">Total Threats</div></div>
                <div class="stat-card"><div class="stat-number critical" id="criticalThreats">-</div><div class="stat-label">Critical</div></div>
                <div class="stat-card"><div class="stat-number high" id="highThreats">-</div><div class="stat-label">High</div></div>
                <div class="stat-card"><div class="stat-number medium" id="mediumThreats">-</div><div class="stat-label">Medium</div></div>
                <div class="stat-card"><div class="stat-number low" id="lowThreats">-</div><div class="stat-label">Low</div></div>
            </div>
            
            <div class="card">
                <h3>📊 Threat Severity Distribution</h3>
                <canvas id="severityChart" height="200"></canvas>
            </div>
            
            <div class="card">
                <h3>📡 Intelligence Sources</h3>
                <div id="sourcesList" style="display: flex; flex-wrap: wrap; gap: 15px;"></div>
            </div>
            
            <div class="card">
                <h3>📋 Recent Threats</h3>
                <div style="overflow-x: auto;">
                    <table class="threats-table" id="recentThreats">
                        <thead><tr><th>Type</th><th>Indicator</th><th>Severity</th><th>Confidence</th><th>Source</th></tr></thead>
                        <tbody id="recentThreatsBody"></tbody>
                    </table>
                </div>
            </div>
        </div>
        
        <!-- Scan Tab -->
        <div id="scan" class="tab-content">
            <div class="card">
                <h3>🔍 Quick Security Scan</h3>
                <p>Enter a domain, IP, or hash to analyze</p>
                <div class="scan-box">
                    <input type="text" id="scanTarget" class="scan-input" placeholder="e.g., 2s11.com, 185.130.5.253, or hash">
                    <button class="scan-btn" onclick="runScan()">🔍 SCAN</button>
                </div>
                <div class="example-buttons">
                    <span class="example-btn" onclick="setTarget('2s11.com')">2s11.com</span>
                    <span class="example-btn" onclick="setTarget('185.130.5.253')">185.130.5.253</span>
                    <span class="example-btn" onclick="setTarget('44d88612fea8a8f36de82e1278abb02f')">EICAR Hash</span>
                    <span class="example-btn" onclick="setTarget('google.com')">google.com</span>
                </div>
                <div id="scanResult" class="result-box" style="margin-top: 20px;">Ready to scan. Enter a target above.</div>
            </div>
        </div>
        
        <!-- Threats Tab -->
        <div id="threats" class="tab-content">
            <div class="card">
                <h3>📋 All Threat Indicators</h3>
                <div style="overflow-x: auto;">
                    <table class="threats-table" id="allThreats">
                        <thead><tr><th>Type</th><th>Indicator</th><th>Severity</th><th>Confidence</th><th>Source</th><th>Detected</th></tr></thead>
                        <tbody id="allThreatsBody"></tbody>
                    </table>
                </div>
            </div>
        </div>
        
        <!-- Reports Tab -->
        <div id="reports" class="tab-content">
            <div class="card">
                <h3>📄 Generate Report</h3>
                <button class="scan-btn" onclick="generateReport()">📊 Generate PDF Report</button>
                <button class="scan-btn" onclick="exportCSV()" style="margin-left: 10px;">📁 Export CSV</button>
                <div id="reportResult" class="result-box" style="margin-top: 20px;"></div>
            </div>
        </div>
        
        <div class="footer">
            <p>ThreatIntelBot | Powered by VirusTotal, AbuseIPDB, AlienVault OTX, OSINT Framework, Google Dorking</p>
            <p>Real-time threat intelligence | Last updated: <span id="lastUpdate">-</span></p>
        </div>
    </div>
    
    <script>
        let severityChart;
        
        async function loadDashboard() {
            const response = await fetch('/api/dashboard');
            const data = await response.json();
            
            document.getElementById('totalThreats').textContent = data.stats.total;
            document.getElementById('criticalThreats').textContent = data.stats.critical;
            document.getElementById('highThreats').textContent = data.stats.high;
            document.getElementById('mediumThreats').textContent = data.stats.medium;
            document.getElementById('lowThreats').textContent = data.stats.low;
            document.getElementById('lastUpdate').textContent = new Date().toLocaleTimeString();
            
            // Update sources
            const sourcesDiv = document.getElementById('sourcesList');
            sourcesDiv.innerHTML = Object.entries(data.sources).map(([name, count]) => 
                `<div class="stat-card" style="min-width: 120px;"><div class="stat-number" style="font-size: 24px;">${count}</div><div class="stat-label">${name}</div></div>`
            ).join('');
            
            // Update recent threats
            const recentBody = document.getElementById('recentThreatsBody');
            recentBody.innerHTML = data.threats.slice(0, 10).map(t => `
                <tr>
                    <td>${t.type.toUpperCase()}</td>
                    <td style="font-family: monospace; font-size: 12px;">${t.value.substring(0, 50)}</td>
                    <td><span class="severity-badge severity-${t.severity}">${t.severity.toUpperCase()}</span></td>
                    <td>${t.confidence}%</td>
                    <td>${t.source}</td>
                </tr>
            `).join('');
            
            // Update all threats
            const allBody = document.getElementById('allThreatsBody');
            allBody.innerHTML = data.threats.map(t => `
                <tr>
                    <td>${t.type.toUpperCase()}</td>
                    <td style="font-family: monospace; font-size: 12px;">${t.value.substring(0, 60)}</td>
                    <td><span class="severity-badge severity-${t.severity}">${t.severity.toUpperCase()}</span></td>
                    <td>${t.confidence}%</td>
                    <td>${t.source}</td>
                    <td>${t.last_seen.substring(0, 16)}</td>
                </tr>
            `).join('');
            
            // Update chart
            if (severityChart) severityChart.destroy();
            const ctx = document.getElementById('severityChart').getContext('2d');
            severityChart = new Chart(ctx, {
                type: 'doughnut',
                data: {
                    labels: ['Critical', 'High', 'Medium', 'Low'],
                    datasets: [{
                        data: [data.stats.critical, data.stats.high, data.stats.medium, data.stats.low],
                        backgroundColor: ['#ff4444', '#ff8800', '#ffcc00', '#00ff88']
                    }]
                },
                options: { responsive: true, plugins: { legend: { position: 'bottom', labels: { color: '#fff' } } } }
            });
        }
        
        async function runScan() {
            const target = document.getElementById('scanTarget').value;
            if (!target) { alert('Enter a target'); return; }
            
            const resultDiv = document.getElementById('scanResult');
            resultDiv.innerHTML = '<div style="color: #00ffcc;">🔍 Scanning ' + target + '...</div>';
            
            const response = await fetch('/api/scan', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ target: target })
            });
            const data = await response.json();
            resultDiv.innerHTML = data.output || 'No results';
        }
        
        async function generateReport() {
            const resultDiv = document.getElementById('reportResult');
            resultDiv.innerHTML = '<div style="color: #00ffcc;">📊 Generating report...</div>';
            const response = await fetch('/api/report');
            const data = await response.json();
            resultDiv.innerHTML = `<div style="color: #00ff00;">✅ ${data.message}</div>`;
        }
        
        async function exportCSV() {
            window.location.href = '/api/export';
        }
        
        function setTarget(value) {
            document.getElementById('scanTarget').value = value;
            runScan();
        }
        
        // Tab switching
        document.querySelectorAll('.nav-link').forEach(link => {
            link.addEventListener('click', (e) => {
                e.preventDefault();
                const tabId = link.getAttribute('data-tab');
                document.querySelectorAll('.nav-link').forEach(l => l.classList.remove('active'));
                document.querySelectorAll('.tab-content').forEach(c => c.classList.remove('active'));
                link.classList.add('active');
                document.getElementById(tabId).classList.add('active');
            });
        });
        
        loadDashboard();
        setInterval(loadDashboard, 30000);
    </script>
</body>
</html>
'''

# API Endpoints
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
        'stats': {
            'total': sum(stats.values()),
            'critical': stats.get('critical', 0),
            'high': stats.get('high', 0),
            'medium': stats.get('medium', 0),
            'low': stats.get('low', 0)
        },
        'sources': sources,
        'threats': threats
    })

@app.route('/api/scan', methods=['POST'])
def api_scan():
    data = request.json
    target = data.get('target', '').strip()
    
    if not target:
        return jsonify({'output': 'No target provided'})
    
    try:
        result = subprocess.run(['python', 'detailed_check.py', target], capture_output=True, text=True, timeout=30)
        output = result.stdout + result.stderr
        return jsonify({'output': output})
    except Exception as e:
        return jsonify({'output': f'Error: {e}'})

@app.route('/api/report')
def api_report():
    try:
        subprocess.run(['python', 'complete_report.py'], timeout=60)
        return jsonify({'message': 'Report generated successfully! Check threat_report_*.pdf'})
    except:
        return jsonify({'message': 'Report generation started'})

@app.route('/api/export')
def api_export():
    try:
        subprocess.run(['python', 'export_threats.py'], timeout=30)
        import glob
        files = glob.glob('threat_indicators_*.csv')
        if files:
            return jsonify({'message': f'Export complete: {files[-1]}'})
        return jsonify({'message': 'Export complete'})
    except:
        return jsonify({'message': 'Export failed'})

if __name__ == '__main__':
    print("\n" + "="*60)
    print("🛡️ ThreatIntelBot - Complete Professional Dashboard")
    print("="*60)
    print("📊 Dashboard URL: http://localhost:5000")
    print("🔍 Features: Threat Stats | Quick Scan | Reports | Export")
    print("="*60 + "\n")
    app.run(debug=True, host='0.0.0.0', port=5000)
