#!/usr/bin/env python3
"""
OSINT Framework Dashboard
"""

import sqlite3
from flask import Flask, render_template_string, jsonify

app = Flask(__name__)

OSINT_DASHBOARD = '''
<!DOCTYPE html>
<html>
<head>
    <title>OSINT Framework Dashboard</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: 'Segoe UI', monospace;
            background: linear-gradient(135deg, #0f172a 0%, #1e1b4b 100%);
            color: #f1f5f9;
            padding: 20px;
        }
        .container { max-width: 1400px; margin: 0 auto; }
        h1 { color: #a78bfa; margin-bottom: 10px; }
        .grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(300px, 1fr));
            gap: 20px;
            margin: 20px 0;
        }
        .card {
            background: rgba(30, 41, 59, 0.8);
            backdrop-filter: blur(10px);
            border-radius: 15px;
            padding: 20px;
            border: 1px solid #8b5cf6;
        }
        .card h3 { color: #a78bfa; margin-bottom: 15px; }
        .value { font-family: monospace; font-size: 12px; word-break: break-all; }
        table {
            width: 100%;
            border-collapse: collapse;
        }
        th, td {
            padding: 8px;
            text-align: left;
            border-bottom: 1px solid #334155;
        }
        .badge {
            display: inline-block;
            padding: 2px 8px;
            border-radius: 12px;
            background: #8b5cf6;
            font-size: 10px;
        }
    </style>
</head>
<body>
    <div class="container">
        <h1>🌐 OSINT Framework Dashboard</h1>
        <p>Open Source Intelligence gathered from multiple sources</p>
        
        <div class="grid">
            <div class="card">
                <h3>📊 OSINT Statistics</h3>
                <table>
                    <tr><td>Total OSINT Findings:</td><td id="total">-</td></tr>
                    <tr><td>IP Intelligence:</td><td id="ipCount">-</td></tr>
                    <tr><td>Domain Intelligence:</td><td id="domainCount">-</td></tr>
                </table>
            </div>
            <div class="card">
                <h3>🔍 Active OSINT Modules</h3>
                <ul>
                    <li>✓ Domain OSINT</li>
                    <li>✓ IP OSINT</li>
                    <li>✓ Email OSINT</li>
                    <li>✓ DNS Enumeration</li>
                    <li>✓ WHOIS Lookup</li>
                </ul>
            </div>
        </div>
        
        <div class="card">
            <h3>📋 Recent OSINT Findings</h3>
            <div style="overflow-x: auto;">
                <table id="findingsTable">
                    <thead>
                        <tr><th>Type</th><th>Target</th><th>Finding</th><th>Confidence</th></tr>
                    </thead>
                    <tbody id="findingsBody"></tbody>
                </table>
            </div>
        </div>
    </div>
    
    <script>
        async function loadData() {
            const response = await fetch('/api/osint');
            const data = await response.json();
            
            document.getElementById('total').textContent = data.total;
            document.getElementById('ipCount').textContent = data.by_type?.ip || 0;
            document.getElementById('domainCount').textContent = data.by_type?.domain || 0;
            
            const tbody = document.getElementById('findingsBody');
            tbody.innerHTML = data.findings.map(f => `
                <tr>
                    <td><span class="badge">${f.type}</span></td>
                    <td class="value">${f.value}</td>
                    <td class="value">${f.tags || '-'}</td>
                    <td>${f.confidence}%</td>
                </tr>
            `).join('');
        }
        
        loadData();
        setInterval(loadData, 30000);
    </script>
</body>
</html>
'''

@app.route('/osint')
def osint_dashboard():
    return render_template_string(OSINT_DASHBOARD)

@app.route('/api/osint')
def api_osint():
    conn = sqlite3.connect('threat_intel.db')
    
    cursor = conn.execute('SELECT COUNT(*) FROM indicators WHERE source = "osint_framework"')
    total = cursor.fetchone()[0]
    
    cursor = conn.execute('SELECT type, COUNT(*) FROM indicators WHERE source = "osint_framework" GROUP BY type')
    by_type = dict(cursor.fetchall())
    
    cursor = conn.execute('''
        SELECT type, value, tags, confidence, last_seen
        FROM indicators 
        WHERE source = "osint_framework"
        ORDER BY last_seen DESC
        LIMIT 30
    ''')
    
    findings = [{
        'type': row[0],
        'value': row[1],
        'tags': row[2],
        'confidence': round(row[3], 1),
        'last_seen': row[4]
    } for row in cursor.fetchall()]
    
    conn.close()
    
    return jsonify({
        'total': total,
        'by_type': by_type,
        'findings': findings
    })

if __name__ == '__main__':
    app.run(debug=True, port=5002)
