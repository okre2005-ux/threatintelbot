#!/usr/bin/env python3
"""
Dorking Dashboard - View all Google Dorking findings
"""

import sqlite3
import json
from datetime import datetime
from flask import Flask, render_template_string, jsonify

app = Flask(__name__)

DORKING_DASHBOARD = '''
<!DOCTYPE html>
<html>
<head>
    <title>Google Dorking Dashboard</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: 'Segoe UI', monospace;
            background: #0f172a;
            color: #f1f5f9;
            padding: 20px;
        }
        .container { max-width: 1400px; margin: 0 auto; }
        h1 { color: #60a5fa; margin-bottom: 10px; }
        .stats {
            display: grid;
            grid-template-columns: repeat(4, 1fr);
            gap: 20px;
            margin: 20px 0;
        }
        .stat-card {
            background: #1e293b;
            padding: 20px;
            border-radius: 10px;
            text-align: center;
        }
        .stat-number { font-size: 36px; font-weight: bold; }
        .critical { color: #ef4444; }
        .high { color: #f97316; }
        .medium { color: #eab308; }
        .low { color: #22c55e; }
        table {
            width: 100%;
            border-collapse: collapse;
            background: #1e293b;
            border-radius: 10px;
            overflow: hidden;
        }
        th, td {
            padding: 12px;
            text-align: left;
            border-bottom: 1px solid #334155;
        }
        th { background: #334155; color: #94a3b8; }
        .severity-critical { color: #ef4444; font-weight: bold; }
        .severity-high { color: #f97316; font-weight: bold; }
        .severity-medium { color: #eab308; }
        .url-cell {
            font-family: monospace;
            font-size: 12px;
            word-break: break-all;
        }
        .badge {
            display: inline-block;
            padding: 2px 8px;
            border-radius: 12px;
            font-size: 11px;
            background: #334155;
        }
    </style>
</head>
<body>
    <div class="container">
        <h1>🔍 Google Dorking Intelligence Dashboard</h1>
        <p>Exposed systems, credentials, and vulnerabilities found via Google dorks</p>
        
        <div class="stats">
            <div class="stat-card">
                <div class="stat-number" id="total">-</div>
                <div>Total Findings</div>
            </div>
            <div class="stat-card">
                <div class="stat-number critical" id="critical">-</div>
                <div>Critical</div>
            </div>
            <div class="stat-card">
                <div class="stat-number high" id="high">-</div>
                <div>High</div>
            </div>
            <div class="stat-card">
                <div class="stat-number medium" id="medium">-</div>
                <div>Medium</div>
            </div>
        </div>
        
        <h2>📋 Dorking Findings</h2>
        <div style="overflow-x: auto;">
            <table id="findingsTable">
                <thead>
                    <tr>
                        <th>Severity</th>
                        <th>URL/Indicator</th>
                        <th>Confidence</th>
                        <th>Tags</th>
                        <th>Detected</th>
                    </tr>
                </thead>
                <tbody id="findingsBody"></tbody>
            </table>
        </div>
    </div>
    
    <script>
        async function loadFindings() {
            const response = await fetch('/api/dorking');
            const data = await response.json();
            
            document.getElementById('total').textContent = data.total;
            document.getElementById('critical').textContent = data.critical;
            document.getElementById('high').textContent = data.high;
            document.getElementById('medium').textContent = data.medium;
            
            const tbody = document.getElementById('findingsBody');
            tbody.innerHTML = data.findings.map(f => `
                <tr>
                    <td class="severity-${f.severity}">${f.severity.toUpperCase()}</td>
                    <td class="url-cell"><a href="${f.url}" target="_blank" style="color:#60a5fa">${f.url.substring(0, 80)}${f.url.length > 80 ? '...' : ''}</a></td>
                    <td>${f.confidence}%</td>
                    <td><span class="badge">${f.tags || 'exposed'}</span></td>
                    <td>${f.detected.substring(0, 16)}</td>
                </tr>
            `).join('');
        }
        
        loadFindings();
        setInterval(loadFindings, 30000);
    </script>
</body>
</html>
'''

@app.route('/dorking')
def dorking_dashboard():
    return render_template_string(DORKING_DASHBOARD)

@app.route('/api/dorking')
def api_dorking():
    conn = sqlite3.connect('threat_intel.db')
    cursor = conn.execute('''
        SELECT value, severity, confidence, tags, last_seen
        FROM indicators 
        WHERE source = 'google_dorking'
        ORDER BY 
            CASE severity
                WHEN 'critical' THEN 1
                WHEN 'high' THEN 2
                WHEN 'medium' THEN 3
                WHEN 'low' THEN 4
            END,
            confidence DESC
    ''')
    
    findings = []
    critical = high = medium = 0
    
    for row in cursor.fetchall():
        findings.append({
            'url': row[0],
            'severity': row[1],
            'confidence': round(row[2], 1),
            'tags': row[3],
            'detected': row[4]
        })
        
        if row[1] == 'critical': critical += 1
        elif row[1] == 'high': high += 1
        elif row[1] == 'medium': medium += 1
    
    conn.close()
    
    return jsonify({
        'total': len(findings),
        'critical': critical,
        'high': high,
        'medium': medium,
        'findings': findings
    })

if __name__ == '__main__':
    app.run(debug=True, port=5001)
