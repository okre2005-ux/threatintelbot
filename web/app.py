#!/usr/bin/env python3
"""
ThreatIntelBot - Professional Dashboard
Modern, responsive, real-time threat intelligence dashboard
"""

from flask import Flask, render_template_string, jsonify, request
import sqlite3
import json
from datetime import datetime, timedelta
import os
import platform

app = Flask(__name__)

# Modern HTML/CSS Dashboard with Charts
HTML_TEMPLATE = '''
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>ThreatIntelBot - Security Dashboard</title>
    <script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.0/dist/chart.umd.min.js"></script>
    <script src="https://cdn.jsdelivr.net/npm/chartjs-plugin-datalabels@2.0.0/dist/chartjs-plugin-datalabels.min.js"></script>
    <style>
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }
        
        body {
            font-family: 'Segoe UI', 'Roboto', 'Inter', sans-serif;
            background: linear-gradient(135deg, #0f172a 0%, #1e293b 100%);
            min-height: 100vh;
            color: #f1f5f9;
        }
        
        .container {
            max-width: 1600px;
            margin: 0 auto;
            padding: 20px;
        }
        
        /* Header */
        .header {
            background: rgba(15, 23, 42, 0.8);
            backdrop-filter: blur(10px);
            border-radius: 20px;
            padding: 25px;
            margin-bottom: 30px;
            border: 1px solid rgba(59, 130, 246, 0.3);
            box-shadow: 0 8px 32px rgba(0,0,0,0.3);
        }
        
        .header h1 {
            font-size: 2.5em;
            background: linear-gradient(135deg, #60a5fa, #a78bfa);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            margin-bottom: 10px;
        }
        
        .header p {
            color: #94a3b8;
        }
        
        .status-badge {
            display: inline-block;
            padding: 5px 12px;
            background: rgba(34, 197, 94, 0.2);
            border: 1px solid #22c55e;
            border-radius: 20px;
            font-size: 12px;
            color: #22c55e;
            margin-left: 15px;
        }
        
        /* Stats Grid */
        .stats-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 20px;
            margin-bottom: 30px;
        }
        
        .stat-card {
            background: rgba(30, 41, 59, 0.6);
            backdrop-filter: blur(10px);
            border-radius: 20px;
            padding: 20px;
            border: 1px solid rgba(59, 130, 246, 0.2);
            transition: all 0.3s ease;
        }
        
        .stat-card:hover {
            transform: translateY(-5px);
            border-color: #3b82f6;
            box-shadow: 0 10px 40px rgba(59,130,246,0.2);
        }
        
        .stat-number {
            font-size: 48px;
            font-weight: bold;
            margin-bottom: 10px;
        }
        
        .stat-label {
            font-size: 14px;
            color: #94a3b8;
            text-transform: uppercase;
            letter-spacing: 1px;
        }
        
        .critical { color: #ef4444; }
        .high { color: #f97316; }
        .medium { color: #eab308; }
        .low { color: #22c55e; }
        .total { color: #3b82f6; }
        
        /* Charts Section */
        .charts-section {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(450px, 1fr));
            gap: 20px;
            margin-bottom: 30px;
        }
        
        .chart-card {
            background: rgba(30, 41, 59, 0.6);
            backdrop-filter: blur(10px);
            border-radius: 20px;
            padding: 20px;
            border: 1px solid rgba(59, 130, 246, 0.2);
        }
        
        .chart-card h3 {
            margin-bottom: 20px;
            font-size: 18px;
            color: #cbd5e1;
        }
        
        canvas {
            max-height: 300px;
        }
        
        /* Threats Table */
        .threats-section {
            background: rgba(30, 41, 59, 0.6);
            backdrop-filter: blur(10px);
            border-radius: 20px;
            padding: 20px;
            border: 1px solid rgba(59, 130, 246, 0.2);
            margin-bottom: 30px;
        }
        
        .threats-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 20px;
            flex-wrap: wrap;
            gap: 15px;
        }
        
        .filters {
            display: flex;
            gap: 10px;
        }
        
        select, input {
            background: #1e293b;
            border: 1px solid #334155;
            color: #f1f5f9;
            padding: 8px 15px;
            border-radius: 10px;
            cursor: pointer;
        }
        
        table {
            width: 100%;
            border-collapse: collapse;
        }
        
        th, td {
            padding: 12px;
            text-align: left;
            border-bottom: 1px solid #334155;
        }
        
        th {
            color: #94a3b8;
            font-weight: 600;
            font-size: 12px;
            text-transform: uppercase;
            letter-spacing: 1px;
        }
        
        tr:hover {
            background: rgba(59, 130, 246, 0.1);
        }
        
        .severity-badge {
            display: inline-block;
            padding: 4px 12px;
            border-radius: 20px;
            font-size: 11px;
            font-weight: bold;
            text-transform: uppercase;
        }
        
        .severity-critical {
            background: rgba(239, 68, 68, 0.2);
            color: #ef4444;
            border: 1px solid #ef4444;
        }
        
        .severity-high {
            background: rgba(249, 115, 22, 0.2);
            color: #f97316;
            border: 1px solid #f97316;
        }
        
        .severity-medium {
            background: rgba(234, 179, 8, 0.2);
            color: #eab308;
            border: 1px solid #eab308;
        }
        
        .severity-low {
            background: rgba(34, 197, 94, 0.2);
            color: #22c55e;
            border: 1px solid #22c55e;
        }
        
        .type-badge {
            display: inline-block;
            padding: 4px 12px;
            border-radius: 20px;
            font-size: 11px;
            background: #334155;
            color: #94a3b8;
        }
        
        .value-cell {
            font-family: 'Courier New', monospace;
            font-size: 12px;
            word-break: break-all;
            max-width: 400px;
        }
        
        .refresh-btn {
            background: linear-gradient(135deg, #3b82f6, #8b5cf6);
            border: none;
            color: white;
            padding: 10px 25px;
            border-radius: 25px;
            cursor: pointer;
            font-weight: bold;
            transition: all 0.3s;
        }
        
        .refresh-btn:hover {
            transform: scale(1.05);
            box-shadow: 0 5px 20px rgba(59,130,246,0.4);
        }
        
        .footer {
            text-align: center;
            padding: 20px;
            color: #64748b;
            font-size: 12px;
        }
        
        @keyframes pulse {
            0%, 100% { opacity: 1; }
            50% { opacity: 0.5; }
        }
        
        .live-badge {
            animation: pulse 2s infinite;
        }
        
        @media (max-width: 768px) {
            .charts-section {
                grid-template-columns: 1fr;
            }
            .stats-grid {
                grid-template-columns: repeat(2, 1fr);
            }
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>
                🛡️ ThreatIntelBot 
                <span class="status-badge live-badge">● LIVE</span>
            </h1>
            <p>Automated Threat Intelligence Platform | Real-time Security Monitoring</p>
        </div>
        
        <div class="stats-grid" id="statsGrid">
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
        
        <div class="charts-section">
            <div class="chart-card">
                <h3>📊 Threat Severity Distribution</h3>
                <canvas id="severityChart"></canvas>
            </div>
            <div class="chart-card">
                <h3>📁 Threat Types by Source</h3>
                <canvas id="sourceChart"></canvas>
            </div>
        </div>
        
        <div class="threats-section">
            <div class="threats-header">
                <h3>🚨 Recent Threat Indicators</h3>
                <div class="filters">
                    <select id="severityFilter">
                        <option value="all">All Severities</option>
                        <option value="critical">Critical</option>
                        <option value="high">High</option>
                        <option value="medium">Medium</option>
                        <option value="low">Low</option>
                    </select>
                    <select id="typeFilter">
                        <option value="all">All Types</option>
                        <option value="ip">IP Addresses</option>
                        <option value="domain">Domains</option>
                        <option value="url">URLs</option>
                        <option value="hash">File Hashes</option>
                    </select>
                    <button class="refresh-btn" onclick="refreshData()">🔄 Refresh</button>
                </div>
            </div>
            <div style="overflow-x: auto;">
                <table id="threatsTable">
                    <thead>
                        <tr>
                            <th>Type</th>
                            <th>Indicator</th>
                            <th>Severity</th>
                            <th>Confidence</th>
                            <th>Source</th>
                            <th>Detected</th>
                        </tr>
                    </thead>
                    <tbody id="threatsBody">
                        <tr><td colspan="6" style="text-align: center;">Loading threats...</td></tr>
                    </tbody>
                </table>
            </div>
        </div>
        
        <div class="footer">
            <p>🔍 ThreatIntelBot | Powered by VirusTotal, AbuseIPDB, AlienVault OTX, Google Dorking</p>
            <p>📊 Last updated: <span id="lastUpdate">-</span></p>
        </div>
    </div>
    
    <script>
        let severityChart, sourceChart;
        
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
                document.getElementById('lastUpdate').textContent = new Date().toLocaleTimeString();
                
                // Update charts
                updateSeverityChart(data.stats);
                updateSourceChart(data.sources);
                
                // Update table
                updateThreatsTable(data.threats);
                
            } catch (error) {
                console.error('Error fetching data:', error);
            }
        }
        
        function updateSeverityChart(stats) {
            if (severityChart) severityChart.destroy();
            
            const ctx = document.getElementById('severityChart').getContext('2d');
            severityChart = new Chart(ctx, {
                type: 'doughnut',
                data: {
                    labels: ['Critical', 'High', 'Medium', 'Low'],
                    datasets: [{
                        data: [stats.critical, stats.high, stats.medium, stats.low],
                        backgroundColor: ['#ef4444', '#f97316', '#eab308', '#22c55e'],
                        borderWidth: 0
                    }]
                },
                options: {
                    responsive: true,
                    plugins: {
                        legend: { position: 'bottom', labels: { color: '#f1f5f9' } }
                    }
                }
            });
        }
        
        function updateSourceChart(sources) {
            if (sourceChart) sourceChart.destroy();
            
            const labels = Object.keys(sources);
            const values = Object.values(sources);
            
            const ctx = document.getElementById('sourceChart').getContext('2d');
            sourceChart = new Chart(ctx, {
                type: 'bar',
                data: {
                    labels: labels,
                    datasets: [{
                        label: 'Threats',
                        data: values,
                        backgroundColor: '#3b82f6',
                        borderRadius: 8
                    }]
                },
                options: {
                    responsive: true,
                    plugins: {
                        legend: { display: false }
                    },
                    scales: {
                        y: {
                            beginAtZero: true,
                            grid: { color: '#334155' },
                            ticks: { color: '#94a3b8' }
                        },
                        x: {
                            ticks: { color: '#94a3b8', rotate: 45 }
                        }
                    }
                }
            });
        }
        
        function updateThreatsTable(threats) {
            const severityFilter = document.getElementById('severityFilter').value;
            const typeFilter = document.getElementById('typeFilter').value;
            
            let filtered = threats;
            if (severityFilter !== 'all') {
                filtered = filtered.filter(t => t.severity === severityFilter);
            }
            if (typeFilter !== 'all') {
                filtered = filtered.filter(t => t.type === typeFilter);
            }
            
            const tbody = document.getElementById('threatsBody');
            if (filtered.length === 0) {
                tbody.innerHTML = '<tr><td colspan="6" style="text-align: center;">No threats found</td></tr>';
                return;
            }
            
            tbody.innerHTML = filtered.map(threat => `
                <tr>
                    <td><span class="type-badge">${threat.type.toUpperCase()}</span></td>
                    <td class="value-cell" title="${threat.value}">${threat.value.substring(0, 70)}${threat.value.length > 70 ? '...' : ''}</td>
                    <td><span class="severity-badge severity-${threat.severity}">${threat.severity.toUpperCase()}</span></td>
                    <td>${threat.confidence}%</td>
                    <td>${threat.source}</td>
                    <td>${threat.last_seen.substring(0, 16)}</td>
                </tr>
            `).join('');
        }
        
        // Auto-refresh every 30 seconds
        setInterval(refreshData, 30000);
        
        // Filter listeners
        document.getElementById('severityFilter').addEventListener('change', () => refreshData());
        document.getElementById('typeFilter').addEventListener('change', () => refreshData());
        
        // Initial load
        refreshData();
    </script>
</body>
</html>
'''

def get_dashboard_data():
    """Fetch all dashboard data from database"""
    conn = sqlite3.connect('threat_intel.db')
    cursor = conn.cursor()
    
    # Get stats by severity
    cursor.execute('''
        SELECT severity, COUNT(*) FROM indicators 
        GROUP BY severity
    ''')
    stats = dict(cursor.fetchall())
    
    # Get stats by source
    cursor.execute('''
        SELECT source, COUNT(*) FROM indicators 
        GROUP BY source 
        ORDER BY COUNT(*) DESC
    ''')
    sources = dict(cursor.fetchall())
    
    # Get recent threats
    cursor.execute('''
        SELECT type, value, severity, confidence, source, last_seen
        FROM indicators 
        ORDER BY last_seen DESC 
        LIMIT 100
    ''')
    threats = []
    for row in cursor.fetchall():
        threats.append({
            'type': row[0],
            'value': row[1],
            'severity': row[2],
            'confidence': round(row[3], 1),
            'source': row[4],
            'last_seen': row[5]
        })
    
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
        'threats': threats
    }

@app.route('/')
def dashboard():
    """Render the dashboard"""
    return render_template_string(HTML_TEMPLATE)

@app.route('/api/dashboard')
def api_dashboard():
    """API endpoint for dashboard data"""
    return jsonify(get_dashboard_data())

@app.route('/api/threats')
def api_threats():
    """API endpoint for threats"""
    conn = sqlite3.connect('threat_intel.db')
    cursor = conn.execute('''
        SELECT type, value, severity, confidence, source, last_seen
        FROM indicators 
        ORDER BY last_seen DESC 
        LIMIT 100
    ''')
    threats = [{
        'type': row[0],
        'value': row[1],
        'severity': row[2],
        'confidence': round(row[3], 1),
        'source': row[4],
        'last_seen': row[5]
    } for row in cursor.fetchall()]
    conn.close()
    return jsonify(threats)

@app.route('/api/stats')
def api_stats():
    """API endpoint for statistics"""
    conn = sqlite3.connect('threat_intel.db')
    cursor = conn.execute('SELECT severity, COUNT(*) FROM indicators GROUP BY severity')
    stats = dict(cursor.fetchall())
    conn.close()
    return jsonify({
        'total': sum(stats.values()),
        'critical': stats.get('critical', 0),
        'high': stats.get('high', 0),
        'medium': stats.get('medium', 0),
        'low': stats.get('low', 0)
    })

if __name__ == '__main__':
    print("\n" + "="*60)
    print("🛡️  ThreatIntelBot Professional Dashboard")
    print("="*60)
    print("📊 Dashboard URL: http://localhost:5000")
    print("📡 API Endpoints:")
    print("   - /api/dashboard - Complete dashboard data")
    print("   - /api/threats   - Recent threats")
    print("   - /api/stats     - Statistics only")
    print("="*60)
    print("🚀 Starting server...\n")
    app.run(debug=True, host='0.0.0.0', port=5000)
