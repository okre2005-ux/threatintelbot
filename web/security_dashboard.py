#!/usr/bin/env python3
"""
ThreatIntelBot - Security Check Dashboard
Working version with all fixes
"""

from flask import Flask, render_template_string, request, jsonify
import subprocess
import sqlite3
import os
import re

app = Flask(__name__)

HTML = '''
<!DOCTYPE html>
<html>
<head>
    <title>ThreatIntelBot - Security Check</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: 'Segoe UI', monospace;
            background: linear-gradient(135deg, #0f0c29, #302b63, #24243e);
            color: #fff;
            padding: 20px;
            min-height: 100vh;
        }
        .container { max-width: 1000px; margin: 0 auto; }
        h1 { text-align: center; margin-bottom: 20px; color: #00ffcc; }
        h3 { color: #00ffcc; margin-bottom: 15px; }
        
        .card {
            background: rgba(255,255,255,0.1);
            backdrop-filter: blur(10px);
            border-radius: 15px;
            padding: 25px;
            margin-bottom: 25px;
            border: 1px solid rgba(0,255,255,0.3);
        }
        
        .input-group {
            display: flex;
            gap: 15px;
            margin: 15px 0;
        }
        
        input {
            flex: 1;
            padding: 12px 20px;
            background: #1a1f2e;
            border: 1px solid #00ffcc;
            color: #fff;
            border-radius: 8px;
            font-size: 14px;
            font-family: monospace;
        }
        
        button {
            background: linear-gradient(135deg, #00ffcc, #0066ff);
            border: none;
            padding: 12px 30px;
            border-radius: 8px;
            cursor: pointer;
            font-weight: bold;
        }
        
        .result-box {
            background: #0a0c10;
            border-radius: 10px;
            padding: 20px;
            font-family: 'Courier New', monospace;
            font-size: 13px;
            white-space: pre-wrap;
            max-height: 400px;
            overflow-y: auto;
            border-left: 4px solid #00ffcc;
        }
        
        .status-ok { color: #00ff00; }
        .status-warning { color: #ffaa00; }
        .status-error { color: #ff4444; }
        .status-info { color: #00ffcc; }
        
        .example-btn {
            display: inline-block;
            background: rgba(0,255,255,0.2);
            border: 1px solid #00ffcc;
            padding: 5px 12px;
            border-radius: 20px;
            font-size: 12px;
            cursor: pointer;
            margin: 5px;
        }
        
        .example-btn:hover {
            background: rgba(0,255,255,0.4);
        }
        
        .loader {
            text-align: center;
            padding: 20px;
            color: #00ffcc;
        }
    </style>
</head>
<body>
    <div class="container">
        <h1>🛡️ ThreatIntelBot - Security Check</h1>
        
        <div class="card">
            <h3>🔍 Domain / IP Security Check</h3>
            <div class="input-group">
                <input type="text" id="target" placeholder="Enter domain or IP (e.g., google.com, 8.8.8.8)">
                <button onclick="runCheck()">🔍 CHECK</button>
            </div>
            <div>
                <span style="color:#888;">Try examples:</span>
                <span class="example-btn" onclick="setTarget('fe80dd1ca024e78c1e2f0c0dd0c37367.com')">Malicious Domain</span>
                <span class="example-btn" onclick="setTarget('google.com')">Google.com</span>
                <span class="example-btn" onclick="setTarget('8.8.8.8')">8.8.8.8</span>
            </div>
        </div>
        
        <div class="card">
            <h3>📊 Check Results</h3>
            <div id="result" class="result-box">
                <div class="status-info">Enter a domain or IP above to start security check...</div>
            </div>
        </div>
        
        <div class="card">
            <h3>📈 Database Summary</h3>
            <div id="summary" class="result-box">
                <div class="loader">Loading database stats...</div>
            </div>
        </div>
    </div>
    
    <script>
        async function runCheck() {
            const target = document.getElementById('target').value;
            if (!target) {
                alert('Please enter a domain or IP');
                return;
            }
            
            const resultDiv = document.getElementById('result');
            resultDiv.innerHTML = '<div class="loader">🔍 Scanning ' + target + '... (this may take 10-15 seconds)</div>';
            
            try {
                const response = await fetch('/api/check', {
                    method: 'POST',
                    headers: {'Content-Type': 'application/json'},
                    body: JSON.stringify({target: target})
                });
                const data = await response.json();
                
                if (data.output) {
                    resultDiv.innerHTML = formatOutput(data.output);
                } else if (data.error) {
                    resultDiv.innerHTML = '<div class="status-error">❌ Error: ' + data.error + '</div>';
                } else {
                    resultDiv.innerHTML = '<div class="status-warning">⚠️ No results returned</div>';
                }
            } catch (error) {
                resultDiv.innerHTML = '<div class="status-error">❌ Connection error: ' + error + '</div>';
            }
        }
        
        function formatOutput(text) {
            let html = '';
            const lines = text.split('\n');
            
            for (let line of lines) {
                if (line.includes('✅')) {
                    html += `<div class="status-ok">${escapeHtml(line)}</div>`;
                } else if (line.includes('⚠️')) {
                    html += `<div class="status-warning">${escapeHtml(line)}</div>`;
                } else if (line.includes('❌')) {
                    html += `<div class="status-error">${escapeHtml(line)}</div>`;
                } else if (line.includes('CRITICAL')) {
                    html += `<div style="color:#ff4444; font-weight:bold;">${escapeHtml(line)}</div>`;
                } else if (line.trim()) {
                    html += `<div>${escapeHtml(line)}</div>`;
                }
            }
            return html || '<div>✅ Check completed</div>';
        }
        
        function escapeHtml(text) {
            const div = document.createElement('div');
            div.textContent = text;
            return div.innerHTML;
        }
        
        function setTarget(value) {
            document.getElementById('target').value = value;
            runCheck();
        }
        
        async function loadSummary() {
            try {
                const response = await fetch('/api/summary');
                const data = await response.json();
                const summaryDiv = document.getElementById('summary');
                summaryDiv.innerHTML = `
                    <div class="status-info">📊 Total Threats: ${data.total}</div>
                    <div style="color:#ff4444;">🔴 Critical: ${data.critical}</div>
                    <div style="color:#ff8800;">🟠 High: ${data.high}</div>
                    <div style="color:#ffcc00;">🟡 Medium: ${data.medium}</div>
                    <div style="color:#00ff00;">🟢 Low: ${data.low}</div>
                    <div class="status-info">📡 Sources: ${data.sources}</div>
                    <div class="status-info">🕐 Last Updated: ${data.last_updated || 'Never'}</div>
                `;
            } catch (error) {
                document.getElementById('summary').innerHTML = '<div class="status-error">Database not found. Run: python main.py --once</div>';
            }
        }
        
        // Load immediately
        loadSummary();
        setInterval(loadSummary, 30000);
    </script>
</body>
</html>
'''

@app.route('/')
def index():
    return render_template_string(HTML)

@app.route('/api/check', methods=['POST'])
def check():
    data = request.json
    target = data.get('target', '').strip()
    
    if not target:
        return jsonify({'error': 'No target provided'})
    
    try:
        # Check if it's an IP or domain
        ip_pattern = re.compile(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$')
        
        if ip_pattern.match(target):
            result = subprocess.run(['python', 'security_check.py', '--ip', target], capture_output=True, text=True, timeout=30)
        else:
            result = subprocess.run(['python', 'security_check.py', '--domain', target], capture_output=True, text=True, timeout=30)
        
        output = result.stdout + result.stderr
        return jsonify({'output': output})
    except Exception as e:
        return jsonify({'error': str(e)})

@app.route('/api/summary')
def summary():
    try:
        conn = sqlite3.connect('threat_intel.db')
        cursor = conn.cursor()
        
        cursor.execute('SELECT COUNT(*) FROM indicators')
        total = cursor.fetchone()[0]
        
        cursor.execute("SELECT COUNT(*) FROM indicators WHERE severity='critical'")
        critical = cursor.fetchone()[0]
        
        cursor.execute("SELECT COUNT(*) FROM indicators WHERE severity='high'")
        high = cursor.fetchone()[0]
        
        cursor.execute("SELECT COUNT(*) FROM indicators WHERE severity='medium'")
        medium = cursor.fetchone()[0]
        
        cursor.execute("SELECT COUNT(*) FROM indicators WHERE severity='low'")
        low = cursor.fetchone()[0]
        
        cursor.execute('SELECT COUNT(DISTINCT source) FROM indicators')
        sources = cursor.fetchone()[0]
        
        cursor.execute('SELECT MAX(last_seen) FROM indicators')
        last = cursor.fetchone()[0]
        
        conn.close()
        
        return jsonify({
            'total': total,
            'critical': critical,
            'high': high,
            'medium': medium,
            'low': low,
            'sources': sources,
            'last_updated': last[:16] if last else None
        })
    except Exception as e:
        return jsonify({
            'total': 0,
            'critical': 0,
            'high': 0,
            'medium': 0,
            'low': 0,
            'sources': 0,
            'last_updated': None
        })

if __name__ == '__main__':
    print("\n" + "="*60)
    print("🛡️ ThreatIntelBot - Security Check Dashboard")
    print("="*60)
    print("📊 Dashboard: http://localhost:5003")
    print("🔍 Enter a domain/IP to check security")
    print("="*60 + "\n")
    app.run(debug=True, host='0.0.0.0', port=5003)