from flask import Flask, render_template_string, request, jsonify
import re
import socket
import requests

app = Flask(__name__)

VIRUSTOTAL_API_KEY = "2850c4586c09113b33a0ef4eee81049c4f86173856c98e340c850aac4ce986eb"

def domain_exists(domain):
    """Check if domain actually exists in DNS"""
    try:
        socket.gethostbyname(domain)
        return True
    except socket.gaierror:
        return False

def is_valid_domain_format(domain):
    pattern = r'^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)+$'
    return re.match(pattern, domain) is not None

def check_virustotal(domain):
    if not domain_exists(domain):
        return None
    try:
        url = f"https://www.virustotal.com/api/v3/domains/{domain}"
        headers = {"x-apikey": VIRUSTOTAL_API_KEY}
        response = requests.get(url, headers=headers, timeout=10)
        if response.status_code == 200:
            data = response.json()
            attributes = data.get('data', {}).get('attributes', {})
            stats = attributes.get('last_analysis_stats', {})
            return {'malicious': stats.get('malicious', 0)}
    except:
        pass
    return None

def check_web_security(url):
    """Check for web security issues with proper severity classification"""
    findings = []
    critical_count = 0
    warning_count = 0
    info_count = 0
    
    try:
        if not url.startswith(('http://', 'https://')):
            url = 'http://' + url
        
        response = requests.get(url, timeout=10, verify=False, allow_redirects=True)
        headers = response.headers
        
        # Check for CRITICAL issues (real vulnerabilities)
        
        # 1. Login page over HTTP (CRITICAL)
        if 'login' in url.lower() and url.startswith('http://'):
            findings.append("🔴 CRITICAL: Login page over HTTP - credentials sent insecurely")
            critical_count += 1
        
        # 2. SQL Injection patterns (CRITICAL)
        sql_patterns = ['sql syntax', 'mysql_fetch', 'unclosed quotation', 'odbc driver', 'ora.jdbc']
        for pattern in sql_patterns:
            if pattern.lower() in response.text.lower():
                findings.append("🔴 CRITICAL: Possible SQL Injection vulnerability detected")
                critical_count += 1
                break
        
        # 3. Directory listing (CRITICAL)
        if "Index of /" in response.text:
            findings.append("🔴 CRITICAL: Directory listing enabled - sensitive files exposed")
            critical_count += 1
        
        # Check for WARNING issues (missing security headers - low risk)
        
        # 4. Missing security headers (WARNING - not critical)
        if not headers.get('X-Frame-Options'):
            findings.append("⚠️ Missing X-Frame-Options (clickjacking risk - low severity)")
            warning_count += 1
        
        if not headers.get('X-Content-Type-Options'):
            findings.append("⚠️ Missing X-Content-Type-Options (MIME sniffing risk - low severity)")
            warning_count += 1
        
        # 5. HTTP without HSTS (WARNING)
        if url.startswith('https://') and not headers.get('Strict-Transport-Security'):
            findings.append("⚠️ HTTPS used but HSTS not enabled (can be improved)")
            warning_count += 1
        
        # Check for INFO issues (best practices)
        
        # 6. Missing X-XSS-Protection (INFO - modern browsers use CSP)
        if not headers.get('X-XSS-Protection'):
            findings.append("ℹ️ Missing X-XSS-Protection (modern browsers use CSP instead - low impact)")
            info_count += 1
        
        # 7. Server info exposure (INFO)
        if 'Server' in headers:
            findings.append(f"ℹ️ Server info exposed: {headers['Server']}")
            info_count += 1
        
        # If no issues found
        if critical_count == 0 and warning_count == 0 and info_count == 0:
            findings.append("✅ No security issues detected - Site is secure")
        
    except requests.exceptions.ConnectionError:
        findings.append("❌ Cannot connect to website - Server may be down")
        critical_count += 1
    except Exception as e:
        findings.append(f"⚠️ Scan error: {str(e)[:50]}")
        warning_count += 1
    
    return findings, critical_count, warning_count, info_count

class ThreatAnalyzer:
    def __init__(self):
        self.legitimate_domains = {
            'google.com', 'github.com', 'microsoft.com', 'cloudflare.com',
            'amazon.com', 'apple.com', 'deepseek.com'
        }
        
        self.suspicious_patterns = {
            'typosquatting': ['go0gle', 'g00gle', 'faceb00k', 'micr0soft', 'paypa1', 'amaz0n'],
            'risky_tlds': ['.xyz', '.top', '.club', '.online', '.site', '.win', '.bid', '.loan']
        }
    
    def analyze(self, target):
        result = {
            'target': target,
            'status': 'unknown',
            'status_type': 'info',
            'findings': [],
            'recommendation': ''
        }
        
        clean = target.lower().replace('https://', '').replace('http://', '')
        domain = clean.split('/')[0].split(':')[0]
        
        # STEP 1: Check if valid format
        if not is_valid_domain_format(domain):
            result['status'] = 'INVALID FORMAT'
            result['status_type'] = 'error'
            result['findings'] = [f"❌ '{target}' is not a valid domain name"]
            result['recommendation'] = "Enter a valid domain like example.com"
            return result
        
        # STEP 2: Check if domain EXISTS
        exists = domain_exists(domain)
        
        if not exists:
            result['status'] = 'DOMAIN NOT REGISTERED'
            result['status_type'] = 'info'
            result['findings'] = [f"❌ Domain '{domain}' does NOT exist - Not registered or expired"]
            result['recommendation'] = "No action needed - Domain not registered"
            return result
        
        # STEP 3: Check legitimate domains
        if domain in self.legitimate_domains:
            result['status'] = 'SAFE - LEGITIMATE DOMAIN'
            result['status_type'] = 'safe'
            result['findings'] = [f"✅ {domain} is a legitimate, known safe domain"]
            # Still check web security for informational purposes
            web_findings, critical, warning, info = check_web_security(target)
            if web_findings and critical == 0:
                result['findings'].extend(web_findings[:2])  # Show only first 2 findings
            result['recommendation'] = "No action needed - Domain is legitimate"
            return result
        
        # STEP 4: Check subdomain attack (Phishing)
        for legit in self.legitimate_domains:
            if legit in domain and not domain.endswith(legit):
                result['status'] = 'THREAT - PHISHING DOMAIN'
                result['status_type'] = 'threat'
                result['findings'] = [f"🔴 CRITICAL: '{domain}' impersonates {legit} - This is a phishing attempt"]
                result['recommendation'] = "BLOCK IMMEDIATELY - Confirmed phishing domain"
                return result
        
        # STEP 5: Check typosquatting
        for pattern in self.suspicious_patterns['typosquatting']:
            if pattern in domain:
                result['status'] = 'THREAT - TYPOSQUATTING'
                result['status_type'] = 'threat'
                result['findings'] = [f"⚠️ '{domain}' contains typo of popular domain - Potential phishing"]
                result['recommendation'] = "BLOCK - Typosquatting domain used for phishing"
                return result
        
        # STEP 6: Check VirusTotal
        vt = check_virustotal(domain)
        if vt and vt['malicious'] > 0:
            result['status'] = 'THREAT - CONFIRMED MALICIOUS'
            result['status_type'] = 'threat'
            result['findings'] = [f"🔴 VirusTotal: {vt['malicious']} security vendors flagged this domain as MALICIOUS"]
            result['recommendation'] = "BLOCK IMMEDIATELY - Confirmed malicious by multiple sources"
            return result
        
        # STEP 7: Check risky TLD
        for tld in self.suspicious_patterns['risky_tlds']:
            if domain.endswith(tld):
                result['status'] = 'SUSPICIOUS - RISKY TLD'
                result['status_type'] = 'warning'
                result['findings'] = [f"⚠️ Domain uses risky TLD '{tld}' - Commonly abused by attackers"]
                result['recommendation'] = "MONITOR - Investigate before trusting"
                # Continue to check web security
                break
        
        # STEP 8: Web Security Scan (with severity classification)
        web_findings, critical_count, warning_count, info_count = check_web_security(target)
        
        if web_findings:
            # Determine status based on severity
            if critical_count > 0:
                result['status'] = 'CRITICAL SECURITY ISSUES'
                result['status_type'] = 'threat'
                result['recommendation'] = "IMMEDIATE ACTION REQUIRED - Critical vulnerabilities found"
            elif warning_count > 0:
                result['status'] = 'SECURITY IMPROVEMENTS NEEDED'
                result['status_type'] = 'warning'
                result['recommendation'] = "Review and fix security headers - Low risk issues"
            elif info_count > 0:
                result['status'] = 'MINOR CONFIGURATION NOTES'
                result['status_type'] = 'info'
                result['recommendation'] = "Optional improvements - No immediate action needed"
            else:
                result['status'] = 'SECURE - NO ISSUES'
                result['status_type'] = 'safe'
                result['recommendation'] = "Domain is secure - No action needed"
            
            result['findings'].extend(web_findings)
        else:
            result['status'] = 'SECURE - NO ISSUES'
            result['status_type'] = 'safe'
            result['findings'] = [f"✅ Domain '{domain}' is registered and appears secure"]
            result['recommendation'] = "No action needed - Domain is safe"
        
        return result

analyzer = ThreatAnalyzer()

# HTML Template
HTML_TEMPLATE = '''
<!DOCTYPE html>
<html>
<head>
    <title>ThreatIntelBot</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: 'Segoe UI', monospace;
            background: linear-gradient(135deg, #0a0f1a 0%, #0d1117 100%);
            color: white;
            min-height: 100vh;
        }
        .container { max-width: 1000px; margin: 0 auto; padding: 40px 20px; }
        .header { text-align: center; margin-bottom: 40px; }
        .logo { font-size: 36px; font-weight: 800; background: linear-gradient(135deg, #60a5fa, #a78bfa); -webkit-background-clip: text; -webkit-text-fill-color: transparent; }
        .subtitle { color: #64748b; margin-top: 10px; }
        .search-box {
            background: rgba(30, 41, 59, 0.5);
            backdrop-filter: blur(10px);
            border-radius: 20px;
            padding: 8px;
            border: 1px solid rgba(59, 130, 246, 0.3);
            margin-bottom: 20px;
        }
        .search-box input {
            width: 70%;
            padding: 18px 24px;
            background: transparent;
            border: none;
            color: white;
            font-family: monospace;
            font-size: 14px;
        }
        .search-box input:focus { outline: none; }
        .search-box button {
            width: 28%;
            padding: 18px 24px;
            background: linear-gradient(135deg, #3b82f6, #8b5cf6);
            border: none;
            color: white;
            font-weight: bold;
            cursor: pointer;
            border-radius: 16px;
        }
        .examples { text-align: center; font-size: 12px; color: #64748b; margin-bottom: 30px; }
        .example-link { color: #60a5fa; cursor: pointer; text-decoration: underline; margin: 0 5px; }
        .result-card {
            background: rgba(30, 41, 59, 0.6);
            backdrop-filter: blur(10px);
            border-radius: 20px;
            padding: 30px;
            border: 1px solid rgba(59, 130, 246, 0.3);
        }
        .status-badge {
            display: inline-block;
            padding: 8px 20px;
            border-radius: 30px;
            font-weight: bold;
            margin-bottom: 20px;
        }
        .status-threat { background: #ef4444; }
        .status-safe { background: #22c55e; }
        .status-warning { background: #eab308; color: black; }
        .status-error { background: #6b7280; }
        .status-info { background: #3b82f6; }
        .target-display {
            font-family: monospace;
            background: rgba(0,0,0,0.3);
            padding: 10px;
            border-radius: 10px;
            margin-bottom: 20px;
        }
        .findings-list { list-style: none; }
        .findings-list li {
            padding: 8px;
            margin: 5px 0;
            font-family: monospace;
            font-size: 13px;
            white-space: pre-wrap;
        }
        .footer { text-align: center; padding: 40px; color: #64748b; font-size: 12px; }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <div class="logo">🛡️ ThreatIntelBot</div>
            <div class="subtitle">Domain Reputation + Web Security Scanner</div>
        </div>
        
        <div class="search-box">
            <input type="text" id="targetInput" placeholder="Enter domain (example.com)">
            <button onclick="analyze()">Analyze →</button>
        </div>
        
        <div class="examples">
            Try:
            <span class="example-link" onclick="setExample('google.com')">google.com</span> |
            <span class="example-link" onclick="setExample('testaspnet.vulnweb.com')">testaspnet.vulnweb.com</span> |
            <span class="example-link" onclick="setExample('go0gle.com')">go0gle.com</span> |
            <span class="example-link" onclick="setExample('binu.com')">binu.com</span>
        </div>
        
        <div id="result"></div>
        
        <div class="footer">
            Powered by VirusTotal • Web Security Scanner • OSINT Framework
        </div>
    </div>
    
    <script>
        function setExample(target) {
            document.getElementById('targetInput').value = target;
            analyze();
        }
        
        async function analyze() {
            const target = document.getElementById('targetInput').value.trim();
            if (!target) { alert('Please enter a domain'); return; }
            
            const resultDiv = document.getElementById('result');
            resultDiv.innerHTML = '<div class="result-card" style="text-align:center">🔍 Analyzing domain...</div>';
            
            try {
                const response = await fetch('/analyze', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ target: target })
                });
                const data = await response.json();
                
                let badgeClass = '';
                if (data.status_type === 'threat') badgeClass = 'status-threat';
                else if (data.status_type === 'safe') badgeClass = 'status-safe';
                else if (data.status_type === 'warning') badgeClass = 'status-warning';
                else if (data.status_type === 'info') badgeClass = 'status-info';
                else badgeClass = 'status-error';
                
                let findingsHtml = '';
                if (data.findings) {
                    data.findings.forEach(f => {
                        findingsHtml += `<li>${escapeHtml(f)}</li>`;
                    });
                }
                
                resultDiv.innerHTML = `
                    <div class="result-card">
                        <div><span class="status-badge ${badgeClass}">${escapeHtml(data.status)}</span></div>
                        <div class="target-display">🎯 Target: <strong>${escapeHtml(data.target)}</strong></div>
                        <ul class="findings-list">${findingsHtml}</ul>
                        ${data.recommendation ? `<div style="margin-top: 15px; padding: 10px; background: rgba(0,0,0,0.3); border-radius: 10px;"><strong>💡 Recommendation:</strong> ${escapeHtml(data.recommendation)}</div>` : ''}
                    </div>
                `;
            } catch (error) {
                resultDiv.innerHTML = `<div class="result-card" style="color:#ef4444">Error: ${error.message}</div>`;
            }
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
    print("🛡️ ThreatIntelBot - Complete Security Scanner")
    print("="*60)
    print("\n✅ Fixed severity classification:")
    print("   • Missing security headers → MINOR ISSUES (not vulnerabilities)")
    print("   • SQL injection → CRITICAL")
    print("   • Phishing/typosquatting → THREAT")
    print("   • Login over HTTP → CRITICAL")
    print("\n🌐 http://localhost:5000")
    print("="*60)
    app.run(debug=True, host='0.0.0.0', port=5000)
