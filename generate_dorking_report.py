#!/usr/bin/env python3
"""
Generate report specifically for Google Dorking findings
"""

import sqlite3
from datetime import datetime

def generate_dorking_report():
    """Generate report of exposed findings"""
    conn = sqlite3.connect('threat_intel.db')
    cursor = conn.cursor()
    
    # Get all Google Dorking findings
    cursor.execute('''
        SELECT type, value, severity, confidence, additional_info, last_seen
        FROM indicators 
        WHERE source = 'google_dorking'
        ORDER BY severity DESC, confidence DESC
    ''')
    
    findings = cursor.fetchall()
    
    # Get summary by category
    cursor.execute('''
        SELECT json_extract(additional_info, '$.category'), COUNT(*)
        FROM indicators 
        WHERE source = 'google_dorking'
        GROUP BY json_extract(additional_info, '$.category')
    ''')
    categories = cursor.fetchall()
    
    conn.close()
    
    # Generate report
    filename = f"dorking_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
    
    with open(filename, 'w', encoding='utf-8') as f:
        f.write("="*80 + "\n")
        f.write("GOOGLE DORKING SECURITY AUDIT REPORT\n")
        f.write("="*80 + "\n")
        f.write(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n")
        
        f.write("EXECUTIVE SUMMARY\n")
        f.write("-"*40 + "\n")
        f.write(f"Total Exposed Findings: {len(findings)}\n\n")
        
        f.write("FINDINGS BY CATEGORY\n")
        f.write("-"*40 + "\n")
        for category, count in categories:
            f.write(f"  {category}: {count} findings\n")
        f.write("\n")
        
        f.write("CRITICAL EXPOSURES (Immediate Action Required)\n")
        f.write("-"*40 + "\n")
        for finding in findings:
            if finding[2] == 'critical':
                f.write(f"\n📌 {finding[1]}\n")
                f.write(f"   Type: {finding[0].upper()}\n")
                f.write(f"   Severity: {finding[2].upper()}\n")
                f.write(f"   Confidence: {finding[3]}%\n")
                
                # Parse additional info
                import json
                info = json.loads(finding[4]) if finding[4] else {}
                if info.get('title'):
                    f.write(f"   Title: {info['title']}\n")
                if info.get('description'):
                    f.write(f"   Description: {info['description'][:200]}\n")
                if info.get('dork_used'):
                    f.write(f"   Found via: {info['dork_used']}\n")
                f.write("\n")
        
        f.write("\n" + "="*80 + "\n")
        f.write("RECOMMENDATIONS:\n")
        f.write("1. Review all critical exposures immediately\n")
        f.write("2. Secure exposed sensitive information\n")
        f.write("3. Implement proper access controls\n")
        f.write("4. Remove sensitive data from public access\n")
        f.write("5. Conduct regular security audits\n")
        f.write("="*80 + "\n")
    
    print(f"✅ Google Dorking Report generated: {filename}")
    return filename

if __name__ == '__main__':
    filename = generate_dorking_report()
    print(f"\n📄 Open the report: {filename}")
    print(f"📊 Use: notepad {filename}")
