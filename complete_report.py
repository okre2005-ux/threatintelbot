#!/usr/bin/env python3
"""
Complete Threat Intelligence Report
"""

import sqlite3
from datetime import datetime

def generate_complete_report():
    conn = sqlite3.connect('threat_intel.db')
    
    # Get all threats
    cursor = conn.execute('''
        SELECT type, value, severity, confidence, source, last_seen
        FROM indicators
        ORDER BY 
            CASE severity
                WHEN 'critical' THEN 1
                WHEN 'high' THEN 2
                WHEN 'medium' THEN 3
                WHEN 'low' THEN 4
            END,
            confidence DESC
    ''')
    
    threats = cursor.fetchall()
    
    # Get stats
    cursor = conn.execute('SELECT severity, COUNT(*) FROM indicators GROUP BY severity')
    stats = dict(cursor.fetchall())
    
    filename = f"threat_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
    
    with open(filename, 'w', encoding='utf-8') as f:
        f.write("="*80 + "\n")
        f.write("THREATINTELBOT - COMPLETE THREAT INTELLIGENCE REPORT\n")
        f.write("="*80 + "\n")
        f.write(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n")
        
        f.write("EXECUTIVE SUMMARY\n")
        f.write("-"*40 + "\n")
        f.write(f"Total Threats Detected: {len(threats)}\n")
        f.write(f"🔴 Critical: {stats.get('critical', 0)}\n")
        f.write(f"🟠 High: {stats.get('high', 0)}\n")
        f.write(f"🟡 Medium: {stats.get('medium', 0)}\n")
        f.write(f"🟢 Low: {stats.get('low', 0)}\n\n")
        
        f.write("CRITICAL THREATS (IMMEDIATE ACTION)\n")
        f.write("-"*40 + "\n")
        critical = [t for t in threats if t[2] == 'critical']
        for t in critical:
            f.write(f"\n🔴 [{t[0].upper()}] {t[1]}\n")
            f.write(f"   Confidence: {t[3]}% | Source: {t[4]}\n")
            f.write(f"   Detected: {t[5]}\n")
        
        f.write("\nHIGH SEVERITY THREATS\n")
        f.write("-"*40 + "\n")
        high = [t for t in threats if t[2] == 'high']
        for t in high[:10]:
            f.write(f"\n🟠 [{t[0].upper()}] {t[1]}\n")
            f.write(f"   Confidence: {t[3]}% | Source: {t[4]}\n")
        
        f.write("\nGOOGLE DORKING FINDINGS\n")
        f.write("-"*40 + "\n")
        dorking = [t for t in threats if t[4] == 'google_dorking']
        for t in dorking:
            f.write(f"\n🔍 {t[1]}\n")
            f.write(f"   Severity: {t[2].upper()} | Confidence: {t[3]}%\n")
        
        f.write("\n" + "="*80 + "\n")
        f.write("RECOMMENDATIONS:\n")
        f.write("1. IMMEDIATELY investigate and secure critical exposures\n")
        f.write("2. Remove publicly accessible database backups\n")
        f.write("3. Implement IP whitelisting for admin panels\n")
        f.write("4. Add authentication to exposed camera feeds\n")
        f.write("5. Block malicious IPs from threat feeds\n")
        f.write("="*80 + "\n")
    
    print(f"✅ Complete report generated: {filename}")
    conn.close()
    return filename

generate_complete_report()
