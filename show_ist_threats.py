#!/usr/bin/env python3
"""
Simple Threat Viewer with IST Time
"""

import sqlite3
from datetime import datetime, timedelta

IST_OFFSET = timedelta(hours=5, minutes=30)

def show_ist_threats():
    conn = sqlite3.connect('threat_intel.db')
    
    # Get all threats
    cursor = conn.execute('''
        SELECT type, value, severity, confidence, source, last_seen 
        FROM indicators 
        ORDER BY last_seen DESC
    ''')
    
    threats = cursor.fetchall()
    
    # Current IST time
    current_ist = datetime.utcnow() + IST_OFFSET
    
    print('\n' + '='*80)
    print(f'🛡️ THREATINTELBOT - THREAT INTELLIGENCE DASHBOARD')
    print(f'📅 Current IST Time: {current_ist.strftime("%Y-%m-%d %H:%M:%S")}')
    print('='*80)
    
    # Count by severity
    severity_count = {'critical': 0, 'high': 0, 'medium': 0, 'low': 0}
    for t in threats:
        severity_count[t[2]] = severity_count.get(t[2], 0) + 1
    
    print(f'\n📊 STATISTICS:')
    print(f'   Total Threats: {len(threats)}')
    print(f'   🔴 Critical: {severity_count["critical"]}')
    print(f'   🟠 High: {severity_count["high"]}')
    print(f'   🟡 Medium: {severity_count["medium"]}')
    print(f'   🟢 Low: {severity_count["low"]}')
    
    # Show recent threats
    print(f'\n📋 RECENT THREATS (Last 15):')
    print('-'*80)
    
    for t in threats[:15]:
        sev_icon = {'critical': '🔴', 'high': '🟠', 'medium': '🟡', 'low': '🟢'}.get(t[2], '⚪')
        time_str = t[5][:19] if t[5] else 'Unknown'
        print(f'{sev_icon} [{t[0].upper():6}] {t[1][:50]:50} | {t[2].upper():8} | {time_str}')
    
    conn.close()
    print('\n' + '='*80)

if __name__ == '__main__':
    show_ist_threats()
