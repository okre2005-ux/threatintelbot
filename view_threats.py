import sqlite3
from datetime import datetime

def view_threats():
    """Display all collected threat indicators"""
    conn = sqlite3.connect('threat_intel.db')
    cursor = conn.execute('''
        SELECT type, value, severity, confidence, source, last_seen 
        FROM indicators 
        ORDER BY last_seen DESC
    ''')
    
    print('\n' + '='*120)
    print('THREAT INTELLIGENCE COLLECTED BY YOUR BOT')
    print('='*120)
    print(f"{'TYPE':12} | {'VALUE':55} | {'SEVERITY':10} | {'CONFIDENCE':10} | {'SOURCE':20}")
    print('-'*120)
    
    count = 0
    for row in cursor.fetchall():
        indicator_type = row[0].upper()
        value = row[1][:55] if len(row[1]) > 55 else row[1]
        severity = row[2].upper()
        confidence = f"{row[3]:5.1f}%"
        source = row[4][:20]
        
        # Add color coding for severity
        severity_display = severity
        if severity == 'CRITICAL':
            severity_display = f'🔴 {severity}'
        elif severity == 'HIGH':
            severity_display = f'🟠 {severity}'
        elif severity == 'MEDIUM':
            severity_display = f'🟡 {severity}'
        elif severity == 'LOW':
            severity_display = f'🟢 {severity}'
        
        print(f"{indicator_type:12} | {value:55} | {severity_display:10} | {confidence:10} | {source:20}")
        count += 1
    
    print('-'*120)
    print(f'Total Threats Displayed: {count}')
    conn.close()

def show_statistics():
    """Show threat statistics"""
    conn = sqlite3.connect('threat_intel.db')
    
    # Total count
    cursor = conn.execute('SELECT COUNT(*) FROM indicators')
    total = cursor.fetchone()[0]
    
    # Count by type
    cursor = conn.execute('SELECT type, COUNT(*) FROM indicators GROUP BY type')
    by_type = cursor.fetchall()
    
    # Count by severity
    cursor = conn.execute('SELECT severity, COUNT(*) FROM indicators GROUP BY severity')
    by_severity = cursor.fetchall()
    
    # Count by source
    cursor = conn.execute('SELECT source, COUNT(*) FROM indicators GROUP BY source')
    by_source = cursor.fetchall()
    
    print('\n' + '='*50)
    print('📊 THREAT INTELLIGENCE STATISTICS')
    print('='*50)
    print(f'Total Indicators: {total}')
    
    print('\n📁 By Type:')
    for type_name, count in by_type:
        print(f'   {type_name.upper()}: {count}')
    
    print('\n⚠️  By Severity:')
    severity_icons = {'critical': '🔴', 'high': '🟠', 'medium': '🟡', 'low': '🟢'}
    for severity, count in by_severity:
        icon = severity_icons.get(severity.lower(), '⚪')
        print(f'   {icon} {severity.upper()}: {count}')
    
    print('\n📡 By Source:')
    for source, count in by_source:
        print(f'   {source}: {count}')
    
    print('='*50)
    conn.close()

if __name__ == '__main__':
    show_statistics()
    view_threats()
