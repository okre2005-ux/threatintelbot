import sqlite3
import os

def clear_screen():
    """Clear the console screen"""
    os.system('cls' if os.name == 'nt' else 'clear')

def show_dashboard():
    """Display a real-time threat dashboard"""
    clear_screen()
    conn = sqlite3.connect('threat_intel.db')
    
    print('╔' + '='*78 + '╗')
    print('║' + ' '*28 + 'THREATINTELBOT DASHBOARD' + ' '*28 + '║')
    print('╚' + '='*78 + '╝')
    
    # Get total counts
    cursor = conn.execute('SELECT COUNT(*) FROM indicators')
    total = cursor.fetchone()[0]
    
    cursor = conn.execute('SELECT COUNT(*) FROM indicators WHERE severity = "critical"')
    critical = cursor.fetchone()[0]
    
    cursor = conn.execute('SELECT COUNT(*) FROM indicators WHERE severity = "high"')
    high = cursor.fetchone()[0]
    
    cursor = conn.execute('SELECT COUNT(*) FROM indicators WHERE severity = "medium"')
    medium = cursor.fetchone()[0]
    
    cursor = conn.execute('SELECT COUNT(*) FROM indicators WHERE severity = "low"')
    low = cursor.fetchone()[0]
    
    # Show statistics
    print(f'\n📊 TOTAL THREATS: {total}')
    print('\n⚠️  SEVERITY BREAKDOWN:')
    print(f'   🔴 CRITICAL: {critical}')
    print(f'   🟠 HIGH:     {high}')
    print(f'   🟡 MEDIUM:   {medium}')
    print(f'   🟢 LOW:      {low}')
    
    # Show recent threats
    print('\n📋 RECENT THREATS (Last 10):')
    print('-'*80)
    cursor = conn.execute('''
        SELECT type, value, severity, last_seen 
        FROM indicators 
        ORDER BY last_seen DESC 
        LIMIT 10
    ''')
    
    for row in cursor.fetchall():
        type_icon = '🌐' if row[0] == 'ip' else '🔗' if row[0] == 'domain' else '📁'
        severity_icon = '🔴' if row[2] == 'critical' else '🟠' if row[2] == 'high' else '🟡' if row[2] == 'medium' else '🟢'
        print(f'{severity_icon} {type_icon} {row[0].upper():8} | {row[1][:50]:50} | {row[3][:19]}')
    
    print('-'*80)
    
    # Show top sources
    print('\n📡 TOP THREAT SOURCES:')
    cursor = conn.execute('''
        SELECT source, COUNT(*) as count 
        FROM indicators 
        GROUP BY source 
        ORDER BY count DESC
    ''')
    
    for row in cursor.fetchall():
        print(f'   {row[0]}: {row[1]} indicators')
    
    conn.close()
    print('\n' + '='*80)

if __name__ == '__main__':
    show_dashboard()
