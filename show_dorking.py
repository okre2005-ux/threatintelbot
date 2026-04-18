import sqlite3

conn = sqlite3.connect('threat_intel.db')
cursor = conn.execute('''
    SELECT type, value, severity, confidence, last_seen
    FROM indicators 
    WHERE source = 'google_dorking'
    ORDER BY last_seen DESC
''')

results = cursor.fetchall()

print('\n' + '='*80)
print('🔍 GOOGLE DORKING RESULTS')
print('='*80)

if results:
    for row in results:
        severity_icon = {'critical': '🔴', 'high': '🟠', 'medium': '🟡', 'low': '🟢'}.get(row[2], '⚪')
        print(f'\n{severity_icon} [{row[0].upper()}] {row[1][:70]}')
        print(f'   Severity: {row[2].upper()} | Confidence: {row[3]}%')
        print(f'   Detected: {row[4][:16]}')
    print(f'\n📊 Total: {len(results)} findings')
else:
    print('\n📭 No Google Dorking results yet.')
    print('\nTo collect dorking data:')
    print('   python main.py --once')
    print('\nThis will search for exposed information. Each search takes 5-10 seconds.')
    print('Be patient - the bot respects rate limits to avoid being blocked.\n')

conn.close()
