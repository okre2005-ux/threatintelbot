import sqlite3

conn = sqlite3.connect('threat_intel.db')
cursor = conn.execute('SELECT type, value, severity, source FROM indicators WHERE severity = "critical"')
print('\n🔴 CRITICAL THREATS FOUND:')
print('='*70)

rows = cursor.fetchall()
if rows:
    for row in rows:
        print(f'\n  [{row[0].upper()}] {row[1]}')
        print(f'      Severity: {row[2].upper()} | Source: {row[3]}')
else:
    print('\n  No critical threats found.')

conn.close()
