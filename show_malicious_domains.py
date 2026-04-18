import sqlite3

conn = sqlite3.connect('threat_intel.db')
cursor = conn.execute('SELECT value, severity, confidence FROM indicators WHERE type="domain" AND confidence >= 70 ORDER BY confidence DESC LIMIT 15')

print('\n' + '='*60)
print('🔴 MALICIOUS DOMAINS IN YOUR DATABASE')
print('='*60)

rows = cursor.fetchall()
if rows:
    for row in rows:
        domain = row[0]
        severity = row[1].upper()
        confidence = int(row[2])
        print(f'   • {domain} - {severity} ({confidence}% confidence)')
else:
    print('   No malicious domains found with confidence >= 70')

print('='*60)
conn.close()
