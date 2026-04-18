import sqlite3

conn = sqlite3.connect('threat_intel.db')
cursor = conn.execute('SELECT * FROM indicators WHERE value="185.130.5.253"')
rows = cursor.fetchall()

print('\n🔍 EVIDENCE FROM YOUR DATABASE:')
print('='*60)

if rows:
    for row in rows:
        print(f'   Type: {row[1]}')
        print(f'   Value: {row[2]}')
        print(f'   Confidence: {row[3]}%')
        print(f'   Severity: {row[4]}')
        print(f'   Source: {row[6]}')
        print(f'   Detected: {row[5]}')
        print()
else:
    print('   IP not found in database yet')
    print('   Run: python main.py --once to collect threats')

conn.close()
