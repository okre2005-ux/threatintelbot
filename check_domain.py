import sqlite3

conn = sqlite3.connect('threat_intel.db')
cursor = conn.execute("SELECT * FROM indicators WHERE value LIKE '%fe80dd1ca024e78c1e2f0c0dd0c37367%'")
rows = cursor.fetchall()

if rows:
    print('\n🔍 MALICIOUS DOMAIN DETECTED!')
    print('='*60)
    for row in rows:
        print(f'   Domain: {row[2]}')
        print(f'   Type: {row[1]}')
        print(f'   Severity: {row[4]}')
        print(f'   Confidence: {row[3]}%')
        print(f'   Source: {row[6]}')
        print(f'   Detected: {row[5]}')
else:
    print('\n📭 Domain not found in database yet')
    print('   Run: python main.py --once to collect threats')
conn.close()
