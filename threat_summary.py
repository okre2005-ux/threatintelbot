import sqlite3

conn = sqlite3.connect('threat_intel.db')

print('\n' + '='*70)
print('📊 THREATINTELBOT - COMPLETE THREAT SUMMARY')
print('='*70)

# Total by severity
cursor = conn.execute('SELECT severity, COUNT(*) FROM indicators GROUP BY severity')
severity_counts = dict(cursor.fetchall())

print(f'\n📈 TOTAL THREATS: {sum(severity_counts.values())}')
print(f'   🔴 Critical: {severity_counts.get("critical", 0)}')
print(f'   🟠 High: {severity_counts.get("high", 0)}')
print(f'   🟡 Medium: {severity_counts.get("medium", 0)}')
print(f'   🟢 Low: {severity_counts.get("low", 0)}')

# Total by source
cursor = conn.execute('SELECT source, COUNT(*) FROM indicators GROUP BY source ORDER BY COUNT(*) DESC')
print('\n📡 THREATS BY SOURCE:')
print('-'*50)
for row in cursor.fetchall():
    print(f'   {row[0]}: {row[1]}')

# Critical threats
cursor = conn.execute('SELECT type, value, source FROM indicators WHERE severity = "critical"')
critical = cursor.fetchall()
if critical:
    print('\n🔴 CRITICAL THREATS (IMMEDIATE ACTION):')
    print('-'*70)
    for row in critical:
        print(f'   [{row[0].upper()}] {row[1]}')
        print(f'      Source: {row[2]}')

# High threats
cursor = conn.execute('SELECT type, value, source FROM indicators WHERE severity = "high" LIMIT 10')
high = cursor.fetchall()
if high:
    print('\n🟠 HIGH SEVERITY THREATS:')
    print('-'*70)
    for row in high:
        print(f'   [{row[0].upper()}] {row[1][:70]}')
        print(f'      Source: {row[2]}')

# OSINT Framework findings
cursor = conn.execute('SELECT type, value, tags FROM indicators WHERE source = "osint_framework" LIMIT 10')
osint = cursor.fetchall()
if osint:
    print('\n🌐 OSINT FRAMEWORK FINDINGS:')
    print('-'*70)
    for row in osint:
        print(f'   [{row[0].upper()}] {row[1]}')
        if row[2]:
            print(f'      Info: {row[2]}')

conn.close()
