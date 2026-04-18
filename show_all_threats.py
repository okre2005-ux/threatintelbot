import sqlite3
from datetime import datetime

conn = sqlite3.connect('threat_intel.db')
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

print("\n" + "="*100)
print("🔴 COMPLETE LIST OF 62 THREAT INDICATORS COLLECTED")
print("="*100)

threats = cursor.fetchall()
critical_count = 0
high_count = 0
medium_count = 0
low_count = 0

for i, row in enumerate(threats, 1):
    threat_type = row[0].upper()
    value = row[1]
    severity = row[2]
    confidence = row[3]
    source = row[4]
    date = row[5][:16] if row[5] else "Unknown"
    
    if severity == 'critical':
        critical_count += 1
        icon = "🔴"
    elif severity == 'high':
        high_count += 1
        icon = "🟠"
    elif severity == 'medium':
        medium_count += 1
        icon = "🟡"
    else:
        low_count += 1
        icon = "🟢"
    
    print(f"{icon} {i:2}. [{threat_type:6}] {value[:70]:70} | {severity.upper():8} | {confidence}% | {source[:15]}")

print("\n" + "="*100)
print(f"📊 SUMMARY:")
print(f"   🔴 CRITICAL: {critical_count} threats")
print(f"   🟠 HIGH: {high_count} threats")
print(f"   🟡 MEDIUM: {medium_count} threats")
print(f"   🟢 LOW: {low_count} threats")
print(f"   📈 TOTAL: {len(threats)} threats")
print("="*100)

conn.close()
