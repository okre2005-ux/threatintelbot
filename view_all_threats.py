import sqlite3
import json

conn = sqlite3.connect('threat_intel.db')

print('\n' + '='*100)
print('📋 COMPLETE THREAT INTELLIGENCE DATABASE')
print('='*100)
print(f"{'TYPE':8} | {'VALUE':45} | {'SEVERITY':8} | {'CONF':5} | {'SOURCE':18}")
print('-'*100)

cursor = conn.execute('''
    SELECT type, value, severity, confidence, source 
    FROM indicators 
    ORDER BY 
        CASE severity
            WHEN 'critical' THEN 1
            WHEN 'high' THEN 2
            WHEN 'medium' THEN 3
            WHEN 'low' THEN 4
        END,
        confidence DESC
    LIMIT 30
''')

for row in cursor.fetchall():
    sev_icon = {'critical': '🔴', 'high': '🟠', 'medium': '🟡', 'low': '🟢'}.get(row[2], '⚪')
    value_short = row[1][:45] if len(row[1]) > 45 else row[1]
    print(f"{sev_icon} {row[0].upper():6} | {value_short:45} | {row[2].upper():8} | {row[3]:3.0f}% | {row[4][:18]}")

conn.close()
print('='*100)
