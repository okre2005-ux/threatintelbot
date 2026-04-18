import sqlite3
from datetime import datetime, timedelta

# IST offset (UTC+5:30)
IST_OFFSET = timedelta(hours=5, minutes=30)

def utc_to_ist(utc_time_str):
    """Convert UTC time string to IST"""
    if not utc_time_str:
        return "N/A"
    try:
        # Parse UTC time
        utc_time = datetime.fromisoformat(utc_time_str.replace('Z', '+00:00'))
        # Convert to IST
        ist_time = utc_time + IST_OFFSET
        return ist_time.strftime('%Y-%m-%d %H:%M:%S')
    except:
        return utc_time_str

conn = sqlite3.connect('threat_intel.db')
cursor = conn.execute('''
    SELECT type, value, severity, last_seen, source 
    FROM indicators 
    ORDER BY last_seen DESC 
    LIMIT 20
''')

print('\n' + '='*90)
print('📊 THREAT INTELLIGENCE (India Standard Time)')
print('='*90)
print(f"{'TYPE':8} | {'VALUE':40} | {'SEVERITY':8} | {'TIME (IST)':20} | {'SOURCE':15}")
print('-'*90)

for row in cursor.fetchall():
    local_time = utc_to_ist(row[3])
    value_short = row[1][:40] if len(row[1]) > 40 else row[1]
    print(f"{row[0].upper():8} | {value_short:40} | {row[2].upper():8} | {local_time:20} | {row[4][:15]}")

conn.close()
print('='*90)
print(f'\n⏰ Note: Times are shown in IST (UTC+5:30)')
print(f'   Current IST: {utc_to_ist(datetime.now().isoformat())}')
