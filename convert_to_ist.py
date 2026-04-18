import sqlite3
from datetime import datetime, timedelta

conn = sqlite3.connect('threat_intel.db')
cursor = conn.cursor()

# Check existing timestamps
cursor.execute('SELECT last_seen FROM indicators LIMIT 5')
print('\n📅 Current timestamps in database:')
for row in cursor.fetchall():
    print(f'   {row[0]}')

# Calculate IST offset
IST_OFFSET = timedelta(hours=5, minutes=30)

# Update timestamps to IST (optional - if you want to convert existing data)
print('\n🔄 Converting timestamps to IST...')
cursor.execute('SELECT id, last_seen FROM indicators')
rows = cursor.fetchall()

converted = 0
for row in rows:
    try:
        utc_time = datetime.fromisoformat(row[1].replace('Z', '+00:00'))
        ist_time = utc_time + IST_OFFSET
        cursor.execute('UPDATE indicators SET last_seen = ? WHERE id = ?', (ist_time.isoformat(), row[0]))
        converted += 1
    except:
        pass

conn.commit()
print(f'✅ Converted {converted} timestamps to IST')

# Verify
cursor.execute('SELECT last_seen FROM indicators LIMIT 5')
print('\n📅 Updated timestamps (IST):')
for row in cursor.fetchall():
    print(f'   {row[0]}')

conn.close()
