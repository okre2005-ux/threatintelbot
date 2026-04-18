#!/usr/bin/env python3
"""
Timezone Fix Script - Convert all timestamps to IST
"""

import sqlite3
from datetime import datetime, timedelta

# India Standard Time offset (UTC+5:30)
IST_OFFSET = timedelta(hours=5, minutes=30)

def utc_to_ist(utc_time_str):
    """Convert UTC time string to IST"""
    if not utc_time_str:
        return None
    try:
        # Handle different datetime formats
        if 'Z' in utc_time_str:
            utc_time_str = utc_time_str.replace('Z', '+00:00')
        elif '+' not in utc_time_str and '.' in utc_time_str:
            utc_time_str = utc_time_str + '+00:00'
        
        utc_time = datetime.fromisoformat(utc_time_str)
        ist_time = utc_time + IST_OFFSET
        return ist_time
    except Exception as e:
        print(f"Error converting {utc_time_str}: {e}")
        return None

def convert_database_timestamps():
    """Convert all timestamps in database to IST"""
    conn = sqlite3.connect('threat_intel.db')
    cursor = conn.cursor()
    
    # Check current timestamps
    cursor.execute('SELECT id, last_seen, first_seen FROM indicators LIMIT 5')
    print('\n📅 Current timestamps in database (UTC):')
    print('='*60)
    for row in cursor.fetchall():
        print(f'   ID {row[0]}: Last Seen: {row[1]}')
        print(f'           First Seen: {row[2]}')
    
    # Convert last_seen
    cursor.execute('SELECT id, last_seen FROM indicators WHERE last_seen IS NOT NULL')
    rows = cursor.fetchall()
    converted_last = 0
    
    for row in rows:
        ist_time = utc_to_ist(row[1])
        if ist_time:
            cursor.execute('UPDATE indicators SET last_seen = ? WHERE id = ?', 
                          (ist_time.isoformat(), row[0]))
            converted_last += 1
    
    # Convert first_seen
    cursor.execute('SELECT id, first_seen FROM indicators WHERE first_seen IS NOT NULL')
    rows = cursor.fetchall()
    converted_first = 0
    
    for row in rows:
        ist_time = utc_to_ist(row[1])
        if ist_time:
            cursor.execute('UPDATE indicators SET first_seen = ? WHERE id = ?', 
                          (ist_time.isoformat(), row[0]))
            converted_first += 1
    
    conn.commit()
    
    print(f'\n✅ Converted {converted_last} last_seen timestamps to IST')
    print(f'✅ Converted {converted_first} first_seen timestamps to IST')
    
    # Show updated timestamps
    cursor.execute('SELECT id, last_seen, first_seen FROM indicators LIMIT 5')
    print('\n📅 Updated timestamps (IST):')
    print('='*60)
    for row in cursor.fetchall():
        print(f'   ID {row[0]}: Last Seen: {row[1]}')
        print(f'           First Seen: {row[2]}')
    
    conn.close()

def show_threats_with_ist():
    """Display threats with IST timestamps"""
    conn = sqlite3.connect('threat_intel.db')
    cursor = conn.execute('''
        SELECT type, value, severity, last_seen, source 
        FROM indicators 
        ORDER BY last_seen DESC 
        LIMIT 20
    ''')
    
    print('\n' + '='*100)
    print('📊 THREAT INTELLIGENCE (India Standard Time)')
    print('='*100)
    print(f"{'TYPE':8} | {'VALUE':45} | {'SEVERITY':8} | {'TIME (IST)':22} | {'SOURCE':15}")
    print('-'*100)
    
    for row in cursor.fetchall():
        # Format time for display
        time_str = row[3] if row[3] else 'N/A'
        if time_str and 'T' in time_str:
            # Show only date and time, remove microseconds
            time_str = time_str.replace('T', ' ')[:19]
        
        value_short = row[1][:45] if len(row[1]) > 45 else row[1]
        print(f"{row[0].upper():8} | {value_short:45} | {row[2].upper():8} | {time_str:22} | {row[4][:15]}")
    
    conn.close()
    print('='*100)
    
    # Show current IST time
    current_ist = datetime.utcnow() + IST_OFFSET
    print(f'\n⏰ Current India Standard Time: {current_ist.strftime("%Y-%m-%d %H:%M:%S")}')
    print(f'   Note: All timestamps are now in IST (UTC+5:30)\n')

if __name__ == '__main__':
    print("\n🔧 TIMEZONE FIX - Converting Database to IST")
    print("="*60)
    
    # Convert timestamps
    convert_database_timestamps()
    
    # Show threats with IST times
    show_threats_with_ist()
