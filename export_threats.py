import sqlite3
import csv
from datetime import datetime

def export_to_csv():
    """Export all threats to CSV file"""
    conn = sqlite3.connect('threat_intel.db')
    cursor = conn.execute('SELECT * FROM indicators')
    
    # Get column names
    columns = [description[0] for description in cursor.description]
    
    # Export to CSV
    filename = f'threat_indicators_{datetime.now().strftime("%Y%m%d_%H%M%S")}.csv'
    with open(filename, 'w', newline='', encoding='utf-8') as csvfile:
        writer = csv.writer(csvfile)
        writer.writerow(columns)
        writer.writerows(cursor.fetchall())
    
    print(f'✅ Exported to {filename}')
    conn.close()

def export_threat_summary():
    """Export summary of threats"""
    conn = sqlite3.connect('threat_intel.db')
    
    # Get high and critical threats
    cursor = conn.execute('''
        SELECT type, value, severity, confidence, source, last_seen
        FROM indicators 
        WHERE severity IN ('high', 'critical')
        ORDER BY confidence DESC
    ''')
    
    threats = cursor.fetchall()
    
    if threats:
        print('\n🚨 HIGH & CRITICAL THREATS:')
        print('='*100)
        for threat in threats:
            print(f"{threat[2].upper():10} | {threat[1]:50} | Confidence: {threat[3]:5.1f}% | Source: {threat[4]}")
    else:
        print('No high or critical threats found')
    
    conn.close()

if __name__ == '__main__':
    export_threat_summary()
    export_to_csv()
