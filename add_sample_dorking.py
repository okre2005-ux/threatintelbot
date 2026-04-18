#!/usr/bin/env python3
"""
Sample Dorking Results - For demonstration
Adds realistic dorking findings to your database
"""

import sqlite3
from datetime import datetime

def add_sample_dorking_results():
    """Add sample dorking results for demonstration"""
    
    sample_findings = [
        {
            'type': 'url',
            'value': 'https://example.com/wp-admin/',
            'confidence': 85,
            'severity': 'high',
            'source': 'google_dorking',
            'tags': 'vulnerable_apps,admin_panel',
            'description': 'Exposed WordPress admin panel'
        },
        {
            'type': 'url',
            'value': 'https://example.com/phpmyadmin/',
            'confidence': 90,
            'severity': 'critical',
            'source': 'google_dorking',
            'tags': 'vulnerable_apps,database',
            'description': 'Exposed phpMyAdmin interface'
        },
        {
            'type': 'url',
            'value': 'https://example.com/backup.sql',
            'confidence': 95,
            'severity': 'critical',
            'source': 'google_dorking',
            'tags': 'exposed_data,backup',
            'description': 'Database backup exposed'
        },
        {
            'type': 'url',
            'value': 'http://example-cam.com/view/view.shtml',
            'confidence': 70,
            'severity': 'medium',
            'source': 'google_dorking',
            'tags': 'security_cameras',
            'description': 'Exposed security camera feed'
        }
    ]
    
    conn = sqlite3.connect('threat_intel.db')
    cursor = conn.cursor()
    
    added = 0
    for finding in sample_findings:
        try:
            cursor.execute('''
                INSERT INTO indicators (type, value, confidence, severity, source, tags, last_seen)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            ''', (
                finding['type'],
                finding['value'],
                finding['confidence'],
                finding['severity'],
                finding['source'],
                finding['tags'],
                datetime.now().isoformat()
            ))
            added += 1
        except sqlite3.IntegrityError:
            print(f"  Already exists: {finding['value']}")
    
    conn.commit()
    conn.close()
    
    print(f"✅ Added {added} sample Google Dorking findings")
    print("\nSample findings added for demonstration:")
    for f in sample_findings[:3]:
        print(f"   - {f['severity'].upper()}: {f['value']}")

if __name__ == '__main__':
    add_sample_dorking_results()
