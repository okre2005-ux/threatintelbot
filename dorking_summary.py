#!/usr/bin/env python3
"""
Dorking Summary - Works with your actual database schema
"""

import sqlite3

def show_dorking_summary():
    conn = sqlite3.connect('threat_intel.db')
    cursor = conn.cursor()
    
    # Get all dorking results
    cursor.execute('''
        SELECT type, value, severity, confidence, source, last_seen
        FROM indicators 
        WHERE source = 'google_dorking'
        ORDER BY severity DESC, last_seen DESC
    ''')
    
    results = cursor.fetchall()
    
    if not results:
        print("\n" + "="*80)
        print("📭 NO GOOGLE DORKING RESULTS YET")
        print("="*80)
        print("\nTo collect dorking data, run:")
        print("   python main.py --once")
        print("\nThis will search for exposed information with proper rate limiting.")
        print("Each search takes 5-10 seconds to respect Google's limits.\n")
        conn.close()
        return
    
    # Count by severity
    severity_count = {'critical': 0, 'high': 0, 'medium': 0, 'low': 0}
    for row in results:
        severity = row[2]  # severity is at index 2
        severity_count[severity] = severity_count.get(severity, 0) + 1
    
    print("\n" + "="*80)
    print("🔍 GOOGLE DORKING SECURITY AUDIT")
    print("="*80)
    
    print(f"\n📊 SUMMARY:")
    print(f"   Total Findings: {len(results)}")
    print(f"   🔴 Critical: {severity_count.get('critical', 0)}")
    print(f"   🟠 High: {severity_count.get('high', 0)}")
    print(f"   🟡 Medium: {severity_count.get('medium', 0)}")
    print(f"   🟢 Low: {severity_count.get('low', 0)}")
    
    # Show critical findings
    critical = [r for r in results if r[2] == 'critical']
    if critical:
        print(f"\n🔴 CRITICAL FINDINGS (Immediate Attention):")
        print("-"*70)
        for row in critical[:10]:
            print(f"\n   📌 {row[1][:80]}")  # value at index 1
            print(f"      Type: {row[0].upper()}")  # type at index 0
            print(f"      Confidence: {row[3]}%")  # confidence at index 3
            print(f"      Source: {row[4]}")  # source at index 4
            print(f"      Detected: {row[5][:16]}")  # last_seen at index 5
    
    # Show high findings
    high = [r for r in results if r[2] == 'high']
    if high:
        print(f"\n🟠 HIGH SEVERITY FINDINGS:")
        print("-"*70)
        for row in high[:10]:
            print(f"\n   📌 {row[1][:80]}")
            print(f"      Confidence: {row[3]}% | Detected: {row[5][:16]}")
    
    # Show medium findings (summary only)
    medium = [r for r in results if r[2] == 'medium']
    if medium:
        print(f"\n🟡 MEDIUM SEVERITY FINDINGS:")
        print("-"*70)
        print(f"   Total: {len(medium)} findings")
        print("   Sample URLs:")
        for row in medium[:5]:
            print(f"      - {row[1][:70]}")
    
    # Show by type
    type_counts = {}
    for row in results:
        type_counts[row[0]] = type_counts.get(row[0], 0) + 1
    
    if type_counts:
        print(f"\n📁 FINDINGS BY TYPE:")
        print("-"*70)
        for typ, count in sorted(type_counts.items(), key=lambda x: x[1], reverse=True):
            icon = {'url': '🔗', 'ip': '🌐', 'domain': '🌍', 'hash': '🔑'}.get(typ, '📄')
            print(f"   {icon} {typ.upper()}: {count}")
    
    # Show by source
    source_counts = {}
    for row in results:
        source_counts[row[4]] = source_counts.get(row[4], 0) + 1
    
    if source_counts:
        print(f"\n📡 FINDINGS BY SOURCE:")
        print("-"*70)
        for src, count in source_counts.items():
            print(f"   {src}: {count}")
    
    print("\n" + "="*80)
    print("⚠️  RECOMMENDATIONS:")
    print("   1. Review all critical findings immediately")
    print("   2. If these are YOUR domains, secure exposed information")
    print("   3. Remove sensitive data from public access")
    print("   4. Implement proper access controls")
    print("="*80)
    
    conn.close()

if __name__ == '__main__':
    show_dorking_summary()
