#!/usr/bin/env python3
"""
Domain/IP Checker for ThreatIntelBot
Check if a domain or IP is malicious
"""

import sqlite3
import requests
from config.settings import Config

def check_local_database(indicator):
    """Check if indicator exists in local database"""
    conn = sqlite3.connect('threat_intel.db')
    cursor = conn.execute('''
        SELECT type, severity, confidence, source, last_seen 
        FROM indicators 
        WHERE value = ?
    ''', (indicator,))
    result = cursor.fetchone()
    conn.close()
    return result

def check_virustotal(indicator, indicator_type):
    """Check indicator against VirusTotal API"""
    headers = {'x-apikey': Config.VIRUSTOTAL_API_KEY}
    
    if indicator_type == 'domain':
        url = f'https://www.virustotal.com/api/v3/domains/{indicator}'
    elif indicator_type == 'ip':
        url = f'https://www.virustotal.com/api/v3/ip_addresses/{indicator}'
    else:
        return None
    
    try:
        response = requests.get(url, headers=headers, timeout=10)
        if response.status_code == 200:
            data = response.json()
            attributes = data.get('data', {}).get('attributes', {})
            stats = attributes.get('last_analysis_stats', {})
            return {
                'malicious': stats.get('malicious', 0),
                'suspicious': stats.get('suspicious', 0),
                'undetected': stats.get('undetected', 0),
                'harmless': stats.get('harmless', 0)
            }
    except:
        pass
    return None

def main():
    print('\n' + '='*60)
    print('🛡️ ThreatIntelBot - Domain/IP Checker')
    print('='*60)
    
    while True:
        print('\n📝 Enter domain or IP to check (or "quit" to exit):')
        indicator = input('👉 ').strip()
        
        if indicator.lower() == 'quit':
            print('\n👋 Goodbye!')
            break
        
        if not indicator:
            continue
        
        # Determine type
        import re
        if re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', indicator):
            indicator_type = 'ip'
        else:
            indicator_type = 'domain'
        
        print(f'\n🔍 Checking: {indicator} ({indicator_type})')
        print('-'*40)
        
        # Check local database
        local_result = check_local_database(indicator)
        
        if local_result:
            print(f'\n⚠️ Found in Threat Database!')
            print(f'   Type: {local_result[0]}')
            print(f'   Severity: {local_result[1].upper()}')
            print(f'   Confidence: {local_result[2]}%')
            print(f'   Source: {local_result[3]}')
            print(f'   Last Seen: {local_result[4]}')
        else:
            print(f'\n✅ Not found in local threat database')
        
        # Check VirusTotal (if API key available)
        if Config.VIRUSTOTAL_API_KEY and Config.VIRUSTOTAL_API_KEY != 'your_virustotal_api_key_here':
            print(f'\n🌐 Checking VirusTotal...')
            vt_result = check_virustotal(indicator, indicator_type)
            if vt_result:
                print(f'   Malicious: {vt_result["malicious"]}')
                print(f'   Suspicious: {vt_result["suspicious"]}')
                print(f'   Undetected: {vt_result["undetected"]}')
                
                if vt_result['malicious'] > 0:
                    print(f'\n   ⚠️ VIRUSTOTAL FLAGGED THIS AS MALICIOUS!')
            else:
                print('   Unable to check VirusTotal (rate limit or error)')
        
        print('\n' + '-'*40)

if __name__ == '__main__':
    main()
