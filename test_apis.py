import os
from dotenv import load_dotenv
import requests

load_dotenv()

print("\n🔍 TESTING THREAT INTELLIGENCE APIS")
print("="*50)

# Test VirusTotal
vt_key = os.getenv('VIRUSTOTAL_API_KEY')
if vt_key and vt_key != 'your_virustotal_api_key_here':
    headers = {'x-apikey': vt_key}
    try:
        r = requests.get('https://www.virustotal.com/api/v3/files/99017f6eebbac24f351415dd410d522d', headers=headers)
        if r.status_code == 200:
            print("✅ VirusTotal: Working")
        else:
            print(f"⚠️ VirusTotal: Status {r.status_code}")
    except Exception as e:
        print(f"❌ VirusTotal: {e}")
else:
    print("⚠️ VirusTotal: No API key")

# Test AbuseIPDB
abuse_key = os.getenv('ABUSEIPDB_API_KEY')
if abuse_key and abuse_key != 'your_abuseipdb_api_key_here':
    headers = {'Key': abuse_key, 'Accept': 'application/json'}
    try:
        r = requests.get('https://api.abuseipdb.com/api/v2/check-block', headers=headers, params={'confidenceMinimum': 90, 'limit': 1})
        if r.status_code == 200:
            print("✅ AbuseIPDB: Working")
        else:
            print(f"⚠️ AbuseIPDB: Status {r.status_code}")
    except Exception as e:
        print(f"❌ AbuseIPDB: {e}")
else:
    print("⚠️ AbuseIPDB: No API key")

# Test AlienVault OTX
otx_key = os.getenv('ALIENVAULT_OTX_KEY')
if otx_key and otx_key != 'your_alienvault_otx_key_here':
    headers = {'X-OTX-API-KEY': otx_key}
    try:
        r = requests.get('https://otx.alienvault.com/api/v1/pulses/subscribed', headers=headers)
        if r.status_code == 200:
            print("✅ AlienVault OTX: Working")
        else:
            print(f"⚠️ AlienVault OTX: Status {r.status_code}")
    except Exception as e:
        print(f"❌ AlienVault OTX: {e}")
else:
    print("⚠️ AlienVault OTX: No API key")

print("="*50 + "\n")
