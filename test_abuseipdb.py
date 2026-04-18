import os
from dotenv import load_dotenv
import requests

load_dotenv()

api_key = os.getenv('ABUSEIPDB_API_KEY')

if not api_key or api_key == 'your_abuseipdb_api_key_here':
    print("❌ No API key found. Please add your AbuseIPDB API key to .env")
    exit(1)

print(f"✅ API Key found: {api_key[:10]}...")

headers = {
    'Key': api_key,
    'Accept': 'application/json'
}

# Test with a known malicious IP
test_ip = '185.130.5.253'

print(f"\n🔍 Testing AbuseIPDB API with IP: {test_ip}")
print("-" * 50)

params = {
    'ipAddress': test_ip,
    'maxAgeInDays': 30
}

try:
    response = requests.get(
        'https://api.abuseipdb.com/api/v2/check',
        headers=headers,
        params=params,
        timeout=30
    )
    
    print(f"Status Code: {response.status_code}")
    
    if response.status_code == 200:
        data = response.json()
        ip_data = data.get('data', {})
        
        print(f"\n✅ API Working!")
        print(f"IP: {ip_data.get('ipAddress')}")
        print(f"Abuse Confidence Score: {ip_data.get('abuseConfidenceScore')}")
        print(f"Total Reports: {ip_data.get('totalReports')}")
        print(f"Country: {ip_data.get('countryCode')}")
        print(f"ISP: {ip_data.get('isp')}")
        
        if ip_data.get('totalReports', 0) > 0:
            print(f"\n⚠️ This IP has been reported for abuse!")
        
    elif response.status_code == 422:
        print("❌ API Error 422: Invalid parameters")
        print(f"Response: {response.text}")
    elif response.status_code == 401:
        print("❌ Invalid API key")
    else:
        print(f"❌ Error: {response.status_code}")
        print(f"Response: {response.text}")
        
except Exception as e:
    print(f"❌ Connection error: {e}")
