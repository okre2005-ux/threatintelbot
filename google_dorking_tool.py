#!/usr/bin/env python3
"""
Google Dorking Tool for Threat Intelligence
Find exposed sensitive information
"""

import sys
import time
import requests
from bs4 import BeautifulSoup
import urllib.parse
from datetime import datetime

class GoogleDorker:
    def __init__(self):
        self.headers = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        }
    
    def search(self, dork, max_results=10):
        """Search Google with dork"""
        print(f"\n🔍 Searching: {dork}")
        print("-" * 60)
        
        try:
            encoded = urllib.parse.quote(dork)
            url = f"https://www.google.com/search?q={encoded}&num={max_results}"
            
            response = requests.get(url, headers=self.headers, timeout=15)
            
            if response.status_code == 200:
                soup = BeautifulSoup(response.text, 'html.parser')
                results = []
                
                for result in soup.find_all('div', class_='g')[:max_results]:
                    title = result.find('h3')
                    link = result.find('a')
                    desc = result.find('div', class_='VwiC3b')
                    
                    if title and link:
                        title_text = title.get_text()
                        link_url = link.get('href', '')
                        desc_text = desc.get_text()[:200] if desc else ''
                        
                        results.append({
                            'title': title_text,
                            'url': link_url,
                            'description': desc_text
                        })
                        
                        print(f"\n📌 {title_text}")
                        print(f"   URL: {link_url}")
                        print(f"   Description: {desc_text}")
                
                return results
            else:
                print(f"   ❌ Error: Status {response.status_code}")
                return []
                
        except Exception as e:
            print(f"   ❌ Error: {e}")
            return []

def main():
    print("\n" + "="*70)
    print("🔍 GOOGLE DORKING TOOL - Find Exposed Information")
    print("="*70)
    
    dorker = GoogleDorker()
    
    # Common dorks for threat intelligence
    dorks = [
        # Exposed passwords
        ('exposed_passwords', 'intext:"password" filetype:log'),
        ('exposed_passwords', 'intitle:"index of" "passwords"'),
        
        # Vulnerable applications
        ('vulnerable', 'inurl:phpMyAdmin'),
        ('vulnerable', 'intitle:"phpinfo()"'),
        
        # Exposed data
        ('exposed_data', 'filetype:env "DB_PASSWORD"'),
        ('exposed_data', 'intitle:"index of" "backup"'),
        
        # Security cameras
        ('cameras', 'intitle:"Live View / - AXIS"'),
        ('cameras', 'inurl:view/view.shtml'),
    ]
    
    all_findings = []
    
    for category, dork in dorks:
        print(f"\n📁 Category: {category.upper()}")
        results = dorker.search(dork, max_results=5)
        all_findings.extend(results)
        time.sleep(2)  # Delay between searches
    
    # Save findings
    if all_findings:
        filename = f"dorking_findings_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
        with open(filename, 'w', encoding='utf-8') as f:
            f.write("GOOGLE DORKING FINDINGS\n")
            f.write("="*60 + "\n")
            f.write(f"Generated: {datetime.now()}\n\n")
            
            for i, finding in enumerate(all_findings, 1):
                f.write(f"{i}. {finding['title']}\n")
                f.write(f"   URL: {finding['url']}\n")
                f.write(f"   Description: {finding['description']}\n\n")
        
        print(f"\n✅ Findings saved to: {filename}")
    
    print("\n" + "="*70)
    print("⚠️  WARNING: Use this tool ethically and only on authorized targets!")
    print("="*70)

if __name__ == '__main__':
    main()
