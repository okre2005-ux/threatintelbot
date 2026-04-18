#!/usr/bin/env python3
"""
Google Dorking Tool with Proper Rate Limiting
Uses delays and respects Google's rate limits
"""

import requests
import urllib.parse
import time
import random
from bs4 import BeautifulSoup
from datetime import datetime

class SafeDorker:
    def __init__(self):
        self.headers = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
            'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8',
            'Accept-Language': 'en-US,en;q=0.5',
            'Accept-Encoding': 'gzip, deflate, br',
            'Connection': 'keep-alive',
            'Upgrade-Insecure-Requests': '1'
        }
        self.results = []
        self.last_request_time = 0
    
    def wait_for_rate_limit(self):
        """Wait to respect rate limits"""
        current_time = time.time()
        time_since_last = current_time - self.last_request_time
        
        # Wait at least 5 seconds between requests
        if time_since_last < 5:
            wait_time = 5 - time_since_last + random.uniform(0.5, 2)
            print(f"   ⏳ Waiting {wait_time:.1f} seconds...")
            time.sleep(wait_time)
        
        self.last_request_time = time.time()
    
    def search(self, dork, max_results=5):
        """Perform a Google dork search with rate limiting"""
        print(f"\n🔍 Searching: {dork}")
        print("-" * 60)
        
        self.wait_for_rate_limit()
        
        try:
            encoded = urllib.parse.quote(dork)
            url = f"https://www.google.com/search?q={encoded}&num={max_results}"
            
            response = requests.get(url, headers=self.headers, timeout=15)
            
            if response.status_code == 200:
                soup = BeautifulSoup(response.text, 'html.parser')
                results = []
                
                for result in soup.find_all('div', class_='g')[:max_results]:
                    title_elem = result.find('h3')
                    link_elem = result.find('a')
                    desc_elem = result.find('div', class_='VwiC3b')
                    
                    if title_elem and link_elem:
                        title = title_elem.get_text()
                        link = link_elem.get('href', '')
                        desc = desc_elem.get_text()[:200] if desc_elem else ''
                        
                        # Clean URL
                        if link.startswith('/url?q='):
                            link = link.split('/url?q=')[1].split('&')[0]
                        
                        results.append({
                            'title': title,
                            'url': link,
                            'description': desc
                        })
                        
                        print(f"\n📌 {title}")
                        print(f"   URL: {link}")
                        print(f"   {desc}")
                
                return results
                
            elif response.status_code == 429:
                print("   ⚠️ Rate limited! Waiting 30 seconds...")
                time.sleep(30)
                return []
            else:
                print(f"   ❌ Error: Status {response.status_code}")
                return []
                
        except Exception as e:
            print(f"   ❌ Error: {e}")
            return []
    
    def search_alternative(self, dork, max_results=5):
        """Alternative search using different approach (slower but works)"""
        print(f"\n🔍 Alternative search: {dork}")
        print("-" * 60)
        
        # Use multiple user agents to avoid detection
        user_agents = [
            'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
            'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36',
            'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36'
        ]
        
        self.headers['User-Agent'] = random.choice(user_agents)
        self.wait_for_rate_limit()
        
        try:
            encoded = urllib.parse.quote(dork)
            url = f"https://www.google.com/search?q={encoded}&num={max_results}"
            
            response = requests.get(url, headers=self.headers, timeout=20)
            
            if response.status_code == 200:
                soup = BeautifulSoup(response.text, 'html.parser')
                results = []
                
                for result in soup.find_all('div', class_='g')[:max_results]:
                    title_elem = result.find('h3')
                    link_elem = result.find('a')
                    
                    if title_elem and link_elem:
                        title = title_elem.get_text()
                        link = link_elem.get('href', '')
                        
                        if link.startswith('/url?q='):
                            link = link.split('/url?q=')[1].split('&')[0]
                        
                        results.append({
                            'title': title,
                            'url': link,
                            'description': ''
                        })
                        
                        print(f"\n📌 {title}")
                        print(f"   URL: {link}")
                
                return results
            else:
                return []
                
        except Exception as e:
            print(f"   Error: {e}")
            return []
    
    def save_results(self, dork, results):
        """Save search results to file"""
        if not results:
            print("No results to save")
            return
        
        filename = f"dork_results_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
        with open(filename, 'w', encoding='utf-8') as f:
            f.write(f"Dork: {dork}\n")
            f.write(f"Date: {datetime.now()}\n")
            f.write("="*80 + "\n\n")
            
            for i, result in enumerate(results, 1):
                f.write(f"{i}. {result['title']}\n")
                f.write(f"   URL: {result['url']}\n")
                if result['description']:
                    f.write(f"   Description: {result['description']}\n")
                f.write("\n")
        
        print(f"\n✅ Results saved to: {filename}")

def show_menu():
    print("\n" + "="*70)
    print("🔍 GOOGLE DORKING TOOL - Safe Mode")
    print("="*70)
    print("\n⚠️  NOTE: Using delays to avoid rate limiting")
    print("   Each search will take 5-10 seconds\n")
    print("Choose a category:")
    print("1. 🔐 Exposed Passwords & Configs")
    print("2. 🌐 Vulnerable Web Apps")
    print("3. 📁 Exposed Data & Backups")
    print("4. 📹 Security Cameras")
    print("5. 🎯 Custom Dork Search")
    print("6. 📊 View Saved Results")
    print("7. 🚪 Exit")
    print("-"*70)

def main():
    dorker = SafeDorker()
    
    # Predefined dorks with safe limits
    dork_categories = {
        '1': {
            'name': 'Exposed Passwords',
            'dorks': [
                'intext:"password" filetype:log',
                'intitle:"index of" "passwords"',
                'filetype:env "DB_PASSWORD"',
            ]
        },
        '2': {
            'name': 'Vulnerable Apps',
            'dorks': [
                'intitle:"phpinfo()"',
                'inurl:phpMyAdmin',
                'inurl:/admin/login.php',
            ]
        },
        '3': {
            'name': 'Exposed Data',
            'dorks': [
                'filetype:xls intext:"credit card"',
                'intitle:"index of" "backup"',
                'filetype:sql "INSERT INTO"',
            ]
        },
        '4': {
            'name': 'Security Cameras',
            'dorks': [
                'intitle:"Live View / - AXIS"',
                'inurl:view/view.shtml',
                'intitle:"Network Camera"',
            ]
        }
    }
    
    while True:
        show_menu()
        choice = input("\n👉 Enter your choice (1-7): ").strip()
        
        if choice == '7':
            print("\n👋 Goodbye! Stay secure!")
            break
        
        elif choice == '5':
            custom_dork = input("\n🔍 Enter your custom Google dork: ")
            if custom_dork:
                print("\n⚠️  Note: This will take 10-15 seconds due to rate limiting...")
                results = dorker.search(custom_dork, max_results=5)
                if results and len(results) > 0:
                    if input("\n💾 Save results to file? (y/n): ").lower() == 'y':
                        dorker.save_results(custom_dork, results)
        
        elif choice == '6':
            import glob
            files = glob.glob("dork_results_*.txt")
            if files:
                print("\n📁 Saved Dorking Results:")
                for i, file in enumerate(sorted(files, reverse=True)[:10], 1):
                    size = round(len(open(file).read()) / 1024, 1)
                    print(f"   {i}. {file} ({size} KB)")
                file_choice = input("\nEnter file number to view (or 0 to cancel): ")
                try:
                    idx = int(file_choice) - 1
                    files_sorted = sorted(files, reverse=True)
                    if 0 <= idx < len(files_sorted):
                        with open(files_sorted[idx], 'r', encoding='utf-8') as f:
                            print("\n" + "="*80)
                            content = f.read()
                            # Show first 50 lines
                            lines = content.split('\n')[:50]
                            print('\n'.join(lines))
                            if len(content.split('\n')) > 50:
                                print("\n... (truncated, use notepad to view full file)")
                            print("="*80)
                except:
                    pass
            else:
                print("\n📭 No saved results found. Run a search first!")
        
        elif choice in dork_categories:
            category = dork_categories[choice]
            print(f"\n📁 Category: {category['name']}")
            print("-"*40)
            
            for i, dork in enumerate(category['dorks'], 1):
                print(f"{i}. {dork}")
            
            dork_choice = input(f"\nSelect dork (1-{len(category['dorks'])} or 'all'): ")
            
            print("\n⚠️  Searching with rate limiting... Each search will take ~10 seconds")
            
            if dork_choice.lower() == 'all':
                all_results = []
                for dork in category['dorks']:
                    results = dorker.search(dork, max_results=3)
                    all_results.extend(results)
                if all_results and input("\n💾 Save all results to file? (y/n): ").lower() == 'y':
                    dorker.save_results(f"{category['name']}_all", all_results)
            else:
                try:
                    idx = int(dork_choice) - 1
                    if 0 <= idx < len(category['dorks']):
                        dork = category['dorks'][idx]
                        results = dorker.search(dork, max_results=5)
                        if results and input("\n💾 Save results to file? (y/n): ").lower() == 'y':
                            dorker.save_results(dork, results)
                except ValueError:
                    print("Invalid choice!")
        
        input("\nPress Enter to continue...")

if __name__ == '__main__':
    print("\n⚠️  ETHICAL WARNING ⚠️")
    print("="*60)
    print("This tool is for DEFENSIVE security only!")
    print("- Only search for YOUR OWN domains")
    print("- Report responsibly if you find others' data")
    print("- Never access unauthorized systems")
    print("- Google has rate limits - be patient (10 sec delay)")
    print("="*60)
    
    proceed = input("\nI understand and will use ethically (y/n): ")
    if proceed.lower() == 'y':
        main()
    else:
        print("Exiting...")
