#!/usr/bin/env python3
"""
Interactive Google Dorking Tool
Search for exposed information ethically
"""

import requests
import urllib.parse
from bs4 import BeautifulSoup
import time
from datetime import datetime

class InteractiveDorker:
    def __init__(self):
        self.headers = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        }
        self.results = []
    
    def search(self, dork, max_results=10):
        """Perform a Google dork search"""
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
                        
                        result_data = {
                            'title': title,
                            'url': link,
                            'description': desc
                        }
                        results.append(result_data)
                        
                        # Display result
                        print(f"\n📌 {title}")
                        print(f"   URL: {link}")
                        print(f"   {desc}")
                
                return results
            else:
                print(f"❌ Error: Status {response.status_code}")
                return []
                
        except Exception as e:
            print(f"❌ Error: {e}")
            return []
    
    def save_results(self, dork, results):
        """Save search results to file"""
        if not results:
            return
        
        filename = f"dork_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
        with open(filename, 'w', encoding='utf-8') as f:
            f.write(f"Dork: {dork}\n")
            f.write(f"Date: {datetime.now()}\n")
            f.write("="*60 + "\n\n")
            
            for i, result in enumerate(results, 1):
                f.write(f"{i}. {result['title']}\n")
                f.write(f"   URL: {result['url']}\n")
                f.write(f"   Description: {result['description']}\n\n")
        
        print(f"\n✅ Results saved to: {filename}")

def show_menu():
    """Display the menu"""
    print("\n" + "="*70)
    print("🔍 GOOGLE DORKING TOOL - Interactive Mode")
    print("="*70)
    print("\nChoose a category:")
    print("1. 🔐 Exposed Passwords & Configs")
    print("2. 🌐 Vulnerable Web Apps")
    print("3. 📁 Exposed Data & Backups")
    print("4. 📹 Security Cameras")
    print("5. 🎯 Custom Dork Search")
    print("6. 📊 View Saved Results")
    print("7. 🚪 Exit")
    print("-"*70)

def main():
    dorker = InteractiveDorker()
    
    # Predefined dorks
    dork_categories = {
        '1': {
            'name': 'Exposed Passwords',
            'dorks': [
                'intext:"password" filetype:log',
                'intitle:"index of" "passwords"',
                'filetype:env "DB_PASSWORD"',
                'inurl:wp-config.php'
            ]
        },
        '2': {
            'name': 'Vulnerable Apps',
            'dorks': [
                'intitle:"phpinfo()"',
                'inurl:phpMyAdmin',
                'inurl:/admin/login.php',
                'intitle:"welcome to nginx"'
            ]
        },
        '3': {
            'name': 'Exposed Data',
            'dorks': [
                'filetype:xls intext:"credit card"',
                'intitle:"index of" "backup"',
                'filetype:sql "INSERT INTO"',
                'filetype:pdf "confidential"'
            ]
        },
        '4': {
            'name': 'Security Cameras',
            'dorks': [
                'intitle:"Live View / - AXIS"',
                'inurl:view/view.shtml',
                'intitle:"Network Camera"',
                'inurl:axis-cgi/mjpg'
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
            # Custom dork
            custom_dork = input("\n🔍 Enter your custom Google dork: ")
            if custom_dork:
                print(f"\n⚠️  Searching for: {custom_dork}")
                results = dorker.search(custom_dork, max_results=10)
                if results and input("\n💾 Save results to file? (y/n): ").lower() == 'y':
                    dorker.save_results(custom_dork, results)
        
        elif choice == '6':
            # View saved results
            import glob
            files = glob.glob("dork_*.txt")
            if files:
                print("\n📁 Saved Dorking Results:")
                for i, file in enumerate(files, 1):
                    print(f"   {i}. {file}")
                file_choice = input("\nEnter file number to view (or 0 to cancel): ")
                try:
                    idx = int(file_choice) - 1
                    if 0 <= idx < len(files):
                        with open(files[idx], 'r', encoding='utf-8') as f:
                            print("\n" + "="*60)
                            print(f.read())
                            print("="*60)
                except:
                    pass
            else:
                print("\n📭 No saved results found. Run a search first!")
        
        elif choice in dork_categories:
            # Run category
            category = dork_categories[choice]
            print(f"\n📁 Category: {category['name']}")
            print("-"*40)
            
            for i, dork in enumerate(category['dorks'], 1):
                print(f"\n{i}. {dork}")
            
            dork_choice = input(f"\nSelect dork (1-{len(category['dorks'])} or 'all'): ")
            
            if dork_choice.lower() == 'all':
                all_results = []
                for dork in category['dorks']:
                    results = dorker.search(dork, max_results=5)
                    all_results.extend(results)
                    time.sleep(2)
                if all_results and input("\n💾 Save all results to file? (y/n): ").lower() == 'y':
                    dorker.save_results(f"{category['name']}_all", all_results)
            else:
                try:
                    idx = int(dork_choice) - 1
                    if 0 <= idx < len(category['dorks']):
                        dork = category['dorks'][idx]
                        results = dorker.search(dork, max_results=10)
                        if results and input("\n💾 Save results to file? (y/n): ").lower() == 'y':
                            dorker.save_results(dork, results)
                except:
                    print("Invalid choice!")
        
        input("\nPress Enter to continue...")

if __name__ == '__main__':
    print("\n⚠️  ETHICAL WARNING ⚠️")
    print("="*60)
    print("This tool is for DEFENSIVE security only!")
    print("- Only search for YOUR OWN domains")
    print("- Report responsibly if you find others' data")
    print("- Never access unauthorized systems")
    print("="*60)
    
    proceed = input("\nI understand and will use ethically (y/n): ")
    if proceed.lower() == 'y':
        main()
    else:
        print("Exiting...")
