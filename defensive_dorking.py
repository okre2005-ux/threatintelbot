#!/usr/bin/env python3
"""
Defensive Dorking - Find YOUR OWN exposed information
Use this to audit your organization's security
"""

import requests
from bs4 import BeautifulSoup
import urllib.parse

class DefensiveDorker:
    def __init__(self, domain):
        self.domain = domain
        self.findings = []
    
    def check_exposed_files(self):
        """Check for exposed sensitive files"""
        dorks = [
            f'site:{self.domain} filetype:env',
            f'site:{self.domain} filetype:sql',
            f'site:{self.domain} filetype:log password',
            f'site:{self.domain} filetype:conf',
            f'site:{self.domain} "index of" /backup',
            f'site:{self.domain} wp-config.php',
            f'site:{self.domain} .git/config',
        ]
        
        print(f"\n🔍 Checking for exposed files on {self.domain}")
        
        for dork in dorks:
            print(f"  Searching: {dork}")
            # In production, you'd actually search here
            # This is a template for your own security audit
            
        return self.findings

if __name__ == '__main__':
    print("\n⚠️  DEFENSIVE DORKING TOOL")
    print("Use this to audit YOUR OWN domains for exposed information")
    domain = input("\nEnter your domain to audit (e.g., example.com): ")
    
    if domain:
        dorker = DefensiveDorker(domain)
        dorker.check_exposed_files()
        print(f"\n✅ Audit complete for {domain}")
        print("📋 Check your search results for exposed files")
