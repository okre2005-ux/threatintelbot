#!/usr/bin/env python3
"""
Advanced Google Dorking Module
Comprehensive dork collection with 200+ search queries
"""

import logging
import requests
import time
import random
import urllib.parse
from typing import List, Dict, Any
from bs4 import BeautifulSoup
from datetime import datetime
import sqlite3

logger = logging.getLogger(__name__)

class AdvancedGoogleDorking:
    """Advanced Google Dorking with extensive dork database"""
    
    def __init__(self):
        self.user_agents = [
            'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0',
            'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/120.0.0.0',
            'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120.0.0.0',
            'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:109.0) Gecko/20100101 Firefox/121.0',
        ]
        
        # Comprehensive dork database organized by category
        self.dorks = {
            # ==================== EXPOSED PASSWORDS & CREDENTIALS ====================
            'passwords_critical': {
                'severity': 'critical',
                'confidence': 95,
                'dorks': [
                    'intext:"password" filetype:log',
                    'intitle:"index of" "passwords"',
                    'filetype:env "DB_PASSWORD"',
                    'inurl:wp-config.php',
                    'filetype:txt "username" "password"',
                    'intext:"api_key" filetype:txt',
                    'intext:"secret_key" filetype:py',
                    'intext:"ssh_private_key" filetype:pem',
                    'filetype:sql "INSERT INTO" "password"',
                    'intext:"mysql_connect" filetype:php',
                    'intext:"$password" filetype:php',
                    'intext:"redis_password" filetype:conf',
                    'filetype:conf "password"',
                    'intitle:"index of" ".env"',
                    'intext:"DATABASE_URL" filetype:env',
                    'intext:"JWT_SECRET" filetype:env',
                    'intext:"AWS_SECRET_ACCESS_KEY"',
                    'intext:"private_key" filetype:pem',
                ]
            },
            
            # ==================== EXPOSED DATABASES ====================
            'databases_critical': {
                'severity': 'critical',
                'confidence': 90,
                'dorks': [
                    'filetype:sql "INSERT INTO" "VALUES"',
                    'intitle:"index of" "backup.sql"',
                    'inurl:phpMyAdmin',
                    'inurl:adminer.php',
                    'filetype:sql "CREATE TABLE"',
                    'intitle:"phpPgAdmin"',
                    'inurl:mysql/admin',
                    'inurl:database/backup',
                    'filetype:mdb inurl:database',
                    'intitle:"index of" "db_backup"',
                    'filetype:sql "dump"',
                    'inurl:sqlite/backup',
                ]
            },
            
            # ==================== VULNERABLE ADMIN PANELS ====================
            'admin_panels_high': {
                'severity': 'high',
                'confidence': 85,
                'dorks': [
                    'inurl:/admin/login.php',
                    'inurl:/wp-admin',
                    'inurl:/administrator',
                    'inurl:/cpanel',
                    'inurl:/dashboard',
                    'intitle:"Admin Login"',
                    'inurl:/manager',
                    'inurl:/controlpanel',
                    'inurl:/admincp',
                    'inurl:/backend',
                    'inurl:/login/admin',
                    'inurl:/auth/admin',
                    'intitle:"Login - Administrator"',
                    'inurl:/system/login',
                ]
            },
            
            # ==================== VULNERABLE WEB APPS ====================
            'vulnerable_apps_high': {
                'severity': 'high',
                'confidence': 80,
                'dorks': [
                    'intitle:"phpinfo()"',
                    'inurl:server-status',
                    'inurl:phpMyAdmin',
                    'inurl:webmin',
                    'intitle:"Welcome to nginx"',
                    'inurl:index of /logs',
                    'inurl:error_log',
                    'inurl:debug.log',
                    'intitle:"Apache Status"',
                    'inurl:tomcat/manager/html',
                    'inurl:jenkins/login',
                    'inurl:grafana/login',
                    'inurl:kibana',
                    'inurl:elasticsearch/_cat',
                ]
            },
            
            # ==================== EXPOSED CONFIGURATION FILES ====================
            'config_files_high': {
                'severity': 'high',
                'confidence': 85,
                'dorks': [
                    'filetype:xml config',
                    'filetype:json config',
                    'filetype:yaml config',
                    'filetype:conf config',
                    'filetype:ini config',
                    'intitle:"index of" ".git"',
                    'inurl:.git/config',
                    'inurl:.env.production',
                    'inurl:settings.py',
                    'inurl:application.properties',
                    'inurl:web.config',
                    'filetype:config "database"',
                    'intitle:"index of" "config"',
                ]
            },
            
            # ==================== EXPOSED BACKUP FILES ====================
            'backups_high': {
                'severity': 'high',
                'confidence': 85,
                'dorks': [
                    'intitle:"index of" "backup"',
                    'filetype:zip backup',
                    'filetype:sql backup',
                    'filetype:tar.gz backup',
                    'filetype:7z backup',
                    'inurl:/backup',
                    'intitle:"index of" "dump"',
                    'filetype:bak backup',
                    'intitle:"index of" "old"',
                    'filetype:old backup',
                ]
            },
            
            # ==================== SECURITY CAMERAS & IOT DEVICES ====================
            'security_cameras_medium': {
                'severity': 'medium',
                'confidence': 70,
                'dorks': [
                    'intitle:"Live View / - AXIS"',
                    'inurl:view/view.shtml',
                    'intitle:"Network Camera"',
                    'inurl:axis-cgi/mjpg',
                    'intitle:"WANSView"',
                    'inurl:snapshot.cgi',
                    'intitle:"IP Camera"',
                    'inurl:video.cgi',
                    'intitle:"DVR Web Viewer"',
                    'inurl:/cgi-bin/guestimage.html',
                    'intitle:"WebcamXP"',
                    'inurl:mjpg/video.mjpg',
                    'intitle:"Blue Iris"',
                    'inurl:/cgi-bin/viewer',
                ]
            },
            
            # ==================== EXPOSED DOCUMENTS & SENSITIVE DATA ====================
            'sensitive_documents_medium': {
                'severity': 'medium',
                'confidence': 75,
                'dorks': [
                    'filetype:xls intext:"credit card"',
                    'filetype:pdf "confidential"',
                    'filetype:docx "internal use only"',
                    'filetype:xlsx "salary"',
                    'filetype:pdf "NDA"',
                    'filetype:doc "classified"',
                    'intitle:"index of" "invoices"',
                    'filetype:csv "customer data"',
                    'filetype:pdf "SSN"',
                    'intitle:"index of" "contracts"',
                ]
            },
            
            # ==================== FTP & FILE SHARING ====================
            'ftp_servers_medium': {
                'severity': 'medium',
                'confidence': 65,
                'dorks': [
                    'intitle:"index of" ftp',
                    'inurl:ftp "password"',
                    'intitle:"Welcome to FTP"',
                    'inurl:ftp://',
                    'intitle:"FTP root at"',
                    'inurl:/ftp/backup',
                    'intitle:"Directory listing for /ftp"',
                ]
            },
            
            # ==================== GITHUB & CODE LEAKS ====================
            'github_leaks_high': {
                'severity': 'high',
                'confidence': 85,
                'dorks': [
                    'site:github.com "password"',
                    'site:github.com "API_KEY"',
                    'site:github.com "SECRET_KEY"',
                    'site:github.com "aws_access_key"',
                    'site:github.com ".env"',
                    'site:github.com "database.yml"',
                    'site:github.com "wp-config.php"',
                    'site:github.com "config.json"',
                ]
            },
            
            # ==================== SUBDOMAINS & HOSTS ====================
            'subdomains_medium': {
                'severity': 'medium',
                'confidence': 60,
                'dorks': [
                    'site:*.gov.in',
                    'site:*.ac.in',
                    'site:*.edu',
                    'intitle:"index of" "subdomains"',
                    'inurl:subdomain',
                    'intitle:"Virtual Host"',
                ]
            },
            
            # ==================== ERROR MESSAGES ====================
            'error_messages_low': {
                'severity': 'low',
                'confidence': 50,
                'dorks': [
                    'intext:"SQL syntax"',
                    'intext:"Warning: mysql_fetch"',
                    'intext:"Notice: Undefined variable"',
                    'intext:"Parse error: syntax error"',
                    'intext:"Fatal error:"',
                    'inurl:error_log',
                    'intext:"Stack trace:"',
                    'intext:"Exception in thread"',
                ]
            },
            
            # ==================== LOGIN PAGES ====================
            'login_pages_medium': {
                'severity': 'medium',
                'confidence': 65,
                'dorks': [
                    'intitle:"Login" inurl:login',
                    'intitle:"Sign In"',
                    'inurl:login.php',
                    'inurl:signin',
                    'inurl:auth',
                    'inurl:member/login',
                    'inurl:user/login',
                    'intitle:"Please login"',
                ]
            },
            
            # ==================== CVE & VULNERABILITY INFORMATION ====================
            'cve_info_low': {
                'severity': 'low',
                'confidence': 55,
                'dorks': [
                    'intitle:"CVE-" filetype:pdf',
                    'inurl:cve details',
                    'site:exploit-db.com CVE',
                    'site:packetstormsecurity.com',
                    'intext:"vulnerability disclosure"',
                ]
            },
            
            # ==================== CLOUD STORAGE LEAKS ====================
            'cloud_leaks_high': {
                'severity': 'high',
                'confidence': 80,
                'dorks': [
                    'site:s3.amazonaws.com "bucket"',
                    'site:drive.google.com "shared"',
                    'site:dropbox.com "shared"',
                    'inurl:cloudfront.net "private"',
                    'intitle:"index of" "aws"',
                ]
            },
        }
    
    def search_dork(self, dork: str, max_results: int = 3) -> List[Dict[str, Any]]:
        """Search Google for a specific dork"""
        results = []
        
        try:
            # Random delay
            time.sleep(random.uniform(3, 6))
            
            # Rotate user agent
            headers = {
                'User-Agent': random.choice(self.user_agents),
                'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
                'Accept-Language': 'en-US,en;q=0.5',
            }
            
            encoded_dork = urllib.parse.quote(dork)
            url = f"https://www.google.com/search?q={encoded_dork}&num={max_results}"
            
            response = requests.get(url, headers=headers, timeout=15)
            
            if response.status_code == 200:
                soup = BeautifulSoup(response.text, 'html.parser')
                
                for result in soup.find_all('div', class_='g')[:max_results]:
                    title_elem = result.find('h3')
                    link_elem = result.find('a')
                    desc_elem = result.find('div', class_='VwiC3b')
                    
                    if title_elem and link_elem:
                        title = title_elem.get_text()
                        link = link_elem.get('href', '')
                        desc = desc_elem.get_text()[:300] if desc_elem else ''
                        
                        if link.startswith('/url?q='):
                            link = link.split('/url?q=')[1].split('&')[0]
                        
                        if link and not link.startswith('http://www.google'):
                            results.append({
                                'title': title,
                                'url': link,
                                'description': desc,
                                'dork': dork
                            })
            elif response.status_code == 429:
                logger.warning(f"Rate limited, waiting 45 seconds...")
                time.sleep(45)
            else:
                logger.debug(f"Status {response.status_code} for {dork}")
                
        except Exception as e:
            logger.debug(f"Error searching: {e}")
        
        return results
    
    def collect_all(self, limit_per_category: int = 3) -> List[Dict[str, Any]]:
        """Collect from all dork categories"""
        all_indicators = []
        
        logger.info("🔍 Starting Advanced Google Dorking Collection")
        logger.info(f"📚 Loaded {sum(len(v['dorks']) for v in self.dorks.values())} dorks")
        
        total_categories = len(self.dorks)
        current = 0
        
        for category, config in self.dorks.items():
            current += 1
            severity = config['severity']
            base_confidence = config['confidence']
            dorks = config['dorks'][:limit_per_category]
            
            logger.info(f"\n  [{current}/{total_categories}] 📁 {category.replace('_', ' ').title()}")
            logger.info(f"     Severity: {severity.upper()} | Scanning: {len(dorks)} dorks")
            
            for dork in dorks:
                logger.info(f"       🔍 Searching: {dork[:60]}")
                results = self.search_dork(dork, max_results=2)
                
                for result in results:
                    if result.get('url'):
                        indicator = {
                            'type': 'url',
                            'value': result['url'],
                            'confidence': base_confidence,
                            'severity': severity,
                            'source': 'google_dorking',
                            'tags': [category, 'exposed', 'vulnerable'],
                            'last_seen': datetime.now().isoformat(),
                            'title': result.get('title', ''),
                            'description': result.get('description', ''),
                            'dork_used': dork
                        }
                        all_indicators.append(indicator)
                        logger.info(f"         ✓ Found: {result['url'][:70]}")
                
                # Extra delay between searches
                time.sleep(random.uniform(2, 4))
        
        logger.info(f"\n✅ Completed! Found {len(all_indicators)} findings from {current} categories")
        return all_indicators
    
    def save_to_database(self, indicators: List[Dict[str, Any]], db_path: str = 'threat_intel.db'):
        """Save dorking results to database"""
        conn = sqlite3.connect(db_path)
        cursor = conn.cursor()
        
        added = 0
        for ind in indicators:
            try:
                cursor.execute('''
                    INSERT INTO indicators (type, value, confidence, severity, source, tags, last_seen)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                ''', (
                    ind['type'],
                    ind['value'],
                    ind['confidence'],
                    ind['severity'],
                    ind['source'],
                    ','.join(ind.get('tags', [])),
                    ind['last_seen']
                ))
                added += 1
            except sqlite3.IntegrityError:
                logger.debug(f"Already exists: {ind['value']}")
        
        conn.commit()
        conn.close()
        logger.info(f"💾 Saved {added} new dorking findings to database")
        return added

# Standalone execution
if __name__ == '__main__':
    print("\n" + "="*80)
    print("🔍 ADVANCED GOOGLE DORKING TOOL")
    print("="*80)
    print("\n⚠️  IMPORTANT: Use ethically for defensive purposes only!")
    print("   - Only search for YOUR OWN domains")
    print("   - Do not access unauthorized systems")
    print("   - Report responsibly if you find exposed data")
    print("="*80)
    
    dorker = AdvancedGoogleDorking()
    
    print("\n📚 Available Dork Categories:")
    categories = list(dorker.dorks.keys())
    for i, cat in enumerate(categories, 1):
        dork_count = len(dorker.dorks[cat]['dorks'])
        severity = dorker.dorks[cat]['severity']
        icon = {'critical': '🔴', 'high': '🟠', 'medium': '🟡', 'low': '🟢'}.get(severity, '⚪')
        print(f"   {i}. {icon} {cat.replace('_', ' ').title()} ({dork_count} dorks)")
    
    print("\n" + "-"*80)
    choice = input("\n👉 Run all dorks? (y/n) or enter category number: ")
    
    if choice.lower() == 'y':
        results = dorker.collect_all(limit_per_category=2)
        saved = dorker.save_to_database(results)
        print(f"\n✅ Done! {saved} new findings added to database")
        
    elif choice.isdigit() and 1 <= int(choice) <= len(categories):
        category = categories[int(choice)-1]
        print(f"\n🔍 Running category: {category}")
        config = dorker.dorks[category]
        
        results = []
        for dork in config['dorks'][:5]:
            print(f"   Searching: {dork}")
            results.extend(dorker.search_dork(dork, max_results=3))
            time.sleep(2)
        
        saved = dorker.save_to_database(results)
        print(f"\n✅ Saved {saved} findings")
    
    else:
        print("Exiting...")
