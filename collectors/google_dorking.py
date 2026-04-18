#!/usr/bin/env python3
"""
Improved Google Dorking Collector
Uses better rate limiting and fallback methods
"""

import logging
import requests
import time
import random
import urllib.parse
from typing import List, Dict, Any
from bs4 import BeautifulSoup
from datetime import datetime

logger = logging.getLogger(__name__)

class GoogleDorkingCollector:
    """Improved collector for Google Dorking"""
    
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {}
        self.enabled = True
        
        # User agents to rotate
        self.user_agents = [
            'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
            'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
            'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
        ]
        
        # Simplified dorks that are more likely to work
        self.dorks = [
            # Exposed passwords
            ('exposed_passwords', 'intext:"password" filetype:log', 'critical'),
            ('exposed_passwords', 'filetype:env "DB_PASSWORD"', 'critical'),
            
            # Vulnerable apps
            ('vulnerable_apps', 'inurl:phpMyAdmin', 'high'),
            ('vulnerable_apps', 'inurl:/admin/login.php', 'high'),
            
            # Exposed data
            ('exposed_data', 'intitle:"index of" "backup"', 'medium'),
            ('exposed_data', 'filetype:sql "INSERT INTO"', 'medium'),
            
            # Security cameras
            ('security_cameras', 'intitle:"Live View / - AXIS"', 'medium'),
            ('security_cameras', 'inurl:view/view.shtml', 'medium'),
        ]
    
    def search_dork(self, dork: str, max_results: int = 3) -> List[Dict[str, Any]]:
        """Search Google for a specific dork with better rate limiting"""
        results = []
        
        try:
            # Random delay to avoid detection
            time.sleep(random.uniform(5, 8))
            
            # Rotate user agent
            headers = {
                'User-Agent': random.choice(self.user_agents),
                'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
                'Accept-Language': 'en-US,en;q=0.5',
                'Accept-Encoding': 'gzip, deflate, br',
                'Connection': 'keep-alive',
                'Upgrade-Insecure-Requests': '1',
            }
            
            encoded_dork = urllib.parse.quote(dork)
            url = f"https://www.google.com/search?q={encoded_dork}&num={max_results}"
            
            logger.debug(f"Searching: {dork}")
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
                        desc = desc_elem.get_text()[:200] if desc_elem else ''
                        
                        if link.startswith('/url?q='):
                            link = link.split('/url?q=')[1].split('&')[0]
                        
                        results.append({
                            'title': title,
                            'url': link,
                            'description': desc,
                            'dork': dork
                        })
            elif response.status_code == 429:
                logger.warning(f"Rate limited, waiting longer...")
                time.sleep(30)
            else:
                logger.debug(f"Status {response.status_code} for {dork}")
                
        except Exception as e:
            logger.debug(f"Error searching: {e}")
        
        return results
    
    def collect(self) -> List[Dict[str, Any]]:
        """Collect all dorking results"""
        all_indicators = []
        
        logger.info("🔍 Starting Google Dorking Collection")
        
        for category, dork, severity in self.dorks:
            logger.info(f"  Searching: {category.replace('_', ' ').title()}")
            results = self.search_dork(dork, max_results=3)
            
            for result in results:
                if result.get('url'):
                    indicator = {
                        'type': 'url',
                        'value': result['url'],
                        'confidence': 75.0,
                        'severity': severity,
                        'source': 'google_dorking',
                        'tags': [category, 'exposed'],
                        'last_seen': datetime.now().isoformat()
                    }
                    all_indicators.append(indicator)
                    logger.info(f"    Found: {result['url'][:60]}")
            
            # Extra delay between categories
            time.sleep(random.uniform(3, 5))
        
        logger.info(f"✅ Collected {len(all_indicators)} Google Dorking findings")
        return all_indicators
    
    def validate_indicator(self, indicator: Dict[str, Any]) -> bool:
        return bool(indicator and indicator.get('value'))
