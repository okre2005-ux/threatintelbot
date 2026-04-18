#!/usr/bin/env python3
"""
OSINT Framework Integration for ThreatIntelBot
Comprehensive OSINT collection modules
"""

import logging
import requests
import json
import time
import re
from typing import List, Dict, Any
from datetime import datetime
import socket
import dns.resolver

logger = logging.getLogger(__name__)

class OSINTFramework:
    """OSINT Framework - Multiple intelligence gathering modules"""
    
    def __init__(self):
        self.results = []
        
    # ==================== 1. EMAIL OSINT ====================
    def email_osint(self, email: str) -> Dict[str, Any]:
        """Gather intelligence about an email address"""
        results = {'email': email, 'findings': []}
        
        try:
            # Check email format
            if '@' in email:
                domain = email.split('@')[1]
                
                # Check domain MX records
                mx_records = dns.resolver.resolve(domain, 'MX')
                results['findings'].append({
                    'type': 'mx_records',
                    'value': [str(mx.exchange) for mx in mx_records],
                    'confidence': 80
                })
                
                # Check if domain has SPF record
                try:
                    spf = dns.resolver.resolve(domain, 'TXT')
                    for txt in spf:
                        if 'v=spf1' in str(txt):
                            results['findings'].append({
                                'type': 'spf_record',
                                'value': str(txt),
                                'confidence': 85
                            })
                except:
                    pass
                    
        except Exception as e:
            logger.debug(f"Email OSINT error: {e}")
        
        return results
    
    # ==================== 2. DOMAIN OSINT ====================
    def domain_osint(self, domain: str) -> Dict[str, Any]:
        """Gather intelligence about a domain"""
        results = {'domain': domain, 'findings': []}
        
        try:
            # DNS Records
            record_types = ['A', 'AAAA', 'MX', 'NS', 'TXT', 'SOA']
            for record_type in record_types:
                try:
                    answers = dns.resolver.resolve(domain, record_type)
                    results['findings'].append({
                        'type': f'dns_{record_type}',
                        'value': [str(r) for r in answers][:5],
                        'confidence': 90
                    })
                except:
                    pass
            
            # Check if domain has SSL certificate
            try:
                import ssl
                import socket
                ctx = ssl.create_default_context()
                with ctx.wrap_socket(socket.socket(), server_hostname=domain) as s:
                    s.connect((domain, 443))
                    cert = s.getpeercert()
                    results['findings'].append({
                        'type': 'ssl_certificate',
                        'value': {
                            'issuer': cert.get('issuer'),
                            'subject': cert.get('subject'),
                            'expiry': cert.get('notAfter')
                        },
                        'confidence': 85
                    })
            except:
                pass
                
        except Exception as e:
            logger.debug(f"Domain OSINT error: {e}")
        
        return results
    
    # ==================== 3. IP OSINT ====================
    def ip_osint(self, ip: str) -> Dict[str, Any]:
        """Gather intelligence about an IP address"""
        results = {'ip': ip, 'findings': []}
        
        try:
            # Reverse DNS lookup
            try:
                hostname = socket.gethostbyaddr(ip)[0]
                results['findings'].append({
                    'type': 'reverse_dns',
                    'value': hostname,
                    'confidence': 85
                })
            except:
                pass
            
            # Geolocation (using free API)
            try:
                response = requests.get(f'http://ip-api.com/json/{ip}', timeout=5)
                if response.status_code == 200:
                    geo = response.json()
                    if geo.get('status') == 'success':
                        results['findings'].append({
                            'type': 'geolocation',
                            'value': {
                                'country': geo.get('country'),
                                'city': geo.get('city'),
                                'region': geo.get('regionName'),
                                'isp': geo.get('isp'),
                                'lat': geo.get('lat'),
                                'lon': geo.get('lon')
                            },
                            'confidence': 80
                        })
            except:
                pass
            
            # Check open ports (common ports)
            common_ports = [21, 22, 23, 25, 80, 443, 3389, 8080, 8443]
            open_ports = []
            for port in common_ports[:5]:  # Limit to avoid scanning
                try:
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sock.settimeout(1)
                    result = sock.connect_ex((ip, port))
                    if result == 0:
                        open_ports.append(port)
                    sock.close()
                except:
                    pass
            
            if open_ports:
                results['findings'].append({
                    'type': 'open_ports',
                    'value': open_ports,
                    'confidence': 70
                })
                
        except Exception as e:
            logger.debug(f"IP OSINT error: {e}")
        
        return results
    
    # ==================== 4. SOCIAL MEDIA OSINT ====================
    def social_media_osint(self, username: str) -> Dict[str, Any]:
        """Check username availability across social platforms"""
        results = {'username': username, 'findings': []}
        
        platforms = {
            'twitter': f'https://twitter.com/{username}',
            'github': f'https://github.com/{username}',
            'linkedin': f'https://linkedin.com/in/{username}',
            'instagram': f'https://instagram.com/{username}',
            'facebook': f'https://facebook.com/{username}',
            'reddit': f'https://reddit.com/user/{username}',
            'youtube': f'https://youtube.com/@{username}',
            'tiktok': f'https://tiktok.com/@{username}',
        }
        
        for platform, url in platforms.items():
            try:
                response = requests.get(url, timeout=3)
                if response.status_code == 200:
                    results['findings'].append({
                        'type': 'social_media',
                        'platform': platform,
                        'url': url,
                        'exists': True,
                        'confidence': 90
                    })
                elif response.status_code == 404:
                    results['findings'].append({
                        'type': 'social_media',
                        'platform': platform,
                        'exists': False,
                        'confidence': 60
                    })
            except:
                pass
            time.sleep(0.5)  # Rate limiting
        
        return results
    
    # ==================== 5. PASTEBIN OSINT ====================
    def pastebin_osint(self, query: str) -> List[Dict[str, Any]]:
        """Search for pastes containing query (simulated)"""
        # Note: Real implementation would use Pastebin API
        results = []
        
        # Search patterns
        patterns = [
            ('password', 'potential password leak'),
            ('api_key', 'API key exposure'),
            ('secret', 'secret key exposure'),
            ('token', 'authentication token'),
            ('database', 'database credentials'),
        ]
        
        for pattern, desc in patterns:
            if pattern in query.lower():
                results.append({
                    'type': 'pastebin',
                    'pattern': pattern,
                    'description': desc,
                    'confidence': 65
                })
        
        return results
    
    # ==================== 6. WHOIS OSINT ====================
    def whois_osint(self, domain: str) -> Dict[str, Any]:
        """Get WHOIS information for domain"""
        results = {'domain': domain, 'findings': []}
        
        try:
            import whois
            w = whois.whois(domain)
            results['findings'].append({
                'type': 'whois',
                'value': {
                    'registrar': w.registrar,
                    'creation_date': str(w.creation_date),
                    'expiration_date': str(w.expiration_date),
                    'name_servers': w.name_servers[:3] if w.name_servers else [],
                    'org': w.org
                },
                'confidence': 85
            })
        except Exception as e:
            logger.debug(f"WHOIS error: {e}")
        
        return results
    
    # ==================== 7. SHODAN OSINT ====================
    def shodan_osint(self, query: str, api_key: str = None) -> Dict[str, Any]:
        """Query Shodan for device information"""
        results = {'query': query, 'findings': []}
        
        if not api_key:
            return results
        
        try:
            url = f"https://api.shodan.io/shodan/host/search?key={api_key}&query={query}"
            response = requests.get(url, timeout=10)
            
            if response.status_code == 200:
                data = response.json()
                results['findings'].append({
                    'type': 'shodan',
                    'total_results': data.get('total', 0),
                    'matches': len(data.get('matches', [])),
                    'confidence': 85
                })
        except Exception as e:
            logger.debug(f"Shodan error: {e}")
        
        return results
    
    # ==================== 8. SUBDOMAIN ENUMERATION ====================
    def subdomain_enum(self, domain: str) -> Dict[str, Any]:
        """Enumerate subdomains (simulated - would use certificate transparency)"""
        results = {'domain': domain, 'findings': []}
        
        # Common subdomains to check
        common_subdomains = [
            'www', 'mail', 'ftp', 'localhost', 'webmail', 'smtp',
            'pop', 'ns1', 'webdisk', 'ns2', 'cpanel', 'whm',
            'autodiscover', 'autoconfig', 'm', 'imap', 'test',
            'ns', 'blog', 'pop3', 'dev', 'www2', 'admin', 'forum'
        ]
        
        found = []
        for sub in common_subdomains[:15]:  # Limit
            try:
                full_domain = f"{sub}.{domain}"
                socket.gethostbyname(full_domain)
                found.append(full_domain)
            except:
                pass
            time.sleep(0.1)
        
        if found:
            results['findings'].append({
                'type': 'subdomains',
                'value': found,
                'confidence': 70
            })
        
        return results
    
    # ==================== 9. METADATA EXTRACTION ====================
    def metadata_extract(self, url: str) -> Dict[str, Any]:
        """Extract metadata from URL"""
        results = {'url': url, 'findings': []}
        
        try:
            response = requests.get(url, timeout=10, headers={'User-Agent': 'Mozilla/5.0'})
            
            if response.status_code == 200:
                # Extract title
                title_match = re.search(r'<title>(.*?)</title>', response.text, re.IGNORECASE)
                if title_match:
                    results['findings'].append({
                        'type': 'page_title',
                        'value': title_match.group(1),
                        'confidence': 90
                    })
                
                # Extract emails
                emails = re.findall(r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}', response.text)
                if emails:
                    results['findings'].append({
                        'type': 'emails',
                        'value': list(set(emails))[:5],
                        'confidence': 85
                    })
                
                # Extract links
                links = re.findall(r'href=[\'"]?([^\'" >]+)', response.text)
                if links:
                    results['findings'].append({
                        'type': 'links',
                        'value': len(set(links)),
                        'confidence': 60
                    })
                    
        except Exception as e:
            logger.debug(f"Metadata extraction error: {e}")
        
        return results
    
    # ==================== 10. GITHUB CODE SEARCH ====================
    def github_search(self, query: str, token: str = None) -> Dict[str, Any]:
        """Search GitHub for code containing sensitive information"""
        results = {'query': query, 'findings': []}
        
        headers = {'Authorization': f'token {token}'} if token else {}
        
        try:
            url = f"https://api.github.com/search/code?q={query}+language:python"
            response = requests.get(url, headers=headers, timeout=10)
            
            if response.status_code == 200:
                data = response.json()
                results['findings'].append({
                    'type': 'github',
                    'total_count': data.get('total_count', 0),
                    'confidence': 75
                })
        except Exception as e:
            logger.debug(f"GitHub search error: {e}")
        
        return results

# ==================== MAIN COLLECTOR CLASS ====================
class OSINTFrameworkCollector:
    """Collector for OSINT Framework data"""
    
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {}
        self.enabled = True
        self.osint = OSINTFramework()
    
    def collect(self) -> List[Dict[str, Any]]:
        """Collect OSINT intelligence"""
        indicators = []
        
        logger.info("🌐 Starting OSINT Framework Collection")
        
        # Sample targets (you can make these configurable)
        targets = {
            'domains': ['example.com', 'github.com'],
            'ips': ['8.8.8.8', '1.1.1.1'],
            'emails': ['admin@example.com'],
            'usernames': ['security', 'admin']
        }
        
        # Domain OSINT
        for domain in targets['domains']:
            logger.info(f"  🔍 Domain OSINT: {domain}")
            result = self.osint.domain_osint(domain)
            for finding in result.get('findings', []):
                indicators.append({
                    'type': 'domain',
                    'value': domain,
                    'confidence': finding.get('confidence', 70),
                    'severity': 'medium',
                    'source': 'osint_framework',
                    'tags': [finding.get('type', 'osint')],
                    'last_seen': datetime.now().isoformat()
                })
            time.sleep(1)
        
        # IP OSINT
        for ip in targets['ips']:
            logger.info(f"  🔍 IP OSINT: {ip}")
            result = self.osint.ip_osint(ip)
            for finding in result.get('findings', []):
                indicators.append({
                    'type': 'ip',
                    'value': ip,
                    'confidence': finding.get('confidence', 70),
                    'severity': 'medium',
                    'source': 'osint_framework',
                    'tags': [finding.get('type', 'osint')],
                    'last_seen': datetime.now().isoformat()
                })
            time.sleep(1)
        
        logger.info(f"✅ Collected {len(indicators)} OSINT Framework indicators")
        return indicators
    
    def validate_indicator(self, indicator: Dict[str, Any]) -> bool:
        return bool(indicator and indicator.get('value'))
