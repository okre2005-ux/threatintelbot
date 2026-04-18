import logging
import requests
from typing import List, Dict, Any
from .base_collector import BaseCollector
import time

logger = logging.getLogger(__name__)

class VirusTotalCollector(BaseCollector):
    """Fixed VirusTotal collector with correct endpoints"""
    
    def __init__(self, config: Dict[str, Any], api_key: str):
        super().__init__(config)
        self.api_key = api_key
        self.base_url = 'https://www.virustotal.com/api/v3'
        self.headers = {
            'x-apikey': self.api_key,
            'Accept': 'application/json'
        }
    
    def collect(self) -> List[Dict[str, Any]]:
        """Collect threat indicators using correct endpoints"""
        indicators = []
        
        # Check specific known malicious IPs
        malicious_ips = [
            '185.130.5.253', '45.155.205.233', '94.102.61.78',
            '185.244.149.86', '5.188.87.58', '193.56.28.121'
        ]
        
        for ip in malicious_ips:
            try:
                url = f"{self.base_url}/ip_addresses/{ip}"
                response = self.make_request(url, headers=self.headers)
                
                if response.status_code == 200:
                    data = response.json()
                    indicator = self.parse_ip_indicator(data)
                    if indicator:
                        indicators.append(indicator)
                elif response.status_code == 404:
                    logger.debug(f"IP {ip} not found in VirusTotal")
                    
            except Exception as e:
                logger.debug(f"Error checking IP {ip}: {e}")
            
            time.sleep(1)  # Rate limiting
        
        # Check known malicious domains
        malicious_domains = [
            'malicious-site.com', '2s11.com', '12724.xyz',
            'wizhumpgyros.com', 'coccyxwickimp.com'
        ]
        
        for domain in malicious_domains:
            try:
                url = f"{self.base_url}/domains/{domain}"
                response = self.make_request(url, headers=self.headers)
                
                if response.status_code == 200:
                    data = response.json()
                    indicator = self.parse_domain_indicator(data)
                    if indicator:
                        indicators.append(indicator)
                        
            except Exception as e:
                logger.debug(f"Error checking domain {domain}: {e}")
            
            time.sleep(1)
        
        logger.info(f"Collected {len(indicators)} indicators from VirusTotal")
        return indicators
    
    def parse_ip_indicator(self, data: Dict[str, Any]) -> Dict[str, Any]:
        """Parse IP indicator from VT response"""
        try:
            ip_data = data.get('data', {})
            attributes = ip_data.get('attributes', {})
            value = ip_data.get('id', '')
            
            # Get detection stats
            stats = attributes.get('last_analysis_stats', {})
            malicious = stats.get('malicious', 0)
            total = stats.get('total', 0)
            confidence = (malicious / total * 100) if total > 0 else 0
            
            return {
                'type': 'ip',
                'value': value,
                'confidence': confidence,
                'severity': self.determine_severity(confidence),
                'source': 'virustotal',
                'tags': ['malicious_ip'],
                'additional_info': {
                    'country': attributes.get('country', ''),
                    'as_owner': attributes.get('as_owner', ''),
                    'reputation': attributes.get('reputation', 0),
                    'malicious_detections': malicious
                }
            }
        except Exception as e:
            logger.error(f"Error parsing IP: {e}")
            return None
    
    def parse_domain_indicator(self, data: Dict[str, Any]) -> Dict[str, Any]:
        """Parse domain indicator from VT response"""
        try:
            domain_data = data.get('data', {})
            attributes = domain_data.get('attributes', {})
            value = domain_data.get('id', '')
            
            stats = attributes.get('last_analysis_stats', {})
            malicious = stats.get('malicious', 0)
            total = stats.get('total', 0)
            confidence = (malicious / total * 100) if total > 0 else 0
            
            return {
                'type': 'domain',
                'value': value,
                'confidence': confidence,
                'severity': self.determine_severity(confidence),
                'source': 'virustotal',
                'tags': ['malicious_domain'],
                'additional_info': {
                    'registrar': attributes.get('registrar', ''),
                    'creation_date': attributes.get('creation_date', ''),
                    'malicious_detections': malicious
                }
            }
        except Exception as e:
            logger.error(f"Error parsing domain: {e}")
            return None
    
    def determine_severity(self, confidence: float) -> str:
        if confidence >= 80:
            return 'critical'
        elif confidence >= 60:
            return 'high'
        elif confidence >= 30:
            return 'medium'
        else:
            return 'low'
    
    def validate_indicator(self, indicator: Dict[str, Any]) -> bool:
        return bool(indicator and indicator.get('value'))
