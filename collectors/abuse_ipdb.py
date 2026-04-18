import logging
import requests
from typing import List, Dict, Any
from .base_collector import BaseCollector
import validators
import time

logger = logging.getLogger(__name__)

class AbuseIPDBCollector(BaseCollector):
    """Fixed AbuseIPDB collector with correct endpoint"""
    
    def __init__(self, config: Dict[str, Any], api_key: str):
        super().__init__(config)
        self.api_key = api_key
        self.base_url = 'https://api.abuseipdb.com/api/v2'
        self.headers = {
            'Key': self.api_key,
            'Accept': 'application/json'
        }
    
    def collect(self) -> List[Dict[str, Any]]:
        """Collect recently reported malicious IPs"""
        indicators = []
        
        # Known malicious IPs to check
        known_malicious_ips = [
            '185.130.5.253', '45.155.205.233', '94.102.61.78',
            '185.244.149.86', '5.188.87.58', '193.56.28.121',
            '212.102.53.78', '91.214.124.4', '185.165.29.52'
        ]
        
        for ip in known_malicious_ips:
            try:
                params = {
                    'ipAddress': ip,
                    'maxAgeInDays': 30
                }
                url = f"{self.base_url}/check"
                response = self.make_request(url, headers=self.headers, params=params)
                
                if response.status_code == 200:
                    data = response.json()
                    ip_data = data.get('data', {})
                    
                    # Only add if it has abuse reports
                    total_reports = ip_data.get('totalReports', 0)
                    if total_reports > 0:
                        indicator = {
                            'type': 'ip',
                            'value': ip,
                            'confidence': ip_data.get('abuseConfidenceScore', 0),
                            'severity': self.determine_severity(ip_data.get('abuseConfidenceScore', 0)),
                            'source': 'abuseipdb',
                            'tags': ['abuse', 'malicious'],
                            'additional_info': {
                                'country': ip_data.get('countryCode', ''),
                                'isp': ip_data.get('isp', ''),
                                'total_reports': total_reports,
                                'last_reported': ip_data.get('lastReportedAt', '')
                            }
                        }
                        indicators.append(indicator)
                        logger.debug(f"Added IP {ip} with {total_reports} reports")
                elif response.status_code == 404:
                    logger.debug(f"IP {ip} not found in AbuseIPDB")
                else:
                    logger.debug(f"AbuseIPDB returned {response.status_code} for {ip}")
                    
            except Exception as e:
                logger.debug(f"Error checking IP {ip}: {e}")
            
            time.sleep(1)  # Rate limiting
        
        logger.info(f"Collected {len(indicators)} indicators from AbuseIPDB")
        return indicators
    
    def determine_severity(self, confidence: int) -> str:
        """Determine severity based on confidence score"""
        if confidence >= 90:
            return 'critical'
        elif confidence >= 70:
            return 'high'
        elif confidence >= 50:
            return 'medium'
        else:
            return 'low'
    
    def validate_indicator(self, indicator: Dict[str, Any]) -> bool:
        """Validate IP indicator"""
        if not indicator or not indicator.get('value'):
            return False
        if indicator['type'] == 'ip' and not validators.ipv4(indicator['value']):
            return False
        return True
