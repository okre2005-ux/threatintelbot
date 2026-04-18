import logging
import requests
import csv
from typing import List, Dict, Any
from .base_collector import BaseCollector
from io import StringIO

logger = logging.getLogger(__name__)

class URLhausCollector(BaseCollector):
    """Collector for URLhaus malicious URLs (no API key needed)"""
    
    def __init__(self, config: Dict[str, Any]):
        super().__init__(config)
        self.base_url = 'https://urlhaus.abuse.ch/downloads'
    
    def collect(self) -> List[Dict[str, Any]]:
        """Collect recent malicious URLs from URLhaus"""
        indicators = []
        
        # Get recent malicious URLs
        try:
            url = f"{self.base_url}/csv_recent/"
            response = self.make_request(url)
            
            if response.status_code == 200:
                csv_data = StringIO(response.text)
                reader = csv.reader(csv_data)
                next(reader)  # Skip header
                
                for i, row in enumerate(reader):
                    if i >= 15:  # Limit to 15 URLs
                        break
                    
                    if len(row) >= 5:
                        url_value = row[2]  # URL
                        threat_type = row[3]  # Threat type
                        urlhaus_url = row[4]  # URLhaus link
                        
                        indicator = {
                            'type': 'url',
                            'value': url_value,
                            'confidence': 85.0,
                            'severity': 'high',
                            'source': 'urlhaus',
                            'tags': [threat_type, 'malicious_url'],
                            'additional_info': {
                                'urlhaus_reference': urlhaus_url,
                                'threat_type': threat_type
                            }
                        }
                        
                        if self.validate_indicator(indicator):
                            indicators.append(indicator)
                    
        except Exception as e:
            logger.error(f"Error collecting from URLhaus: {e}")
        
        logger.info(f"Collected {len(indicators)} indicators from URLhaus")
        return indicators
    
    def validate_indicator(self, indicator: Dict[str, Any]) -> bool:
        """Validate indicator format"""
        return bool(indicator and indicator.get('value'))
