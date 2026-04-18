import logging
import requests
from typing import List, Dict, Any
from .base_collector import BaseCollector

logger = logging.getLogger(__name__)

class PublicThreatFeedCollector(BaseCollector):
    """Collector for public threat intelligence feeds"""
    
    def __init__(self, config: Dict[str, Any]):
        super().__init__(config)
    
    def collect(self) -> List[Dict[str, Any]]:
        """Collect threat indicators from public feeds"""
        indicators = []
        
        # Feed: Malicious domains from blocklist
        try:
            url = "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/fakenews-gambling-porn/hosts"
            response = self.make_request(url)
            
            if response.status_code == 200:
                lines = response.text.split('\n')
                count = 0
                for line in lines:
                    if count >= 20:
                        break
                    if line and not line.startswith('#') and '0.0.0.0' in line:
                        parts = line.split()
                        if len(parts) >= 2:
                            domain = parts[1]
                            if domain and '.' in domain and domain not in ['0.0.0.0', 'localhost']:
                                indicator = {
                                    'type': 'domain',
                                    'value': domain,
                                    'confidence': 70.0,
                                    'severity': 'medium',
                                    'source': 'public_blocklist',
                                    'tags': ['malicious', 'blocked']
                                }
                                if self.validate_indicator(indicator):
                                    indicators.append(indicator)
                                    count += 1
        except Exception as e:
            logger.error(f"Error collecting from public feeds: {e}")
        
        logger.info(f"Collected {len(indicators)} indicators from public feeds")
        return indicators
    
    def validate_indicator(self, indicator: Dict[str, Any]) -> bool:
        return bool(indicator and indicator.get('value'))
