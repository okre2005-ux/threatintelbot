import logging
from typing import List, Dict, Any

logger = logging.getLogger(__name__)

class ExampleCollector:
    """Simple example collector for testing"""
    
    def __init__(self, config):
        self.config = config
        self.enabled = config.get('enabled', True)
        self.name = "ExampleCollector"
    
    def collect(self) -> List[Dict[str, Any]]:
        """Return sample threat indicators for testing"""
        logger.info(f"Collecting from {self.name}")
        
        # Sample indicators for testing
        sample_indicators = [
            {
                'type': 'ip',
                'value': '185.130.5.253',
                'confidence': 85.5,
                'severity': 'high',
                'source': 'example',
                'tags': ['malware', 'c2_server']
            },
            {
                'type': 'domain',
                'value': 'malicious-site.com',
                'confidence': 92.0,
                'severity': 'critical',
                'source': 'example',
                'tags': ['phishing', 'malware']
            }
        ]
        
        return sample_indicators
