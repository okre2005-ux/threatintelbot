import logging
import requests
from typing import List, Dict, Any
from .base_collector import BaseCollector

logger = logging.getLogger(__name__)

class AlienVaultCollector(BaseCollector):
    """Collector for AlienVault OTX threat intelligence"""
    
    def __init__(self, config: Dict[str, Any], api_key: str):
        super().__init__(config)
        self.api_key = api_key
        self.base_url = 'https://otx.alienvault.com/api/v1'
        self.headers = {
            'X-OTX-API-KEY': self.api_key
        }
    
    def collect(self) -> List[Dict[str, Any]]:
        """Collect pulses and indicators from OTX"""
        indicators = []
        
        # Get recent pulses (threat intelligence reports)
        try:
            url = f"{self.base_url}/pulses/subscribed"
            response = self.make_request(url, headers=self.headers)
            
            if response.status_code == 200:
                data = response.json()
                for pulse in data.get('results', [])[:10]:  # Get 10 most recent pulses
                    indicators.extend(self.parse_pulse(pulse))
            else:
                logger.debug(f"OTX API returned {response.status_code}")
                    
        except Exception as e:
            logger.error(f"Error collecting from OTX: {e}")
        
        # Also get recent indicators
        try:
            url = f"{self.base_url}/indicators/export"
            response = self.make_request(url, headers=self.headers)
            
            if response.status_code == 200:
                data = response.json()
                # Parse indicators from the export
                for indicator in data.get('indicators', [])[:20]:
                    parsed = self.parse_otx_indicator(indicator)
                    if parsed:
                        indicators.append(parsed)
                        
        except Exception as e:
            logger.debug(f"Error getting OTX indicators: {e}")
        
        logger.info(f"Collected {len(indicators)} indicators from AlienVault OTX")
        return indicators
    
    def parse_pulse(self, pulse: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Parse OTX pulse into indicators"""
        indicators = []
        
        for indicator in pulse.get('indicators', []):
            indicator_type = indicator.get('type', '').lower()
            value = indicator.get('indicator', '')
            
            # Map OTX types to our types
            if indicator_type in ['IPv4', 'IPv6']:
                ind_type = 'ip'
            elif indicator_type == 'domain':
                ind_type = 'domain'
            elif indicator_type == 'URL':
                ind_type = 'url'
            elif indicator_type in ['FileHash-MD5', 'FileHash-SHA1', 'FileHash-SHA256']:
                ind_type = 'hash'
            else:
                continue
            
            # Calculate confidence based on pulse reputation
            confidence = pulse.get('reputation', 50)
            
            indicators.append({
                'type': ind_type,
                'value': value,
                'confidence': confidence,
                'severity': self.determine_severity(confidence),
                'source': 'alienvault_otx',
                'tags': pulse.get('tags', [])[:5],
                'additional_info': {
                    'pulse_name': pulse.get('name', ''),
                    'pulse_description': pulse.get('description', '')[:200],
                    'author': pulse.get('author', {}).get('username', ''),
                    'created': pulse.get('created', '')
                }
            })
        
        return indicators
    
    def parse_otx_indicator(self, indicator: Dict[str, Any]) -> Dict[str, Any]:
        """Parse a single OTX indicator"""
        try:
            indicator_type = indicator.get('type', '').lower()
            value = indicator.get('indicator', '')
            
            if indicator_type in ['IPv4', 'IPv6']:
                ind_type = 'ip'
            elif indicator_type == 'domain':
                ind_type = 'domain'
            elif indicator_type == 'URL':
                ind_type = 'url'
            elif indicator_type in ['FileHash-MD5', 'FileHash-SHA1', 'FileHash-SHA256']:
                ind_type = 'hash'
            else:
                return None
            
            confidence = indicator.get('confidence', 50)
            
            return {
                'type': ind_type,
                'value': value,
                'confidence': confidence,
                'severity': self.determine_severity(confidence),
                'source': 'alienvault_otx',
                'tags': indicator.get('tags', []),
                'additional_info': {
                    'created': indicator.get('created', ''),
                    'description': indicator.get('description', '')[:200]
                }
            }
        except Exception as e:
            logger.error(f"Error parsing OTX indicator: {e}")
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
