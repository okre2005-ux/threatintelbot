import logging
import requests
import time
from abc import ABC, abstractmethod
from typing import List, Dict, Any

logger = logging.getLogger(__name__)

class BaseCollector(ABC):
    """Base class for all threat intelligence collectors"""
    
    def __init__(self, config: Dict[str, Any]):
        self.config = config
        self.rate_limit = config.get('rate_limit', 10)
        self.last_request_time = 0
        self.enabled = config.get('enabled', True)
    
    @abstractmethod
    def collect(self) -> List[Dict[str, Any]]:
        """Collect threat indicators from the source"""
        pass
    
    @abstractmethod
    def validate_indicator(self, indicator: Dict[str, Any]) -> bool:
        """Validate if the collected indicator is valid"""
        pass
    
    def rate_limit_wait(self):
        """Implement rate limiting"""
        current_time = time.time()
        time_since_last = current_time - self.last_request_time
        wait_time = 60 / self.rate_limit if self.rate_limit > 0 else 0
        
        if time_since_last < wait_time:
            time.sleep(wait_time - time_since_last)
        
        self.last_request_time = time.time()
    
    def make_request(self, url: str, headers: Dict = None, params: Dict = None) -> requests.Response:
        """Make HTTP request with rate limiting"""
        self.rate_limit_wait()
        
        try:
            response = requests.get(url, headers=headers, params=params, timeout=30)
            response.raise_for_status()
            return response
        except requests.exceptions.RequestException as e:
            logger.error(f"Request failed: {e}")
            raise
