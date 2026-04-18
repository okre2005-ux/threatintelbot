import os
from dotenv import load_dotenv
import yaml
from pathlib import Path

# Load environment variables
load_dotenv()

class Config:
    """Main configuration class for ThreatIntelBot"""
    
    # API Keys
    VIRUSTOTAL_API_KEY = os.getenv('VIRUSTOTAL_API_KEY')
    ABUSEIPDB_API_KEY = os.getenv('ABUSEIPDB_API_KEY')
    ALIENVAULT_OTX_KEY = os.getenv('ALIENVAULT_OTX_KEY')
    
    # Database
    DATABASE_URL = os.getenv('DATABASE_URL', 'sqlite:///threat_intel.db')
    
    # Flask
    FLASK_SECRET_KEY = os.getenv('FLASK_SECRET_KEY', 'dev-key-change-in-production')
    FLASK_DEBUG = os.getenv('FLASK_DEBUG', 'True').lower() == 'true'
    
    # Application Settings
    COLLECTION_INTERVAL = int(os.getenv('COLLECTION_INTERVAL', 3600))
    LOG_LEVEL = os.getenv('LOG_LEVEL', 'INFO')
    
    @staticmethod
    def load_sources():
        """Load source configurations from YAML file"""
        sources_file = Path(__file__).parent / 'sources.yaml'
        if sources_file.exists():
            with open(sources_file, 'r', encoding='utf-8') as f:
                return yaml.safe_load(f)
        return {'sources': {}}

class DevelopmentConfig(Config):
    """Development configuration"""
    FLASK_DEBUG = True
    DATABASE_URL = 'sqlite:///threat_intel_dev.db'

class ProductionConfig(Config):
    """Production configuration"""
    FLASK_DEBUG = False
    
config = {
    'development': DevelopmentConfig,
    'production': ProductionConfig,
    'default': DevelopmentConfig
}
