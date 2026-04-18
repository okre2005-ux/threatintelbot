#!/usr/bin/env python3
"""
ThreatIntelBot - Complete Security Intelligence Platform
With OSINT Framework + All Threat Intelligence APIs
"""

import logging
import sys
import time
import os
from datetime import datetime

# Add the current directory to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# Setup logging
log_dir = 'logs'
if not os.path.exists(log_dir):
    os.makedirs(log_dir)

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler(os.path.join(log_dir, 'threatintel.log'), encoding='utf-8'),
        logging.StreamHandler(sys.stdout)
    ]
)

logger = logging.getLogger(__name__)

# Import ALL collectors
try:
    from config.settings import Config
    from database.db_manager import DatabaseManager
    from collectors.example_collector import ExampleCollector
    from collectors.virus_total import VirusTotalCollector
    from collectors.abuse_ipdb import AbuseIPDBCollector
    from collectors.alien_vault import AlienVaultCollector
    from collectors.public_feed import PublicThreatFeedCollector
    from collectors.google_dorking import GoogleDorkingCollector
    from collectors.osint_framework import OSINTFrameworkCollector
    logger.info("✅ All modules imported successfully")
except Exception as e:
    logger.error(f"Error importing modules: {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)

class ThreatIntelBot:
    """Main Threat Intelligence Bot with ALL Features"""
    
    def __init__(self):
        try:
            self.config = Config()
            self.db = DatabaseManager(self.config.DATABASE_URL)
            self.collectors = []
            self.init_collectors()
            
            logger.info("="*60)
            logger.info("🚀 THREATINTELBOT - COMPLETE SECURITY PLATFORM")
            logger.info("🔥 Features: VirusTotal | AbuseIPDB | OTX | Google Dorking | OSINT Framework")
            logger.info(f"✅ Active Collectors: {len(self.collectors)}")
            logger.info(f"📊 Database: {self.config.DATABASE_URL}")
            logger.info("="*60)
        except Exception as e:
            logger.error(f"Error initializing bot: {e}")
            raise
    
    def init_collectors(self):
        """Initialize ALL threat intelligence collectors"""
        
        # 1. OSINT Framework
        self.collectors.append(OSINTFrameworkCollector())
        logger.info("✅ OSINT Framework collector initialized")
        
        # 2. Google Dorking
        self.collectors.append(GoogleDorkingCollector())
        logger.info("✅ Google Dorking collector initialized")
        
        # 3. Public Threat Feeds
        self.collectors.append(PublicThreatFeedCollector({'enabled': True, 'rate_limit': 10}))
        logger.info("✅ Public threat feed collector initialized")
        
        # 4. VirusTotal (Your API Key)
        if self.config.VIRUSTOTAL_API_KEY and self.config.VIRUSTOTAL_API_KEY != 'your_virustotal_api_key_here':
            vt_config = {'enabled': True, 'rate_limit': 4}
            self.collectors.append(VirusTotalCollector(vt_config, self.config.VIRUSTOTAL_API_KEY))
            logger.info("✅ VirusTotal collector initialized")
        else:
            logger.warning("⚠️ VirusTotal: API key missing")
        
        # 5. AbuseIPDB (Your API Key)
        if self.config.ABUSEIPDB_API_KEY and self.config.ABUSEIPDB_API_KEY != 'your_abuseipdb_api_key_here':
            abuse_config = {'enabled': True, 'rate_limit': 20}
            self.collectors.append(AbuseIPDBCollector(abuse_config, self.config.ABUSEIPDB_API_KEY))
            logger.info("✅ AbuseIPDB collector initialized")
        else:
            logger.warning("⚠️ AbuseIPDB: API key missing")
        
        # 6. AlienVault OTX (Your API Key)
        if self.config.ALIENVAULT_OTX_KEY and self.config.ALIENVAULT_OTX_KEY != 'your_alienvault_otx_key_here':
            otx_config = {'enabled': True, 'rate_limit': 20}
            self.collectors.append(AlienVaultCollector(otx_config, self.config.ALIENVAULT_OTX_KEY))
            logger.info("✅ AlienVault OTX collector initialized")
        else:
            logger.warning("⚠️ AlienVault OTX: API key missing")
        
        # 7. Example Collector (Testing)
        self.collectors.append(ExampleCollector({'enabled': True, 'rate_limit': 10}))
        logger.info("✅ Example collector initialized")
    
    def collect_all(self):
        """Collect from ALL sources"""
        all_indicators = []
        
        for collector in self.collectors:
            if not collector.enabled:
                continue
                
            try:
                logger.info(f"📡 Collecting from {collector.__class__.__name__}")
                indicators = collector.collect()
                
                if indicators:
                    logger.info(f"   ✓ Found {len(indicators)} new indicators")
                    all_indicators.extend(indicators)
                    
                    self.db.log_collection(
                        source=collector.__class__.__name__,
                        indicators_found=len(indicators),
                        status='success'
                    )
                else:
                    logger.info(f"   ○ No indicators found")
                    self.db.log_collection(
                        source=collector.__class__.__name__,
                        indicators_found=0,
                        status='success'
                    )
                    
            except Exception as e:
                logger.error(f"   ✗ Error: {e}")
                self.db.log_collection(
                    source=collector.__class__.__name__,
                    indicators_found=0,
                    status='failed',
                    error=str(e)
                )
        
        return all_indicators
    
    def process_indicators(self, indicators):
        """Store indicators in database"""
        added_count = 0
        for indicator in indicators:
            try:
                result = self.db.add_indicator(indicator)
                if result:
                    added_count += 1
            except Exception as e:
                logger.error(f"Error processing {indicator.get('value')}: {e}")
        return added_count
    
    def run_once(self):
        """Run one collection cycle"""
        logger.info("\n" + "="*60)
        logger.info("🚀 STARTING THREAT COLLECTION CYCLE")
        logger.info("="*60)
        
        indicators = self.collect_all()
        
        if indicators:
            added = self.process_indicators(indicators)
            logger.info(f"\n✅ Added {added} new indicators to database")
        else:
            logger.info("\n📭 No new indicators collected")
        
        stats = self.db.get_statistics()
        logger.info(f"\n📊 DATABASE STATISTICS:")
        logger.info(f"   Total Indicators: {stats['total_indicators']}")
        logger.info(f"   🔴 Critical: {stats['by_severity']['critical']}")
        logger.info(f"   🟠 High: {stats['by_severity']['high']}")
        logger.info(f"   🟡 Medium: {stats['by_severity']['medium']}")
        logger.info(f"   🟢 Low: {stats['by_severity']['low']}")
        logger.info("="*60 + "\n")

def main():
    print("\n" + "╔" + "="*78 + "╗")
    print("║" + " "*12 + "THREATINTELBOT - COMPLETE SECURITY PLATFORM" + " "*12 + "║")
    print("║" + " "*8 + "VirusTotal | AbuseIPDB | OTX | Google Dorking | OSINT Framework" + " "*6 + "║")
    print("╚" + "="*78 + "╝\n")
    
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument('--once', action='store_true', help='Run once')
    args = parser.parse_args()
    
    bot = ThreatIntelBot()
    
    if args.once:
        bot.run_once()
    else:
        logger.info("Running continuously (Ctrl+C to stop)")
        while True:
            try:
                bot.run_once()
                time.sleep(bot.config.COLLECTION_INTERVAL)
            except KeyboardInterrupt:
                break

if __name__ == '__main__':
    try:
        main()
    except KeyboardInterrupt:
        logger.info("\n👋 Bot stopped by user")
        sys.exit(0)
