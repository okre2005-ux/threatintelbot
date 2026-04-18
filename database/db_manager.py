from sqlalchemy import create_engine, desc
from sqlalchemy.orm import sessionmaker, scoped_session
from datetime import datetime
from typing import List, Dict, Any, Optional
import logging
from .models import Base, Indicator, CollectionLog

logger = logging.getLogger(__name__)

class DatabaseManager:
    """Manages database operations for threat intelligence data"""
    
    def __init__(self, database_url: str):
        """Initialize database connection"""
        self.engine = create_engine(database_url, echo=False)
        self.Session = scoped_session(sessionmaker(bind=self.engine))
        
        # Create tables if they don't exist
        Base.metadata.create_all(self.engine)
        logger.info(f"Database initialized at {database_url}")
    
    def add_indicator(self, indicator_data: Dict[str, Any]) -> Optional[Indicator]:
        """Add or update a threat indicator"""
        session = self.Session()
        
        try:
            # Check if indicator already exists
            existing = session.query(Indicator).filter(
                Indicator.value == indicator_data['value']
            ).first()
            
            if existing:
                # Update existing indicator
                existing.last_seen = datetime.utcnow()
                existing.confidence = max(existing.confidence, indicator_data.get('confidence', 0))
                existing.severity = indicator_data.get('severity', existing.severity)
                
                # Update tags
                current_tags = existing.get_tags()
                new_tags = indicator_data.get('tags', [])
                for tag in new_tags:
                    if tag not in current_tags:
                        current_tags.append(tag)
                existing.set_tags(current_tags)
                
                session.commit()
                logger.debug(f"Updated indicator: {indicator_data['value']}")
                return existing
            else:
                # Create new indicator
                indicator = Indicator(
                    type=indicator_data['type'],
                    value=indicator_data['value'],
                    confidence=indicator_data.get('confidence', 0),
                    severity=indicator_data.get('severity', 'low'),
                    source=indicator_data.get('source', 'unknown')
                )
                indicator.set_tags(indicator_data.get('tags', []))
                
                session.add(indicator)
                session.commit()
                logger.info(f"Added new indicator: {indicator_data['value']} ({indicator_data['type']})")
                return indicator
                
        except Exception as e:
            logger.error(f"Error adding indicator: {e}")
            session.rollback()
            return None
        finally:
            session.close()
    
    def get_indicators(self, limit: int = 100) -> List[Indicator]:
        """Get recent indicators"""
        session = self.Session()
        try:
            indicators = session.query(Indicator)\
                .filter(Indicator.is_active == True)\
                .order_by(desc(Indicator.last_seen))\
                .limit(limit)\
                .all()
            return indicators
        finally:
            session.close()
    
    def log_collection(self, source: str, indicators_found: int, 
                       status: str = 'success', error: str = None) -> CollectionLog:
        """Log a collection run"""
        session = self.Session()
        try:
            log = CollectionLog(
                source=source,
                indicators_found=indicators_found,
                status=status,
                ended_at=datetime.utcnow(),
                error_message=error
            )
            session.add(log)
            session.commit()
            return log
        finally:
            session.close()
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get database statistics"""
        session = self.Session()
        try:
            total_indicators = session.query(Indicator).count()
            active_indicators = session.query(Indicator).filter(Indicator.is_active == True).count()
            
            # Count by severity
            severity_counts = {}
            for severity in ['low', 'medium', 'high', 'critical']:
                count = session.query(Indicator).filter(Indicator.severity == severity).count()
                severity_counts[severity] = count
            
            return {
                'total_indicators': total_indicators,
                'active_indicators': active_indicators,
                'by_severity': severity_counts
            }
        finally:
            session.close()
