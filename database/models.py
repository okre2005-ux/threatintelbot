from sqlalchemy import Column, Integer, String, DateTime, Float, Text, Boolean
from sqlalchemy.ext.declarative import declarative_base
from datetime import datetime
import json

Base = declarative_base()

class Indicator(Base):
    """Threat indicator model"""
    __tablename__ = 'indicators'
    
    id = Column(Integer, primary_key=True)
    type = Column(String(50))
    value = Column(String(500), unique=True, index=True)
    confidence = Column(Float, default=0.0)
    severity = Column(String(20))
    first_seen = Column(DateTime, default=datetime.utcnow)
    last_seen = Column(DateTime, default=datetime.utcnow)
    source = Column(String(50))
    tags = Column(Text)
    is_active = Column(Boolean, default=True)
    
    def set_tags(self, tags_list):
        """Store tags as JSON"""
        self.tags = json.dumps(tags_list)
    
    def get_tags(self):
        """Retrieve tags from JSON"""
        return json.loads(self.tags) if self.tags else []
    
    def __repr__(self):
        return f"<Indicator(type='{self.type}', value='{self.value}', severity='{self.severity}')>"

class CollectionLog(Base):
    """Collection run log model"""
    __tablename__ = 'collection_logs'
    
    id = Column(Integer, primary_key=True)
    source = Column(String(50))
    started_at = Column(DateTime, default=datetime.utcnow)
    ended_at = Column(DateTime, nullable=True)
    indicators_found = Column(Integer, default=0)
    status = Column(String(20))
    error_message = Column(Text, nullable=True)
