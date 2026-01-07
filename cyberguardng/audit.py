"""
Audit Logging Module
Security event logging and SIEM integration
"""

import json
import logging
from datetime import datetime
from typing import Dict, Any, Optional


class AuditLogger:
    """
    Comprehensive security audit logging
    """
    
    def __init__(self, log_file: str = 'logs/security_audit.log'):
        self.logger = logging.getLogger('cyberguardng.audit')
        self.logger.setLevel(logging.INFO)
        
        # File handler
        try:
            file_handler = logging.FileHandler(log_file)
            file_handler.setLevel(logging.INFO)
            
            # JSON formatter for structured logging
            formatter = logging.Formatter('%(message)s')
            file_handler.setFormatter(formatter)
            
            self.logger.addHandler(file_handler)
        except:
            # Fallback to console if file logging fails
            console_handler = logging.StreamHandler()
            console_handler.setLevel(logging.INFO)
            self.logger.addHandler(console_handler)
    
    def log_event(self, event_type: str, user_id: Optional[str] = None,
                  username: Optional[str] = None, source_ip: Optional[str] = None,
                  metadata: Optional[Dict[str, Any]] = None):
        """
        Log security event
        
        Args:
            event_type: Type of security event
            user_id: User identifier
            username: Username
            source_ip: Source IP address
            metadata: Additional event metadata
        """
        event = {
            'timestamp': datetime.utcnow().isoformat() + 'Z',
            'event_type': event_type,
            'user_id': user_id,
            'username': username,
            'source_ip': source_ip,
            'metadata': metadata or {}
        }
        
        self.logger.info(json.dumps(event))
    
    def log_authentication(self, success: bool, username: str, 
                          source_ip: str, mfa_used: bool = False):
        """Log authentication attempt"""
        event_type = 'authentication.login.success' if success else 'authentication.login.failed'
        
        self.log_event(
            event_type=event_type,
            username=username,
            source_ip=source_ip,
            metadata={'mfa_used': mfa_used}
        )
    
    def log_authorization_failure(self, user_id: str, username: str,
                                 resource: str, required_permission: str):
        """Log authorization failure"""
        self.log_event(
            event_type='authorization.denied',
            user_id=user_id,
            username=username,
            metadata={
                'resource': resource,
                'required_permission': required_permission
            }
        )
    
    def log_threat_detection(self, source_ip: str, threat_type: str,
                           risk_score: int, blocked: bool = False):
        """Log threat detection"""
        self.log_event(
            event_type='security.threat_detected',
            source_ip=source_ip,
            metadata={
                'threat_type': threat_type,
                'risk_score': risk_score,
                'blocked': blocked
            }
        )
