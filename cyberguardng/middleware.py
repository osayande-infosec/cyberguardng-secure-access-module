"""
Security Middleware Integration
Main middleware that orchestrates all security components
"""

from flask import Flask, request, g
from .auth import AuthManager
from .validation import InputValidator
from .protection import RateLimiter, ThreatDetector, BruteForceProtection
from .headers import SecurityHeaders
from .audit import AuditLogger
from .config import SecurityConfig
import redis


class SecurityMiddleware:
    """
    Comprehensive security middleware for Flask applications
    """
    
    def __init__(self, app: Flask, config_path: str = 'config/config.yml'):
        self.app = app
        self.config = SecurityConfig(config_path)
        
        # Initialize Redis connection
        self.redis_client = redis.from_url(
            self.config.redis_url,
            decode_responses=True
        )
        
        # Initialize security components
        self.auth_manager = AuthManager(self.config)
        self.input_validator = InputValidator()
        self.rate_limiter = RateLimiter(self.config.redis_url)
        self.threat_detector = ThreatDetector(self.redis_client)
        self.brute_force_protection = BruteForceProtection(self.redis_client)
        self.security_headers = SecurityHeaders()
        self.audit_logger = AuditLogger()
        
        # Register middleware
        self._register_middleware()
    
    def _register_middleware(self):
        """Register Flask middleware hooks"""
        
        @self.app.before_request
        def before_request():
            """Process request before routing"""
            
            # Get client IP
            client_ip = request.remote_addr
            
            # Check if IP is blocked
            if self.threat_detector.is_blocked(client_ip):
                from flask import jsonify
                return jsonify({'error': 'Access denied'}), 403
            
            # Analyze request for threats
            request_data = {
                'ip': client_ip,
                'path': request.path,
                'method': request.method,
                'user_agent': request.headers.get('User-Agent', ''),
                'data': request.get_data(as_text=True)
            }
            
            analysis = self.threat_detector.analyze_request(request_data)
            
            # Store analysis in request context
            g.threat_analysis = analysis
            
            # Block high-risk requests
            if analysis['risk_score'] > 80:
                self.threat_detector.block_ip(client_ip, duration=3600)
                self.audit_logger.log_event(
                    event_type='security.threat_blocked',
                    source_ip=client_ip,
                    metadata=analysis
                )
                from flask import jsonify
                return jsonify({'error': 'Suspicious activity detected'}), 403
        
        @self.app.after_request
        def after_request(response):
            """Apply security headers to response"""
            return self.security_headers.apply(response)
        
        @self.app.errorhandler(403)
        def handle_forbidden(e):
            from flask import jsonify
            return jsonify({'error': 'Forbidden'}), 403
        
        @self.app.errorhandler(429)
        def handle_rate_limit(e):
            from flask import jsonify
            return jsonify({'error': 'Too many requests'}), 429
