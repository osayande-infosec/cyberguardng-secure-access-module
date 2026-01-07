"""
Rate Limiting and Threat Protection Module
DDoS protection, brute force prevention, and anomaly detection
"""

import time
import redis
from typing import Optional, Callable
from functools import wraps
from flask import request, jsonify
from collections import defaultdict
from datetime import datetime, timedelta


class RateLimiter:
    """
    Token bucket rate limiter with Redis backend
    """
    
    def __init__(self, redis_url: str = 'redis://localhost:6379/0'):
        self.redis_client = redis.from_url(redis_url, decode_responses=True)
    
    def is_allowed(self, key: str, max_requests: int, window_seconds: int) -> bool:
        """
        Check if request is allowed under rate limit
        
        Args:
            key: Unique identifier (user ID, IP address, etc.)
            max_requests: Maximum requests allowed
            window_seconds: Time window in seconds
            
        Returns:
            bool: True if allowed, False if rate limited
        """
        current_time = int(time.time())
        window_start = current_time - window_seconds
        
        # Redis key for rate limiting
        redis_key = f"rate_limit:{key}"
        
        # Remove old entries outside the window
        self.redis_client.zremrangebyscore(redis_key, 0, window_start)
        
        # Count requests in current window
        request_count = self.redis_client.zcard(redis_key)
        
        if request_count < max_requests:
            # Add current request
            self.redis_client.zadd(redis_key, {str(current_time): current_time})
            self.redis_client.expire(redis_key, window_seconds)
            return True
        
        return False
    
    def limit(self, limit_string: str, key_func: Optional[Callable] = None):
        """
        Decorator for rate limiting endpoints
        
        Args:
            limit_string: Rate limit (e.g., "100 per hour", "5 per minute")
            key_func: Function to generate rate limit key (defaults to IP address)
        """
        def decorator(f):
            @wraps(f)
            def decorated_function(*args, **kwargs):
                # Parse limit string
                parts = limit_string.split()
                max_requests = int(parts[0])
                unit = parts[2]  # "minute", "hour", "day"
                
                window_seconds = {
                    'second': 1,
                    'minute': 60,
                    'hour': 3600,
                    'day': 86400
                }.get(unit, 3600)
                
                # Generate rate limit key
                if key_func:
                    key = key_func()
                else:
                    key = request.remote_addr
                
                # Check rate limit
                if not self.is_allowed(key, max_requests, window_seconds):
                    return jsonify({
                        'error': 'Rate limit exceeded',
                        'message': f'Maximum {max_requests} requests per {unit} allowed'
                    }), 429
                
                return f(*args, **kwargs)
            
            return decorated_function
        return decorator
    
    def get_remaining(self, key: str, max_requests: int, window_seconds: int) -> int:
        """Get remaining requests in current window"""
        redis_key = f"rate_limit:{key}"
        request_count = self.redis_client.zcard(redis_key)
        return max(0, max_requests - request_count)
    
    def reset(self, key: str):
        """Reset rate limit for key"""
        redis_key = f"rate_limit:{key}"
        self.redis_client.delete(redis_key)


class BruteForceProtection:
    """
    Protection against brute force attacks
    """
    
    def __init__(self, redis_client: redis.Redis):
        self.redis_client = redis_client
        self.max_attempts = 5
        self.lockout_duration = 900  # 15 minutes
        self.attempt_window = 300  # 5 minutes
    
    def record_failed_attempt(self, identifier: str):
        """
        Record failed login attempt
        
        Args:
            identifier: User identifier (username, IP, etc.)
        """
        key = f"failed_attempts:{identifier}"
        current_time = int(time.time())
        
        # Add failed attempt
        self.redis_client.zadd(key, {str(current_time): current_time})
        
        # Remove old attempts
        window_start = current_time - self.attempt_window
        self.redis_client.zremrangebyscore(key, 0, window_start)
        
        # Check if account should be locked
        attempt_count = self.redis_client.zcard(key)
        
        if attempt_count >= self.max_attempts:
            self.lock_account(identifier)
    
    def lock_account(self, identifier: str):
        """Lock account after too many failed attempts"""
        lock_key = f"account_locked:{identifier}"
        self.redis_client.setex(lock_key, self.lockout_duration, "1")
    
    def is_locked(self, identifier: str) -> bool:
        """Check if account is locked"""
        lock_key = f"account_locked:{identifier}"
        return self.redis_client.exists(lock_key) > 0
    
    def unlock_account(self, identifier: str):
        """Manually unlock account"""
        lock_key = f"account_locked:{identifier}"
        attempts_key = f"failed_attempts:{identifier}"
        
        self.redis_client.delete(lock_key)
        self.redis_client.delete(attempts_key)
    
    def get_remaining_attempts(self, identifier: str) -> int:
        """Get remaining login attempts before lockout"""
        key = f"failed_attempts:{identifier}"
        attempt_count = self.redis_client.zcard(key)
        return max(0, self.max_attempts - attempt_count)


class ThreatDetector:
    """
    Anomaly detection and threat intelligence
    """
    
    def __init__(self, redis_client: redis.Redis):
        self.redis_client = redis_client
        self.suspicious_patterns = [
            # SQL Injection patterns
            (r"(\b(SELECT|INSERT|UPDATE|DELETE|DROP|UNION)\b)", "sql_injection"),
            # XSS patterns
            (r"(<script|javascript:|onerror=)", "xss_attempt"),
            # Path traversal
            (r"(\.\./|\.\.\\)", "path_traversal"),
            # Command injection
            (r"([;&|`])", "command_injection"),
        ]
    
    def analyze_request(self, request_data: dict) -> dict:
        """
        Analyze request for suspicious patterns
        
        Args:
            request_data: Request data to analyze
            
        Returns:
            dict: Analysis results with risk score and detected threats
        """
        import re
        
        threats = []
        risk_score = 0
        
        # Convert request data to string for pattern matching
        request_str = str(request_data)
        
        # Check for suspicious patterns
        for pattern, threat_type in self.suspicious_patterns:
            if re.search(pattern, request_str, re.IGNORECASE):
                threats.append(threat_type)
                risk_score += 25
        
        # Check request frequency
        client_ip = request_data.get('ip', 'unknown')
        if self._is_high_frequency(client_ip):
            threats.append('high_frequency')
            risk_score += 15
        
        # Check user agent
        user_agent = request_data.get('user_agent', '')
        if self._is_suspicious_user_agent(user_agent):
            threats.append('suspicious_user_agent')
            risk_score += 10
        
        return {
            'risk_score': min(risk_score, 100),
            'threats': threats,
            'is_suspicious': risk_score > 50
        }
    
    def _is_high_frequency(self, ip_address: str) -> bool:
        """Check if IP has abnormally high request frequency"""
        key = f"request_frequency:{ip_address}"
        current_minute = int(time.time() / 60)
        
        minute_key = f"{key}:{current_minute}"
        count = self.redis_client.incr(minute_key)
        self.redis_client.expire(minute_key, 120)
        
        # More than 100 requests per minute is suspicious
        return count > 100
    
    def _is_suspicious_user_agent(self, user_agent: str) -> bool:
        """Check for bot or scanner user agents"""
        suspicious_agents = [
            'bot', 'crawler', 'spider', 'scraper', 'scanner',
            'nikto', 'nmap', 'sqlmap', 'masscan'
        ]
        
        user_agent_lower = user_agent.lower()
        return any(agent in user_agent_lower for agent in suspicious_agents)
    
    def block_ip(self, ip_address: str, duration: int = 3600):
        """
        Block IP address
        
        Args:
            ip_address: IP to block
            duration: Block duration in seconds (default 1 hour)
        """
        key = f"blocked_ip:{ip_address}"
        self.redis_client.setex(key, duration, "1")
    
    def is_blocked(self, ip_address: str) -> bool:
        """Check if IP is blocked"""
        key = f"blocked_ip:{ip_address}"
        return self.redis_client.exists(key) > 0
    
    def unblock_ip(self, ip_address: str):
        """Unblock IP address"""
        key = f"blocked_ip:{ip_address}"
        self.redis_client.delete(key)


class GeofencingProtection:
    """
    IP geolocation-based access control
    """
    
    def __init__(self, allowed_countries: Optional[list] = None, 
                 blocked_countries: Optional[list] = None):
        self.allowed_countries = allowed_countries or []
        self.blocked_countries = blocked_countries or []
        
        try:
            import geoip2.database
            self.geoip_reader = geoip2.database.Reader('GeoLite2-Country.mmdb')
        except:
            self.geoip_reader = None
    
    def is_allowed(self, ip_address: str) -> bool:
        """
        Check if IP address is allowed based on geolocation
        
        Args:
            ip_address: IP address to check
            
        Returns:
            bool: True if allowed, False if blocked
        """
        if not self.geoip_reader:
            return True  # Allow if GeoIP database not available
        
        try:
            response = self.geoip_reader.country(ip_address)
            country_code = response.country.iso_code
            
            # Check blocked countries first
            if self.blocked_countries and country_code in self.blocked_countries:
                return False
            
            # Check allowed countries
            if self.allowed_countries and country_code not in self.allowed_countries:
                return False
            
            return True
            
        except:
            # Allow if geolocation lookup fails
            return True
    
    def require_geofencing(self):
        """Decorator to enforce geofencing"""
        def decorator(f):
            @wraps(f)
            def decorated_function(*args, **kwargs):
                client_ip = request.remote_addr
                
                if not self.is_allowed(client_ip):
                    return jsonify({
                        'error': 'Access denied',
                        'message': 'Access from your location is not permitted'
                    }), 403
                
                return f(*args, **kwargs)
            
            return decorated_function
        return decorator


class DDoSProtection:
    """
    Distributed Denial of Service protection
    """
    
    def __init__(self, redis_client: redis.Redis):
        self.redis_client = redis_client
        self.connection_threshold = 50  # Max connections per IP
        self.request_threshold = 1000   # Max requests per minute
    
    def check_connection_flood(self, ip_address: str) -> bool:
        """
        Check for connection flooding
        
        Args:
            ip_address: Client IP address
            
        Returns:
            bool: True if flooding detected, False otherwise
        """
        key = f"connections:{ip_address}"
        connections = self.redis_client.incr(key)
        self.redis_client.expire(key, 60)
        
        return connections > self.connection_threshold
    
    def check_request_flood(self, ip_address: str) -> bool:
        """
        Check for request flooding
        
        Args:
            ip_address: Client IP address
            
        Returns:
            bool: True if flooding detected, False otherwise
        """
        key = f"requests:{ip_address}"
        requests = self.redis_client.incr(key)
        self.redis_client.expire(key, 60)
        
        return requests > self.request_threshold
    
    def require_ddos_protection(self):
        """Decorator to enforce DDoS protection"""
        def decorator(f):
            @wraps(f)
            def decorated_function(*args, **kwargs):
                client_ip = request.remote_addr
                
                if self.check_connection_flood(client_ip):
                    return jsonify({
                        'error': 'Too many connections',
                        'message': 'Connection limit exceeded'
                    }), 429
                
                if self.check_request_flood(client_ip):
                    return jsonify({
                        'error': 'Too many requests',
                        'message': 'Request limit exceeded'
                    }), 429
                
                return f(*args, **kwargs)
            
            return decorated_function
        return decorator
