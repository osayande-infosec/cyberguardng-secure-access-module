"""
CyberGuardNG Secure Access Module
Enterprise-grade security middleware for SaaS applications
"""

__version__ = '1.0.0'
__author__ = 'CyberGuardNG Security Team'
__license__ = 'MIT'

from .middleware import SecurityMiddleware
from .auth import AuthManager, require_auth, require_permission
from .validation import InputValidator, ValidationSchema
from .protection import RateLimiter, ThreatDetector
from .headers import SecurityHeaders

__all__ = [
    'SecurityMiddleware',
    'AuthManager',
    'require_auth',
    'require_permission',
    'InputValidator',
    'ValidationSchema',
    'RateLimiter',
    'ThreatDetector',
    'SecurityHeaders',
]
