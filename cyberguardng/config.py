"""
Configuration Module
Security configuration management
"""

import yaml
from typing import Dict, Any


class SecurityConfig:
    """Security configuration manager"""
    
    def __init__(self, config_path: str = 'config/config.yml'):
        self.config_path = config_path
        self.config = self._load_config()
        
        # JWT Settings
        self.jwt_secret_key = self.config.get('security', {}).get('jwt_secret_key', 'change-me')
        self.jwt_algorithm = self.config.get('security', {}).get('jwt_algorithm', 'HS256')
        self.access_token_expiry = self.config.get('security', {}).get('access_token_expiry', 900)
        self.refresh_token_expiry = self.config.get('security', {}).get('refresh_token_expiry', 604800)
        
        # MFA Settings
        self.mfa_enabled = self.config.get('security', {}).get('mfa', {}).get('enabled', True)
        self.mfa_issuer_name = self.config.get('security', {}).get('mfa', {}).get('issuer_name', 'CyberGuardNG')
        
        # Password Policy
        self.password_policy = self.config.get('security', {}).get('password_policy', {
            'min_length': 12,
            'require_uppercase': True,
            'require_lowercase': True,
            'require_digits': True,
            'require_special': True,
            'max_age_days': 90
        })
        
        # Redis Settings
        self.redis_url = self.config.get('redis', {}).get('url', 'redis://localhost:6379/0')
        
        # Database Settings
        self.database_url = self.config.get('database', {}).get('url', 'sqlite:///cyberguard.db')
    
    def _load_config(self) -> Dict[str, Any]:
        """Load configuration from YAML file"""
        try:
            with open(self.config_path, 'r') as f:
                return yaml.safe_load(f) or {}
        except FileNotFoundError:
            # Return default configuration if file doesn't exist
            return {
                'security': {
                    'jwt_secret_key': 'change-me-in-production',
                    'jwt_algorithm': 'HS256',
                    'access_token_expiry': 900,
                    'refresh_token_expiry': 604800,
                    'mfa': {
                        'enabled': True,
                        'issuer_name': 'CyberGuardNG'
                    },
                    'password_policy': {
                        'min_length': 12,
                        'require_uppercase': True,
                        'require_lowercase': True,
                        'require_digits': True,
                        'require_special': True
                    }
                },
                'redis': {
                    'url': 'redis://localhost:6379/0'
                },
                'database': {
                    'url': 'sqlite:///cyberguard.db'
                }
            }


def get_security_config() -> SecurityConfig:
    """Get singleton security configuration instance"""
    if not hasattr(get_security_config, '_instance'):
        get_security_config._instance = SecurityConfig()
    return get_security_config._instance
