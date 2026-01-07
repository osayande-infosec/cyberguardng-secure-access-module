"""
Security Headers Module
Implements security headers and Content Security Policy
"""

from flask import Response
from typing import Dict, List


class SecurityHeaders:
    """
    Comprehensive security headers implementation
    """
    
    def __init__(self):
        self.csp_directives = {
            'default-src': ["'self'"],
            'script-src': ["'self'"],
            'style-src': ["'self'", "'unsafe-inline'"],
            'img-src': ["'self'", "data:", "https:"],
            'font-src': ["'self'"],
            'connect-src': ["'self'"],
            'frame-ancestors': ["'none'"],
            'base-uri': ["'self'"],
            'form-action': ["'self'"],
        }
        
        self.headers = {
            # Prevent clickjacking
            'X-Frame-Options': 'DENY',
            
            # Prevent MIME type sniffing
            'X-Content-Type-Options': 'nosniff',
            
            # Enable XSS protection
            'X-XSS-Protection': '1; mode=block',
            
            # Referrer policy
            'Referrer-Policy': 'strict-origin-when-cross-origin',
            
            # HSTS (HTTP Strict Transport Security)
            'Strict-Transport-Security': 'max-age=31536000; includeSubDomains; preload',
            
            # Permissions Policy (formerly Feature Policy)
            'Permissions-Policy': 'geolocation=(), microphone=(), camera=()',
        }
    
    def set_csp(self, directives: Dict[str, List[str]]):
        """
        Set Custom Content Security Policy
        
        Args:
            directives: CSP directives dictionary
        """
        self.csp_directives.update(directives)
    
    def get_csp_header(self) -> str:
        """
        Generate CSP header value
        
        Returns:
            str: CSP header value
        """
        csp_parts = []
        for directive, sources in self.csp_directives.items():
            sources_str = ' '.join(sources)
            csp_parts.append(f"{directive} {sources_str}")
        
        return '; '.join(csp_parts)
    
    def apply(self, response: Response) -> Response:
        """
        Apply security headers to Flask response
        
        Args:
            response: Flask response object
            
        Returns:
            Response: Modified response with security headers
        """
        # Apply standard security headers
        for header, value in self.headers.items():
            response.headers[header] = value
        
        # Apply Content Security Policy
        response.headers['Content-Security-Policy'] = self.get_csp_header()
        
        return response
    
    def apply_cors(self, response: Response, allowed_origins: List[str],
                   allowed_methods: List[str] = None,
                   allowed_headers: List[str] = None,
                   expose_headers: List[str] = None,
                   allow_credentials: bool = False,
                   max_age: int = 3600) -> Response:
        """
        Apply CORS headers
        
        Args:
            response: Flask response object
            allowed_origins: List of allowed origins
            allowed_methods: Allowed HTTP methods
            allowed_headers: Allowed request headers
            expose_headers: Headers exposed to client
            allow_credentials: Allow credentials
            max_age: Preflight cache duration
            
        Returns:
            Response: Modified response with CORS headers
        """
        from flask import request
        
        origin = request.headers.get('Origin')
        
        if origin and (origin in allowed_origins or '*' in allowed_origins):
            response.headers['Access-Control-Allow-Origin'] = origin
        
        if allowed_methods:
            response.headers['Access-Control-Allow-Methods'] = ', '.join(allowed_methods)
        else:
            response.headers['Access-Control-Allow-Methods'] = 'GET, POST, PUT, DELETE, OPTIONS'
        
        if allowed_headers:
            response.headers['Access-Control-Allow-Headers'] = ', '.join(allowed_headers)
        else:
            response.headers['Access-Control-Allow-Headers'] = 'Content-Type, Authorization, X-CSRF-Token'
        
        if expose_headers:
            response.headers['Access-Control-Expose-Headers'] = ', '.join(expose_headers)
        
        if allow_credentials:
            response.headers['Access-Control-Allow-Credentials'] = 'true'
        
        response.headers['Access-Control-Max-Age'] = str(max_age)
        
        return response
    
    def set_cache_control(self, response: Response, max_age: int = 0, 
                         private: bool = True, no_store: bool = False) -> Response:
        """
        Set cache control headers
        
        Args:
            response: Flask response object
            max_age: Cache max age in seconds
            private: Whether cache is private
            no_store: Whether to prevent caching
            
        Returns:
            Response: Modified response with cache headers
        """
        cache_parts = []
        
        if no_store:
            cache_parts.append('no-store')
            cache_parts.append('no-cache')
        elif private:
            cache_parts.append('private')
        else:
            cache_parts.append('public')
        
        cache_parts.append(f'max-age={max_age}')
        
        response.headers['Cache-Control'] = ', '.join(cache_parts)
        
        if no_store:
            response.headers['Pragma'] = 'no-cache'
            response.headers['Expires'] = '0'
        
        return response
