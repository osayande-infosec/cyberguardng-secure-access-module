"""
Input Validation and Sanitization Module
Protects against injection attacks, XSS, and malformed input
"""

import re
import bleach
from typing import Any, Dict, List, Optional
from functools import wraps
from flask import request, jsonify
from jsonschema import validate, ValidationError as JSONValidationError
from email_validator import validate_email, EmailNotValidError


class ValidationSchema:
    """JSON Schema wrapper for request validation"""
    
    def __init__(self, schema: Dict):
        self.schema = schema
    
    def validate(self, data: Any):
        """Validate data against schema"""
        try:
            validate(instance=data, schema=self.schema)
        except JSONValidationError as e:
            raise ValueError(f"Validation error: {e.message}")


class InputValidator:
    """
    Comprehensive input validation and sanitization
    """
    
    # Dangerous patterns for various injection attacks
    SQL_INJECTION_PATTERNS = [
        r"(\b(SELECT|INSERT|UPDATE|DELETE|DROP|CREATE|ALTER|EXEC|EXECUTE)\b)",
        r"(--|\#|\/\*|\*\/)",
        r"(\bOR\b.*=.*)",
        r"(\bAND\b.*=.*)",
        r"('|(\\')|(;)|(\-\-)|(\\x))",
    ]
    
    COMMAND_INJECTION_PATTERNS = [
        r"([;&|`$()])",
        r"(\\n|\\r)",
        r"(>|<|>>)",
    ]
    
    XSS_PATTERNS = [
        r"(<script[^>]*>.*?</script>)",
        r"(<iframe[^>]*>)",
        r"(javascript:)",
        r"(on\w+\s*=)",
        r"(<img[^>]*>)",
    ]
    
    PATH_TRAVERSAL_PATTERNS = [
        r"(\.\.\/)",
        r"(\.\.\\)",
        r"(%2e%2e)",
    ]
    
    def __init__(self):
        self.allowed_tags = ['p', 'br', 'strong', 'em', 'u', 'a', 'ul', 'ol', 'li']
        self.allowed_attributes = {'a': ['href', 'title']}
    
    def validate_json(self, schema: ValidationSchema):
        """Decorator to validate JSON request body"""
        def decorator(f):
            @wraps(f)
            def decorated_function(*args, **kwargs):
                if not request.is_json:
                    return jsonify({'error': 'Content-Type must be application/json'}), 400
                
                try:
                    data = request.get_json()
                    schema.validate(data)
                    return f(*args, **kwargs)
                except ValueError as e:
                    return jsonify({'error': str(e)}), 400
                except Exception as e:
                    return jsonify({'error': 'Invalid request data'}), 400
            
            return decorated_function
        return decorator
    
    def sanitize(self, data: Any, context: str = 'general') -> Any:
        """
        Sanitize input data based on context
        
        Args:
            data: Input data to sanitize
            context: Context of data usage ('html', 'sql', 'command', 'general')
            
        Returns:
            Sanitized data
        """
        if isinstance(data, str):
            return self._sanitize_string(data, context)
        elif isinstance(data, dict):
            return {k: self.sanitize(v, context) for k, v in data.items()}
        elif isinstance(data, list):
            return [self.sanitize(item, context) for item in data]
        else:
            return data
    
    def _sanitize_string(self, value: str, context: str) -> str:
        """Sanitize string based on context"""
        if context == 'html':
            return self.sanitize_html(value)
        elif context == 'sql':
            return self.escape_sql(value)
        elif context == 'command':
            return self.escape_command(value)
        else:
            # General sanitization
            value = self.remove_null_bytes(value)
            value = self.normalize_whitespace(value)
            return value
    
    def sanitize_html(self, html: str) -> str:
        """
        Sanitize HTML to prevent XSS attacks
        
        Args:
            html: Raw HTML string
            
        Returns:
            Sanitized HTML string
        """
        # Use bleach to sanitize HTML
        clean_html = bleach.clean(
            html,
            tags=self.allowed_tags,
            attributes=self.allowed_attributes,
            strip=True
        )
        
        # Additional XSS pattern check
        for pattern in self.XSS_PATTERNS:
            if re.search(pattern, clean_html, re.IGNORECASE):
                raise ValueError("Potential XSS attack detected")
        
        return clean_html
    
    def validate_sql_safe(self, value: str) -> bool:
        """
        Check if string is safe from SQL injection
        
        Args:
            value: String to check
            
        Returns:
            bool: True if safe, False otherwise
        """
        for pattern in self.SQL_INJECTION_PATTERNS:
            if re.search(pattern, value, re.IGNORECASE):
                return False
        return True
    
    def escape_sql(self, value: str) -> str:
        """
        Escape SQL special characters (use parameterized queries instead!)
        
        Args:
            value: String to escape
            
        Returns:
            Escaped string
        """
        if not self.validate_sql_safe(value):
            raise ValueError("Potential SQL injection detected")
        
        # Escape single quotes
        return value.replace("'", "''")
    
    def validate_command_safe(self, value: str) -> bool:
        """
        Check if string is safe from command injection
        
        Args:
            value: String to check
            
        Returns:
            bool: True if safe, False otherwise
        """
        for pattern in self.COMMAND_INJECTION_PATTERNS:
            if re.search(pattern, value):
                return False
        return True
    
    def escape_command(self, value: str) -> str:
        """
        Escape shell command special characters
        
        Args:
            value: String to escape
            
        Returns:
            Escaped string
        """
        if not self.validate_command_safe(value):
            raise ValueError("Potential command injection detected")
        
        # Escape special shell characters
        special_chars = ['&', '|', ';', '$', '`', '\n', '\r', '<', '>']
        for char in special_chars:
            value = value.replace(char, f'\\{char}')
        
        return value
    
    def validate_path_safe(self, path: str) -> bool:
        """
        Check for path traversal attempts
        
        Args:
            path: File path to validate
            
        Returns:
            bool: True if safe, False otherwise
        """
        for pattern in self.PATH_TRAVERSAL_PATTERNS:
            if re.search(pattern, path, re.IGNORECASE):
                return False
        return True
    
    def validate_email(self, email: str) -> bool:
        """
        Validate email address format
        
        Args:
            email: Email address to validate
            
        Returns:
            bool: True if valid, False otherwise
        """
        try:
            validate_email(email)
            return True
        except EmailNotValidError:
            return False
    
    def validate_username(self, username: str) -> bool:
        """
        Validate username format
        
        Args:
            username: Username to validate
            
        Returns:
            bool: True if valid, False otherwise
        """
        # Username: 3-50 alphanumeric characters, underscore, hyphen
        pattern = r'^[a-zA-Z0-9_-]{3,50}$'
        return bool(re.match(pattern, username))
    
    def validate_url(self, url: str, allowed_schemes: List[str] = ['http', 'https']) -> bool:
        """
        Validate URL format and scheme
        
        Args:
            url: URL to validate
            allowed_schemes: List of allowed URL schemes
            
        Returns:
            bool: True if valid, False otherwise
        """
        url_pattern = r'^(https?):\/\/([\w.-]+)(:\d+)?(\/[\w\/.-]*)?(\?[\w=&.-]*)?$'
        
        if not re.match(url_pattern, url, re.IGNORECASE):
            return False
        
        # Check scheme
        scheme = url.split('://')[0].lower()
        if scheme not in allowed_schemes:
            return False
        
        return True
    
    def validate_ip_address(self, ip: str) -> bool:
        """
        Validate IPv4 address format
        
        Args:
            ip: IP address to validate
            
        Returns:
            bool: True if valid, False otherwise
        """
        pattern = r'^(\d{1,3}\.){3}\d{1,3}$'
        
        if not re.match(pattern, ip):
            return False
        
        # Check octet ranges
        octets = ip.split('.')
        for octet in octets:
            if int(octet) > 255:
                return False
        
        return True
    
    def validate_phone(self, phone: str) -> bool:
        """
        Validate phone number format (E.164 format)
        
        Args:
            phone: Phone number to validate
            
        Returns:
            bool: True if valid, False otherwise
        """
        # E.164 format: +[country code][number]
        pattern = r'^\+[1-9]\d{1,14}$'
        return bool(re.match(pattern, phone))
    
    def validate_uuid(self, uuid: str) -> bool:
        """
        Validate UUID format
        
        Args:
            uuid: UUID string to validate
            
        Returns:
            bool: True if valid, False otherwise
        """
        pattern = r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
        return bool(re.match(pattern, uuid.lower()))
    
    def remove_null_bytes(self, value: str) -> str:
        """Remove null bytes from string"""
        return value.replace('\x00', '')
    
    def normalize_whitespace(self, value: str) -> str:
        """Normalize whitespace in string"""
        return ' '.join(value.split())
    
    def truncate(self, value: str, max_length: int) -> str:
        """Truncate string to maximum length"""
        return value[:max_length] if len(value) > max_length else value
    
    def validate_content_type(self, filename: str, allowed_types: List[str]) -> bool:
        """
        Validate file extension against allowed types
        
        Args:
            filename: File name to check
            allowed_types: List of allowed extensions (e.g., ['jpg', 'png'])
            
        Returns:
            bool: True if allowed, False otherwise
        """
        if '.' not in filename:
            return False
        
        extension = filename.rsplit('.', 1)[1].lower()
        return extension in allowed_types
    
    def validate_file_size(self, file_size: int, max_size: int) -> bool:
        """
        Validate file size
        
        Args:
            file_size: File size in bytes
            max_size: Maximum allowed size in bytes
            
        Returns:
            bool: True if within limit, False otherwise
        """
        return file_size <= max_size


class CSRFProtection:
    """
    CSRF Token Management
    """
    
    def __init__(self, secret_key: str):
        self.secret_key = secret_key
    
    def generate_token(self, session_id: str) -> str:
        """
        Generate CSRF token for session
        
        Args:
            session_id: User session identifier
            
        Returns:
            str: CSRF token
        """
        import hmac
        import hashlib
        import time
        
        timestamp = str(int(time.time()))
        message = f"{session_id}:{timestamp}"
        
        signature = hmac.new(
            self.secret_key.encode(),
            message.encode(),
            hashlib.sha256
        ).hexdigest()
        
        return f"{timestamp}.{signature}"
    
    def validate_token(self, token: str, session_id: str, max_age: int = 3600) -> bool:
        """
        Validate CSRF token
        
        Args:
            token: CSRF token to validate
            session_id: User session identifier
            max_age: Maximum token age in seconds
            
        Returns:
            bool: True if valid, False otherwise
        """
        import hmac
        import hashlib
        import time
        
        try:
            timestamp_str, signature = token.split('.')
            timestamp = int(timestamp_str)
            
            # Check token age
            if time.time() - timestamp > max_age:
                return False
            
            # Verify signature
            message = f"{session_id}:{timestamp_str}"
            expected_signature = hmac.new(
                self.secret_key.encode(),
                message.encode(),
                hashlib.sha256
            ).hexdigest()
            
            return hmac.compare_digest(signature, expected_signature)
            
        except (ValueError, AttributeError):
            return False
    
    def require_csrf_token(self):
        """Decorator to require valid CSRF token"""
        def decorator(f):
            @wraps(f)
            def decorated_function(*args, **kwargs):
                csrf_token = request.headers.get('X-CSRF-Token') or request.form.get('csrf_token')
                
                if not csrf_token:
                    return jsonify({'error': 'Missing CSRF token'}), 403
                
                # Get session ID from request context
                from flask import g
                session_id = getattr(g, 'session_id', None)
                
                if not session_id:
                    return jsonify({'error': 'Invalid session'}), 403
                
                if not self.validate_token(csrf_token, session_id):
                    return jsonify({'error': 'Invalid CSRF token'}), 403
                
                return f(*args, **kwargs)
            
            return decorated_function
        return decorator
