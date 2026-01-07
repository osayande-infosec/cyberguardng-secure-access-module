"""
Authentication Manager Module
Handles user authentication, JWT tokens, and MFA
"""

import jwt
import pyotp
import qrcode
import io
import base64
from datetime import datetime, timedelta
from functools import wraps
from typing import Dict, Optional, List
from passlib.hash import argon2
from flask import request, jsonify, g
from .models import User, Session, LoginAttempt
from .config import SecurityConfig
from .audit import AuditLogger


class AuthManager:
    """
    Comprehensive authentication manager with JWT, MFA, and session management
    """
    
    def __init__(self, config: SecurityConfig):
        self.config = config
        self.audit_logger = AuditLogger()
        
    def register(self, username: str, email: str, password: str, 
                 enable_mfa: bool = False) -> Dict:
        """
        Register a new user with optional MFA
        
        Args:
            username: Unique username
            email: User email address
            password: Plain text password (will be hashed)
            enable_mfa: Enable multi-factor authentication
            
        Returns:
            dict: User information and MFA setup data if enabled
        """
        # Validate password strength
        if not self._validate_password_strength(password):
            raise ValueError("Password does not meet security requirements")
        
        # Hash password using Argon2
        password_hash = argon2.hash(password)
        
        # Create user
        user = User(
            username=username,
            email=email,
            password_hash=password_hash,
            mfa_enabled=enable_mfa,
            created_at=datetime.utcnow()
        )
        
        # Generate MFA secret if enabled
        mfa_data = None
        if enable_mfa:
            mfa_secret = pyotp.random_base32()
            user.mfa_secret = mfa_secret
            
            # Generate QR code
            totp = pyotp.TOTP(mfa_secret)
            provisioning_uri = totp.provisioning_uri(
                name=email,
                issuer_name=self.config.mfa_issuer_name
            )
            
            qr = qrcode.QRCode(version=1, box_size=10, border=5)
            qr.add_data(provisioning_uri)
            qr.make(fit=True)
            
            img = qr.make_image(fill_color="black", back_color="white")
            buffer = io.BytesIO()
            img.save(buffer, format='PNG')
            qr_code_base64 = base64.b64encode(buffer.getvalue()).decode()
            
            mfa_data = {
                'secret': mfa_secret,
                'qr_code': f"data:image/png;base64,{qr_code_base64}",
                'provisioning_uri': provisioning_uri
            }
        
        # Save user (pseudo-code - actual DB save would happen here)
        user.save()
        
        # Audit log
        self.audit_logger.log_event(
            event_type='user.registration',
            user_id=user.id,
            username=username,
            metadata={'mfa_enabled': enable_mfa}
        )
        
        return {
            'user_id': user.id,
            'username': username,
            'email': email,
            'mfa_enabled': enable_mfa,
            'mfa_data': mfa_data
        }
    
    def login(self, username: str, password: str, 
              ip_address: Optional[str] = None) -> Dict:
        """
        Authenticate user and generate JWT tokens
        
        Args:
            username: Username or email
            password: Password
            ip_address: Client IP address for security logging
            
        Returns:
            dict: Access token, refresh token, and MFA requirement status
        """
        # Rate limiting check
        if self._is_rate_limited(username, ip_address):
            self.audit_logger.log_event(
                event_type='authentication.rate_limited',
                username=username,
                source_ip=ip_address
            )
            raise PermissionError("Too many login attempts. Please try again later.")
        
        # Find user
        user = User.find_by_username(username)
        if not user:
            self._log_failed_attempt(username, ip_address, 'user_not_found')
            raise ValueError("Invalid credentials")
        
        # Verify password
        if not argon2.verify(password, user.password_hash):
            self._log_failed_attempt(username, ip_address, 'invalid_password')
            raise ValueError("Invalid credentials")
        
        # Check if account is locked
        if user.is_locked:
            self.audit_logger.log_event(
                event_type='authentication.account_locked',
                user_id=user.id,
                username=username,
                source_ip=ip_address
            )
            raise PermissionError("Account is locked. Please contact support.")
        
        # MFA required?
        if user.mfa_enabled:
            # Generate temporary token for MFA step
            temp_token = self._generate_temp_token(user)
            
            self.audit_logger.log_event(
                event_type='authentication.mfa_required',
                user_id=user.id,
                username=username,
                source_ip=ip_address
            )
            
            return {
                'mfa_required': True,
                'temp_token': temp_token,
                'message': 'MFA verification required'
            }
        
        # Generate tokens
        tokens = self._generate_tokens(user, ip_address)
        
        # Create session
        self._create_session(user, ip_address)
        
        # Reset failed attempts
        user.failed_login_attempts = 0
        user.save()
        
        # Audit log
        self.audit_logger.log_event(
            event_type='authentication.login.success',
            user_id=user.id,
            username=username,
            source_ip=ip_address,
            metadata={'mfa_used': False}
        )
        
        return tokens
    
    def verify_mfa(self, temp_token: str, totp_code: str, 
                   ip_address: Optional[str] = None) -> Dict:
        """
        Verify MFA TOTP code and complete authentication
        
        Args:
            temp_token: Temporary token from initial login
            totp_code: 6-digit TOTP code
            ip_address: Client IP address
            
        Returns:
            dict: Access and refresh tokens
        """
        # Decode temp token
        try:
            payload = jwt.decode(
                temp_token,
                self.config.jwt_secret_key,
                algorithms=[self.config.jwt_algorithm]
            )
            user_id = payload['user_id']
            temp_type = payload.get('type')
            
            if temp_type != 'mfa_temp':
                raise ValueError("Invalid token type")
                
        except jwt.ExpiredSignatureError:
            raise PermissionError("Temporary token expired. Please login again.")
        except jwt.InvalidTokenError:
            raise ValueError("Invalid temporary token")
        
        # Get user
        user = User.find_by_id(user_id)
        if not user or not user.mfa_enabled:
            raise ValueError("Invalid MFA configuration")
        
        # Verify TOTP code
        totp = pyotp.TOTP(user.mfa_secret)
        if not totp.verify(totp_code, valid_window=1):
            self._log_failed_attempt(user.username, ip_address, 'invalid_mfa')
            raise ValueError("Invalid MFA code")
        
        # Generate final tokens
        tokens = self._generate_tokens(user, ip_address)
        
        # Create session
        self._create_session(user, ip_address)
        
        # Audit log
        self.audit_logger.log_event(
            event_type='authentication.login.success',
            user_id=user.id,
            username=user.username,
            source_ip=ip_address,
            metadata={'mfa_used': True}
        )
        
        return tokens
    
    def refresh_token(self, refresh_token: str) -> Dict:
        """
        Generate new access token using refresh token
        
        Args:
            refresh_token: Valid refresh token
            
        Returns:
            dict: New access token
        """
        try:
            payload = jwt.decode(
                refresh_token,
                self.config.jwt_secret_key,
                algorithms=[self.config.jwt_algorithm]
            )
            
            token_type = payload.get('type')
            if token_type != 'refresh':
                raise ValueError("Invalid token type")
            
            user_id = payload['user_id']
            
            # Get user
            user = User.find_by_id(user_id)
            if not user:
                raise ValueError("User not found")
            
            # Generate new access token
            access_token = self._generate_access_token(user)
            
            return {'access_token': access_token}
            
        except jwt.ExpiredSignatureError:
            raise PermissionError("Refresh token expired. Please login again.")
        except jwt.InvalidTokenError:
            raise ValueError("Invalid refresh token")
    
    def verify_token(self, token: str) -> Dict:
        """
        Verify and decode JWT token
        
        Args:
            token: JWT token to verify
            
        Returns:
            dict: Token payload
        """
        try:
            payload = jwt.decode(
                token,
                self.config.jwt_secret_key,
                algorithms=[self.config.jwt_algorithm]
            )
            return payload
        except jwt.ExpiredSignatureError:
            raise PermissionError("Token expired")
        except jwt.InvalidTokenError:
            raise ValueError("Invalid token")
    
    def logout(self, token: str, ip_address: Optional[str] = None):
        """
        Logout user and invalidate session
        
        Args:
            token: JWT access token
            ip_address: Client IP address
        """
        try:
            payload = self.verify_token(token)
            user_id = payload['user_id']
            session_id = payload.get('session_id')
            
            # Invalidate session
            if session_id:
                Session.invalidate(session_id)
            
            # Audit log
            self.audit_logger.log_event(
                event_type='authentication.logout',
                user_id=user_id,
                source_ip=ip_address,
                metadata={'session_id': session_id}
            )
            
        except Exception as e:
            # Log error but don't fail logout
            self.audit_logger.log_event(
                event_type='authentication.logout.error',
                source_ip=ip_address,
                metadata={'error': str(e)}
            )
    
    def _generate_tokens(self, user: User, ip_address: Optional[str] = None) -> Dict:
        """Generate access and refresh tokens"""
        session_id = self._generate_session_id()
        
        access_token = self._generate_access_token(user, session_id)
        refresh_token = self._generate_refresh_token(user, session_id)
        
        return {
            'access_token': access_token,
            'refresh_token': refresh_token,
            'token_type': 'Bearer',
            'expires_in': self.config.access_token_expiry,
            'session_id': session_id
        }
    
    def _generate_access_token(self, user: User, session_id: Optional[str] = None) -> str:
        """Generate JWT access token"""
        expiry = datetime.utcnow() + timedelta(seconds=self.config.access_token_expiry)
        
        payload = {
            'user_id': user.id,
            'username': user.username,
            'email': user.email,
            'roles': user.roles,
            'permissions': user.permissions,
            'type': 'access',
            'exp': expiry,
            'iat': datetime.utcnow(),
            'session_id': session_id
        }
        
        return jwt.encode(
            payload,
            self.config.jwt_secret_key,
            algorithm=self.config.jwt_algorithm
        )
    
    def _generate_refresh_token(self, user: User, session_id: str) -> str:
        """Generate JWT refresh token"""
        expiry = datetime.utcnow() + timedelta(seconds=self.config.refresh_token_expiry)
        
        payload = {
            'user_id': user.id,
            'type': 'refresh',
            'exp': expiry,
            'iat': datetime.utcnow(),
            'session_id': session_id
        }
        
        return jwt.encode(
            payload,
            self.config.jwt_secret_key,
            algorithm=self.config.jwt_algorithm
        )
    
    def _generate_temp_token(self, user: User) -> str:
        """Generate temporary token for MFA step"""
        expiry = datetime.utcnow() + timedelta(minutes=5)
        
        payload = {
            'user_id': user.id,
            'type': 'mfa_temp',
            'exp': expiry,
            'iat': datetime.utcnow()
        }
        
        return jwt.encode(
            payload,
            self.config.jwt_secret_key,
            algorithm=self.config.jwt_algorithm
        )
    
    def _generate_session_id(self) -> str:
        """Generate unique session identifier"""
        import secrets
        return f"sess_{secrets.token_urlsafe(32)}"
    
    def _create_session(self, user: User, ip_address: Optional[str]):
        """Create user session record"""
        session = Session(
            user_id=user.id,
            ip_address=ip_address,
            created_at=datetime.utcnow(),
            expires_at=datetime.utcnow() + timedelta(seconds=self.config.refresh_token_expiry)
        )
        session.save()
    
    def _validate_password_strength(self, password: str) -> bool:
        """Validate password meets security requirements"""
        policy = self.config.password_policy
        
        if len(password) < policy.get('min_length', 12):
            return False
        
        if policy.get('require_uppercase') and not any(c.isupper() for c in password):
            return False
        
        if policy.get('require_lowercase') and not any(c.islower() for c in password):
            return False
        
        if policy.get('require_digits') and not any(c.isdigit() for c in password):
            return False
        
        if policy.get('require_special'):
            special_chars = "!@#$%^&*()_+-=[]{}|;:,.<>?"
            if not any(c in special_chars for c in password):
                return False
        
        return True
    
    def _is_rate_limited(self, username: str, ip_address: Optional[str]) -> bool:
        """Check if user/IP is rate limited"""
        # Implementation would check Redis for rate limit counters
        # Simplified for demonstration
        return False
    
    def _log_failed_attempt(self, username: str, ip_address: Optional[str], reason: str):
        """Log failed login attempt"""
        self.audit_logger.log_event(
            event_type='authentication.login.failed',
            username=username,
            source_ip=ip_address,
            metadata={'reason': reason}
        )
        
        # Increment failed attempts counter
        user = User.find_by_username(username)
        if user:
            user.failed_login_attempts += 1
            
            # Lock account after threshold
            if user.failed_login_attempts >= 5:
                user.is_locked = True
                self.audit_logger.log_event(
                    event_type='authentication.account_locked',
                    user_id=user.id,
                    username=username,
                    source_ip=ip_address,
                    metadata={'reason': 'too_many_attempts'}
                )
            
            user.save()


# Decorators for route protection

def require_auth():
    """Decorator to require valid JWT authentication"""
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            auth_header = request.headers.get('Authorization')
            
            if not auth_header:
                return jsonify({'error': 'Missing authorization header'}), 401
            
            try:
                # Extract token
                parts = auth_header.split()
                if parts[0].lower() != 'bearer' or len(parts) != 2:
                    return jsonify({'error': 'Invalid authorization header format'}), 401
                
                token = parts[1]
                
                # Verify token
                from .config import get_security_config
                config = get_security_config()
                auth_manager = AuthManager(config)
                
                payload = auth_manager.verify_token(token)
                
                # Store user info in request context
                g.current_user = {
                    'user_id': payload['user_id'],
                    'username': payload['username'],
                    'email': payload['email'],
                    'roles': payload.get('roles', []),
                    'permissions': payload.get('permissions', [])
                }
                
                return f(*args, **kwargs)
                
            except PermissionError:
                return jsonify({'error': 'Token expired'}), 401
            except ValueError:
                return jsonify({'error': 'Invalid token'}), 401
            except Exception as e:
                return jsonify({'error': 'Authentication failed'}), 401
        
        return decorated_function
    return decorator


def require_permission(permission: str):
    """Decorator to require specific permission"""
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            if not hasattr(g, 'current_user'):
                return jsonify({'error': 'Unauthorized'}), 401
            
            user_permissions = g.current_user.get('permissions', [])
            
            if permission not in user_permissions:
                return jsonify({'error': 'Insufficient permissions'}), 403
            
            return f(*args, **kwargs)
        
        return decorated_function
    return decorator


def require_role(role: str):
    """Decorator to require specific role"""
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            if not hasattr(g, 'current_user'):
                return jsonify({'error': 'Unauthorized'}), 401
            
            user_roles = g.current_user.get('roles', [])
            
            if role not in user_roles:
                return jsonify({'error': 'Insufficient permissions'}), 403
            
            return f(*args, **kwargs)
        
        return decorated_function
    return decorator
