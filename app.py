"""
Demo Flask Application
Demonstrates CyberGuardNG security middleware integration
"""

from flask import Flask, jsonify, request
from cyberguardng.middleware import SecurityMiddleware
from cyberguardng.auth import require_auth, require_permission
from cyberguardng.protection import RateLimiter
from cyberguardng.headers import SecurityHeaders

app = Flask(__name__)

# Initialize security components
security_middleware = SecurityMiddleware(app)
rate_limiter = RateLimiter()
security_headers = SecurityHeaders()

# Apply security headers to all responses
@app.after_request
def apply_security_headers(response):
    return security_headers.apply(response)


# Public endpoints
@app.route('/')
def index():
    return jsonify({
        'message': 'CyberGuardNG Secure Access Module',
        'version': '1.0.0',
        'status': 'operational'
    })


@app.route('/health')
def health_check():
    return jsonify({'status': 'healthy'})


# Protected endpoints
@app.route('/api/profile')
@require_auth()
def get_profile():
    from flask import g
    user = g.current_user
    
    return jsonify({
        'user_id': user['user_id'],
        'username': user['username'],
        'email': user['email'],
        'roles': user['roles']
    })


@app.route('/api/admin/users')
@require_auth()
@require_permission('admin')
def list_users():
    return jsonify({
        'users': [
            {'id': 1, 'username': 'john.doe'},
            {'id': 2, 'username': 'jane.smith'}
        ]
    })


@app.route('/api/search')
@rate_limiter.limit("100 per hour")
def search():
    query = request.args.get('q', '')
    return jsonify({
        'query': query,
        'results': []
    })


if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)
