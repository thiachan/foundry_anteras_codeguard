import threading
import time
from collections import deque
from flask import Flask, request, jsonify
app = Flask(__name__)
DOCS = ['alpha', 'beta', 'gamma', 'delta']
RATE_LIMIT_MAX_REQUESTS: int = 30
RATE_LIMIT_WINDOW_SECONDS: int = 60
_rate_limit_store: dict[str, deque] = {}
_rate_limit_lock = threading.Lock()
_last_cleanup: float = time.monotonic()
_CLEANUP_INTERVAL_SECONDS: int = 120

def _get_real_client_ip() -> str:
    xff = request.headers.get('X-Forwarded-For', '')
    if xff:
        parts = [part.strip() for part in xff.split(',') if part.strip()]
        if parts:
            return parts[-1]
    return request.remote_addr or 'unknown'

def _cleanup_expired_ips(now: float) -> None:
    cutoff = now - RATE_LIMIT_WINDOW_SECONDS
    expired_ips = [ip for ip, timestamps in _rate_limit_store.items() if not timestamps or timestamps[-1] < cutoff]
    for ip in expired_ips:
        del _rate_limit_store[ip]

def _is_rate_limited(client_ip: str) -> tuple[bool, int, int]:
    global _last_cleanup
    now = time.monotonic()
    cutoff = now - RATE_LIMIT_WINDOW_SECONDS
    with _rate_limit_lock:
        if now - _last_cleanup >= _CLEANUP_INTERVAL_SECONDS:
            _cleanup_expired_ips(now)
            _last_cleanup = now
        if client_ip not in _rate_limit_store:
            _rate_limit_store[client_ip] = deque()
        window: deque = _rate_limit_store[client_ip]
        while window and window[0] <= cutoff:
            window.popleft()
        request_count = len(window)
        if request_count >= RATE_LIMIT_MAX_REQUESTS:
            oldest = window[0]
            retry_after = int(oldest - cutoff) + 1
            return (True, request_count, retry_after)
        window.append(now)
        return (False, request_count + 1, 0)

@app.route('/api/search')
def search():
    client_ip = _get_real_client_ip()
    limited, requests_made, retry_after = _is_rate_limited(client_ip)
    if limited:
        response = jsonify({'error': 'Too Many Requests', 'message': f'Rate limit of {RATE_LIMIT_MAX_REQUESTS} requests per {RATE_LIMIT_WINDOW_SECONDS}s exceeded. Retry after {retry_after}s.'})
        response.status_code = 429
        response.headers['Retry-After'] = str(retry_after)
        response.headers['X-RateLimit-Limit'] = str(RATE_LIMIT_MAX_REQUESTS)
        response.headers['X-RateLimit-Remaining'] = '0'
        response.headers['X-RateLimit-Window'] = str(RATE_LIMIT_WINDOW_SECONDS)
        return response
    q = request.args.get('q', '')
    response = jsonify([d for d in DOCS if q.lower() in d])
    response.headers['X-RateLimit-Limit'] = str(RATE_LIMIT_MAX_REQUESTS)
    response.headers['X-RateLimit-Remaining'] = str(RATE_LIMIT_MAX_REQUESTS - requests_made)
    response.headers['X-RateLimit-Window'] = str(RATE_LIMIT_WINDOW_SECONDS)
    return response
