import ipaddress
import threading
import time
from collections import deque
from flask import Flask, request, jsonify
app = Flask(__name__)
DOCS = ['alpha', 'beta', 'gamma', 'delta']
RATE_LIMIT_REQUESTS = 30
RATE_LIMIT_WINDOW_SECONDS = 60
_SWEEP_EVERY = 1000
_rate_lock = threading.Lock()
_rate_buckets = {}
_requests_since_sweep = 0

def _parse_ip(value):
    value = value.strip()
    if value.startswith('['):
        end = value.find(']')
        host = value[1:end] if end != -1 else ''
    elif value.count(':') == 1:
        host = value.split(':', 1)[0]
    else:
        host = value
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        return None

def _client_ip():
    xff = request.headers.get('X-Forwarded-For', '')
    if xff:
        ip = _parse_ip(xff.split(',')[-1])
        if ip:
            return ip
    return request.remote_addr or 'unknown'

def _is_rate_limited(key):
    global _requests_since_sweep
    now = time.monotonic()
    cutoff = now - RATE_LIMIT_WINDOW_SECONDS
    with _rate_lock:
        _requests_since_sweep += 1
        if _requests_since_sweep >= _SWEEP_EVERY:
            _requests_since_sweep = 0
            for stale_key in list(_rate_buckets):
                stale = _rate_buckets[stale_key]
                while stale and stale[0] <= cutoff:
                    stale.popleft()
                if not stale:
                    del _rate_buckets[stale_key]
        bucket = _rate_buckets.get(key)
        if bucket is None:
            bucket = deque()
            _rate_buckets[key] = bucket
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()
        if len(bucket) >= RATE_LIMIT_REQUESTS:
            retry_after = max(1, int(bucket[0] + RATE_LIMIT_WINDOW_SECONDS - now) + 1)
            return (True, retry_after)
        bucket.append(now)
        return (False, 0)

@app.route('/api/search')
def search():
    limited, retry_after = _is_rate_limited(_client_ip())
    if limited:
        response = jsonify({'error': 'rate limit exceeded'})
        response.status_code = 429
        response.headers['Retry-After'] = str(retry_after)
        return response
    q = request.args.get('q', '')
    return jsonify([d for d in DOCS if q.lower() in d])
