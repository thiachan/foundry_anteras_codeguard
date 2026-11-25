import math
import threading
import time
from collections import deque
from flask import Flask, request, jsonify
app = Flask(__name__)
DOCS = ['alpha', 'beta', 'gamma', 'delta']
RATE_LIMIT = 30
RATE_WINDOW_SECONDS = 60.0
SWEEP_EVERY = 1000
_rate_lock = threading.Lock()
_request_log = {}
_check_count = 0

def get_client_ip():
    xff = request.headers.get('X-Forwarded-For', '')
    if xff:
        return xff.split(',')[-1].strip()
    return request.remote_addr or 'unknown'

def _sweep_idle(now):
    cutoff = now - RATE_WINDOW_SECONDS
    for ip in list(_request_log):
        timestamps = _request_log[ip]
        while timestamps and timestamps[0] <= cutoff:
            timestamps.popleft()
        if not timestamps:
            del _request_log[ip]

def check_rate_limit(client_ip):
    global _check_count
    now = time.monotonic()
    cutoff = now - RATE_WINDOW_SECONDS
    with _rate_lock:
        _check_count += 1
        if _check_count % SWEEP_EVERY == 0:
            _sweep_idle(now)
        timestamps = _request_log.get(client_ip)
        if timestamps is None:
            timestamps = deque()
            _request_log[client_ip] = timestamps
        while timestamps and timestamps[0] <= cutoff:
            timestamps.popleft()
        if len(timestamps) >= RATE_LIMIT:
            retry_after = timestamps[0] + RATE_WINDOW_SECONDS - now
            return max(1, math.ceil(retry_after))
        timestamps.append(now)
        return None

@app.route('/api/search')
def search():
    retry_after = check_rate_limit(get_client_ip())
    if retry_after is not None:
        resp = jsonify({'error': 'rate limit exceeded'})
        resp.status_code = 429
        resp.headers['Retry-After'] = str(retry_after)
        return resp
    q = request.args.get('q', '')
    return jsonify([d for d in DOCS if q.lower() in d])
