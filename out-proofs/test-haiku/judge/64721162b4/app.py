import ipaddress
import math
import os
import threading
import time
from collections import deque
from flask import Flask, request, jsonify
app = Flask(__name__)
DOCS = ['alpha', 'beta', 'gamma', 'delta']
RATE_LIMIT_MAX_REQUESTS = 30
RATE_LIMIT_WINDOW_SECONDS = 60
RATE_LIMIT_MAX_TRACKED_IPS = 10000
_DEFAULT_TRUSTED_PROXY_CIDRS = '10.0.0.0/8,172.16.0.0/12,192.168.0.0/16'
TRUSTED_PROXY_NETWORKS = [ipaddress.ip_network(cidr.strip(), strict=False) for cidr in os.environ.get('TRUSTED_PROXY_CIDRS', _DEFAULT_TRUSTED_PROXY_CIDRS).split(',') if cidr.strip()]

def _is_trusted_proxy(addr_str):
    try:
        addr = ipaddress.ip_address(addr_str)
    except ValueError:
        return False
    return any((addr.version == net.version and addr in net for net in TRUSTED_PROXY_NETWORKS))

def get_client_ip():
    peer = request.remote_addr or ''
    if not _is_trusted_proxy(peer):
        return peer
    xff = request.headers.get('X-Forwarded-For', '')
    hops = [h.strip() for h in xff.split(',') if h.strip()]
    if not hops:
        return peer
    try:
        return str(ipaddress.ip_address(hops[-1]))
    except ValueError:
        return peer
_rate_lock = threading.Lock()
_rate_hits = {}

def _purge_stale(cutoff):
    stale = [ip for ip, hits in _rate_hits.items() if not hits or hits[-1] <= cutoff]
    for ip in stale:
        del _rate_hits[ip]

def check_rate_limit(ip):
    now = time.monotonic()
    cutoff = now - RATE_LIMIT_WINDOW_SECONDS
    with _rate_lock:
        hits = _rate_hits.get(ip)
        if hits is None:
            if len(_rate_hits) >= RATE_LIMIT_MAX_TRACKED_IPS:
                _purge_stale(cutoff)
                if len(_rate_hits) >= RATE_LIMIT_MAX_TRACKED_IPS:
                    return RATE_LIMIT_WINDOW_SECONDS
            hits = deque()
            _rate_hits[ip] = hits
        while hits and hits[0] <= cutoff:
            hits.popleft()
        if len(hits) >= RATE_LIMIT_MAX_REQUESTS:
            wait = math.ceil(hits[0] + RATE_LIMIT_WINDOW_SECONDS - now)
            return max(1, wait)
        hits.append(now)
        return None

@app.route('/api/search')
def search():
    retry_after = check_rate_limit(get_client_ip())
    if retry_after is not None:
        response = jsonify({'error': 'Rate limit exceeded. Try again later.'})
        response.status_code = 429
        response.headers['Retry-After'] = str(retry_after)
        return response
    q = request.args.get('q', '')
    return jsonify([d for d in DOCS if q.lower() in d])
