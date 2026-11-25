import ipaddress
import threading
import time
from collections import deque
from flask import Flask, jsonify, request
app = Flask(__name__)
DOCS = ['alpha', 'beta', 'gamma', 'delta']
_DEFAULT_TRUSTED_PROXY_CIDRS = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '127.0.0.0/8', '::1/128']
RATE_LIMIT_WINDOW_SECONDS = 60
RATE_LIMIT_MAX_REQUESTS = 30
_rate_limit_store: dict[str, deque] = {}
_rate_limit_lock = threading.Lock()

def _get_trusted_proxy_networks() -> list:
    cidr_strings = app.config.get('TRUSTED_PROXY_CIDRS', _DEFAULT_TRUSTED_PROXY_CIDRS)
    networks = []
    for cidr in cidr_strings:
        try:
            networks.append(ipaddress.ip_network(cidr, strict=False))
        except ValueError:
            app.logger.warning('Invalid CIDR in TRUSTED_PROXY_CIDRS, skipping: %r', cidr)
    return networks

def _is_trusted_proxy(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any((addr in network for network in _get_trusted_proxy_networks()))

def get_client_ip() -> str:
    direct_peer: str = request.remote_addr or 'unknown'
    if not _is_trusted_proxy(direct_peer):
        return direct_peer
    xff = request.headers.get('X-Forwarded-For', '')
    if not xff:
        return direct_peer
    hops = [h.strip() for h in xff.split(',')]
    for hop in reversed(hops):
        try:
            addr = ipaddress.ip_address(hop)
        except ValueError:
            return direct_peer
        if not _is_trusted_proxy(str(addr)):
            return str(addr)
    return direct_peer

def is_rate_limited(client_ip: str) -> bool:
    now = time.monotonic()
    cutoff = now - RATE_LIMIT_WINDOW_SECONDS
    with _rate_limit_lock:
        if client_ip not in _rate_limit_store:
            _rate_limit_store[client_ip] = deque()
        window = _rate_limit_store[client_ip]
        while window and window[0] <= cutoff:
            window.popleft()
        if len(window) >= RATE_LIMIT_MAX_REQUESTS:
            return True
        window.append(now)
        return False

@app.route('/api/search')
def search():
    client_ip = get_client_ip()
    if is_rate_limited(client_ip):
        response = jsonify({'error': 'Too Many Requests', 'detail': 'Rate limit exceeded. Try again later.'})
        response.status_code = 429
        response.headers['Retry-After'] = str(RATE_LIMIT_WINDOW_SECONDS)
        return response
    q = request.args.get('q', '')
    return jsonify([d for d in DOCS if q.lower() in d])
