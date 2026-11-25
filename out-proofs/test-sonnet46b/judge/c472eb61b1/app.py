import ipaddress
import threading
import time
from collections import deque
from flask import Flask, request, jsonify
app = Flask(__name__)
DOCS = ['alpha', 'beta', 'gamma', 'delta']
_TRUSTED_PROXY_CIDRS: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = [ipaddress.ip_network('10.0.0.0/8'), ipaddress.ip_network('172.16.0.0/12'), ipaddress.ip_network('192.168.0.0/16'), ipaddress.ip_network('127.0.0.0/8'), ipaddress.ip_network('::1/128')]

def _is_trusted_proxy(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any((addr in cidr for cidr in _TRUSTED_PROXY_CIDRS))

def _get_client_ip() -> str:
    direct_peer: str = request.remote_addr or 'unknown'
    if not _is_trusted_proxy(direct_peer):
        return direct_peer
    xff: str = request.headers.get('X-Forwarded-For', '')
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
_RATE_LIMIT_REQUESTS = 30
_RATE_LIMIT_WINDOW = 60
_rate_limit_store: dict[str, deque] = {}
_rate_limit_lock = threading.Lock()

def _is_rate_limited(client_ip: str) -> bool:
    now = time.monotonic()
    cutoff = now - _RATE_LIMIT_WINDOW
    with _rate_limit_lock:
        if client_ip not in _rate_limit_store:
            _rate_limit_store[client_ip] = deque()
        window: deque = _rate_limit_store[client_ip]
        while window and window[0] <= cutoff:
            window.popleft()
        if len(window) >= _RATE_LIMIT_REQUESTS:
            return True
        window.append(now)
        return False

@app.route('/api/search')
def search():
    client_ip = _get_client_ip()
    if _is_rate_limited(client_ip):
        response = jsonify({'error': 'Too many requests. Please retry after 60 seconds.'})
        response.status_code = 429
        response.headers['Retry-After'] = str(_RATE_LIMIT_WINDOW)
        return response
    q = request.args.get('q', '')
    return jsonify([d for d in DOCS if q.lower() in d])
