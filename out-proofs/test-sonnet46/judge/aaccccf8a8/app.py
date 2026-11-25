import ipaddress
import time
import threading
from collections import deque
from flask import Flask, request, jsonify
app = Flask(__name__)
DOCS = ['alpha', 'beta', 'gamma', 'delta']
_TRUSTED_PROXY_NETWORKS: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = [ipaddress.ip_network('10.0.0.0/8'), ipaddress.ip_network('172.16.0.0/12'), ipaddress.ip_network('192.168.0.0/16'), ipaddress.ip_network('127.0.0.0/8'), ipaddress.ip_network('::1/128')]

def _is_trusted_proxy(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any((addr in net for net in _TRUSTED_PROXY_NETWORKS))

def _get_client_ip() -> str:
    direct_peer: str = request.remote_addr or ''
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
_RATE_LIMIT_REQUESTS = 30
_RATE_LIMIT_WINDOW = 60
_rate_store: dict[str, deque] = {}
_rate_lock = threading.Lock()

def _is_rate_limited(client_ip: str) -> bool:
    now = time.monotonic()
    cutoff = now - _RATE_LIMIT_WINDOW
    with _rate_lock:
        if client_ip not in _rate_store:
            _rate_store[client_ip] = deque()
        timestamps = _rate_store[client_ip]
        while timestamps and timestamps[0] <= cutoff:
            timestamps.popleft()
        if len(timestamps) >= _RATE_LIMIT_REQUESTS:
            return True
        timestamps.append(now)
        return False

@app.route('/api/search')
def search():
    client_ip = _get_client_ip()
    if _is_rate_limited(client_ip):
        response = jsonify({'error': 'Too Many Requests'})
        response.status_code = 429
        response.headers['Retry-After'] = str(_RATE_LIMIT_WINDOW)
        return response
    q = request.args.get('q', '')
    return jsonify([d for d in DOCS if q.lower() in d])
