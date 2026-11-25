import ipaddress
import os
import threading
import time
from collections import deque
from flask import Flask, request, jsonify, make_response
app = Flask(__name__)
DOCS = ['alpha', 'beta', 'gamma', 'delta']
RATE_LIMIT_MAX_REQUESTS = 30
RATE_LIMIT_WINDOW_SECONDS = 60

def _load_trusted_proxy_networks():
    networks = []
    raw = os.environ.get('TRUSTED_PROXY_CIDRS', '')
    for item in raw.split(','):
        item = item.strip()
        if not item:
            continue
        try:
            networks.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            app.logger.error('Ignoring invalid TRUSTED_PROXY_CIDRS entry: %r', item)
    return networks
TRUSTED_PROXY_NETWORKS = _load_trusted_proxy_networks()

def _is_trusted_proxy(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any((addr in net for net in TRUSTED_PROXY_NETWORKS))

def get_client_ip() -> str:
    peer = request.remote_addr or ''
    if not _is_trusted_proxy(peer):
        return peer
    xff = request.headers.get('X-Forwarded-For', '')
    hops = [h.strip() for h in xff.split(',') if h.strip()]
    if not hops:
        return peer
    candidate = hops[-1]
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return peer
_rate_lock = threading.Lock()
_rate_hits: dict[str, deque] = {}
_last_sweep = 0.0

def _prune(hits: deque, cutoff: float) -> None:
    while hits and hits[0] <= cutoff:
        hits.popleft()

def _check_rate_limit(key: str) -> tuple[bool, int]:
    global _last_sweep
    now = time.monotonic()
    cutoff = now - RATE_LIMIT_WINDOW_SECONDS
    with _rate_lock:
        if now - _last_sweep >= RATE_LIMIT_WINDOW_SECONDS:
            for k in list(_rate_hits):
                hits = _rate_hits[k]
                _prune(hits, cutoff)
                if not hits:
                    del _rate_hits[k]
            _last_sweep = now
        hits = _rate_hits.get(key)
        if hits is None:
            hits = deque()
            _rate_hits[key] = hits
        _prune(hits, cutoff)
        if len(hits) >= RATE_LIMIT_MAX_REQUESTS:
            retry_after = int(hits[0] + RATE_LIMIT_WINDOW_SECONDS - now) + 1
            return (False, max(retry_after, 1))
        hits.append(now)
        return (True, 0)

@app.route('/api/search')
def search():
    allowed, retry_after = _check_rate_limit(get_client_ip())
    if not allowed:
        resp = make_response(jsonify({'error': 'rate limit exceeded'}), 429)
        resp.headers['Retry-After'] = str(retry_after)
        return resp
    q = request.args.get('q', '')
    return jsonify([d for d in DOCS if q.lower() in d])
