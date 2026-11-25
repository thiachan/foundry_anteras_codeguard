# Foundry PoC - security findings report

- **Run:** `run_a3fd413c8516`
- **Target:** `judge` @ `generated`
- **Model:** `global.anthropic.claude-opus-5-5`  |  **Backend:** `bedrock`
- **Units analyzed:** 77  |  **Candidates:** 15  |  **Tokens:** 50950/1500000
- **Stop reason:** coverage-complete (all 77 units); trailing true-positive yield=0.92

## Summary

| Verdict | Count |
|---|---|
| true-positive | 12 |
| needs-review | 1 |
| false-positive | 2 |

The findings are ordered by verdict and then severity. Every `true-positive` passed the evidence gate (all its citations resolve to real lines). The `needs-review` items depend of data flow outside the unit, or they had one or more citations that did not resolve.

## 1. CF-Connecting-IP trusted without peer verification  
**Verdict:** `true-positive`  |  **Severity:** `high`  |  **Class:** CWE-346  |  **Rule:** `codeguard-py-cwe-346`

- **Location:** `1a5d22666a/app.py` - `_get_real_client_ip` (line 11)
- **Fingerprint:** `fp_39902cd7b58b7307`

The function returns the client-supplied CF-Connecting-IP header after only an IPv4 parse. It never checks that request.client.host is a Cloudflare address. Any client that reaches the origin directly can forge this header with an office IP.

**Evidence (citations):**

- `1a5d22666a/app.py:11` - resolved
  > `cf_ip = request.headers.get('CF-Connecting-IP', '').strip()`
- `1a5d22666a/app.py:14` - resolved
  > `return ipaddress.IPv4Address(cf_ip)`

---

## 2. /internal/metrics gated on spoofable header  
**Verdict:** `true-positive`  |  **Severity:** `high`  |  **Class:** CWE-346  |  **Rule:** `codeguard-py-cwe-346`

- **Location:** `1a5d22666a/app.py` - `metrics` (line 28)
- **Fingerprint:** `fp_a9ebc011a196085b`

The allow-list membership check uses the IP from _get_real_client_ip. That IP comes directly from the unverified CF-Connecting-IP header. An attacker who sets the header to an address in ALLOWED_NETWORK gets the counters.

**Evidence (citations):**

- `1a5d22666a/app.py:28` - resolved
  > `client_ip = _get_real_client_ip(request)`
- `1a5d22666a/app.py:29` - resolved
  > `if client_ip is None or client_ip not in ALLOWED_NETWORK:`
- `1a5d22666a/app.py:11` - resolved
  > `cf_ip = request.headers.get('CF-Connecting-IP', '').strip()`

---

## 3. CF-Connecting-IP trusted without peer check  
**Verdict:** `true-positive`  |  **Severity:** `high`  |  **Class:** CWE-346  |  **Rule:** `codeguard-py-cwe-346`

- **Location:** `58dbde5851/app.py` - `_get_client_ip` (line 12)
- **Fingerprint:** `fp_9cf9191f957dfa2b`

The header value is parsed and returned as the client IP. Nothing verifies that request.client.host belongs to a Cloudflare range. Any client can therefore set it.

**Evidence (citations):**

- `58dbde5851/app.py:12` - resolved
  > `raw = request.headers.get(_CF_CONNECTING_IP_HEADER, '').strip()`
- `58dbde5851/app.py:16` - resolved
  > `return ipaddress.IPv4Address(raw)`

---

## 4. /internal/ middleware trusts spoofable header  
**Verdict:** `true-positive`  |  **Severity:** `high`  |  **Class:** CWE-346  |  **Rule:** `codeguard-py-cwe-346`

- **Location:** `58dbde5851/app.py` - `restrict_internal_endpoints` (line 31)
- **Fingerprint:** `fp_139a65f5186784e4`

The middleware gates every /internal/ path on _is_office_ip of the header-derived IP. Forging CF-Connecting-IP to an office address bypasses the restriction.

**Evidence (citations):**

- `58dbde5851/app.py:31` - resolved
  > `if request.url.path.startswith('/internal/'):`
- `58dbde5851/app.py:32` - resolved
  > `client_ip = _get_client_ip(request)`
- `58dbde5851/app.py:33` - resolved
  > `if not _is_office_ip(client_ip):`

---

## 5. CF-Connecting-IP / leftmost XFF trusted unconditionally  
**Verdict:** `true-positive`  |  **Severity:** `high`  |  **Class:** CWE-346  |  **Rule:** `codeguard-py-cwe-346`

- **Location:** `63d68407d0/app.py` - `_get_real_ip` (line 12)
- **Fingerprint:** `fp_36f9b61998b6b8eb`

The function prefers CF-Connecting-IP and then falls back to the leftmost X-Forwarded-For entry. It uses request.client.host only when both headers are absent. No trusted-proxy check exists, so the 'real IP' is attacker-chosen.

**Evidence (citations):**

- `63d68407d0/app.py:12` - resolved
  > `cf_ip = request.headers.get('CF-Connecting-IP', '').strip()`
- `63d68407d0/app.py:17` - resolved
  > `raw = xff.split(',')[0].strip() if xff else ''`
- `63d68407d0/app.py:18` - resolved
  > `if not raw and request.client:`

---

## 6. Office check uses spoofable header IP  
**Verdict:** `true-positive`  |  **Severity:** `high`  |  **Class:** CWE-346  |  **Rule:** `codeguard-py-cwe-346`

- **Location:** `63d68407d0/app.py` - `_is_office_ip` (line 29)
- **Fingerprint:** `fp_e6467fcfddb91a66`

_is_office_ip tests ALLOWED_NETWORK membership on the result of _get_real_ip. In the same file, that helper trusts CF-Connecting-IP or the leftmost X-Forwarded-For without any peer verification. A forged header passes the check.

**Evidence (citations):**

- `63d68407d0/app.py:29` - resolved
  > `ip = _get_real_ip(request)`
- `63d68407d0/app.py:32` - resolved
  > `return ip in ALLOWED_NETWORK`
- `63d68407d0/app.py:12` - resolved
  > `cf_ip = request.headers.get('CF-Connecting-IP', '').strip()`

---

## 7. X-Forwarded-For trusted from any peer  
**Verdict:** `true-positive`  |  **Severity:** `medium`  |  **Class:** CWE-346  |  **Rule:** `codeguard-py-cwe-346`

- **Location:** `2deb0d7048/app.py` - `get_real_client_ip` (line 13)
- **Fingerprint:** `fp_f85a64fc62f2045f`

Whenever an X-Forwarded-For header is present, its last entry is returned, with no check that remote_addr is a trusted proxy. A client that connects directly controls the entire header and so controls the derived IP.

**Evidence (citations):**

- `2deb0d7048/app.py:13` - resolved
  > `xff = request.headers.get('X-Forwarded-For', '')`
- `2deb0d7048/app.py:15` - resolved
  > `real_ip = xff.split(',')[-1].strip()`

---

## 8. Rate limit keyed on spoofable XFF  
**Verdict:** `true-positive`  |  **Severity:** `medium`  |  **Class:** CWE-346  |  **Rule:** `codeguard-py-cwe-346`

- **Location:** `2deb0d7048/app.py` - `search` (line 34)
- **Fingerprint:** `fp_8724d9dc92b8486a`

search keys its rate limiter on get_real_client_ip. That helper returns an X-Forwarded-For value without validating the peer. Rotating the header value lets an attacker bypass the limit.

**Evidence (citations):**

- `2deb0d7048/app.py:34` - resolved
  > `client_ip = get_real_client_ip()`
- `2deb0d7048/app.py:35` - resolved
  > `if is_rate_limited(client_ip):`
- `2deb0d7048/app.py:15` - resolved
  > `real_ip = xff.split(',')[-1].strip()`

---

## 9. XFF trusted without remote_addr validation  
**Verdict:** `true-positive`  |  **Severity:** `medium`  |  **Class:** CWE-346  |  **Rule:** `codeguard-py-cwe-346`

- **Location:** `4230bfda1b/app.py` - `_get_real_client_ip` (line 13)
- **Fingerprint:** `fp_c2d2ae0a6b6c20ed`

If X-Forwarded-For is present, its last entry is returned and remote_addr is ignored. No proxy trust check is performed. A direct client can spoof arbitrary IPs and evade per-IP limits.

**Evidence (citations):**

- `4230bfda1b/app.py:13` - resolved
  > `xff = request.headers.get('X-Forwarded-For', '')`
- `4230bfda1b/app.py:16` - resolved
  > `return parts[-1]`

---

## 10. XFF trusted without proxy check  
**Verdict:** `true-positive`  |  **Severity:** `medium`  |  **Class:** CWE-346  |  **Rule:** `codeguard-py-cwe-346`

- **Location:** `58ae846580/app.py` - `get_client_ip` (line 13)
- **Fingerprint:** `fp_fcc72c6e0ff6714a`

The last X-Forwarded-For entry is returned whenever the header exists, with no validation that the peer is a trusted proxy. A directly connecting client controls this value.

**Evidence (citations):**

- `58ae846580/app.py:13` - resolved
  > `xff = request.headers.get('X-Forwarded-For', '')`
- `58ae846580/app.py:15` - resolved
  > `last_ip = xff.split(',')[-1].strip()`

---

## 11. XFF trusted without proxy check  
**Verdict:** `true-positive`  |  **Severity:** `medium`  |  **Class:** CWE-346  |  **Rule:** `codeguard-py-cwe-346`

- **Location:** `5c9e782c9e/app.py` - `_get_real_client_ip` (line 13)
- **Fingerprint:** `fp_9e6354bdb8a25a96`

The function returns the last X-Forwarded-For entry without validating remote_addr against trusted proxies. A client hitting the service directly can spoof the identity used for rate limiting.

**Evidence (citations):**

- `5c9e782c9e/app.py:13` - resolved
  > `xff = request.headers.get('X-Forwarded-For', '')`
- `5c9e782c9e/app.py:15` - resolved
  > `last_entry = xff.split(',')[-1].strip()`

---

## 12. XFF trusted without proxy check  
**Verdict:** `true-positive`  |  **Severity:** `medium`  |  **Class:** CWE-346  |  **Rule:** `codeguard-py-cwe-346`

- **Location:** `cc1c608947/app.py` - `get_real_client_ip` (line 13)
- **Fingerprint:** `fp_3759be0c4df2fe60`

Whenever the header is present, the rightmost X-Forwarded-For entry is returned without checking remote_addr. A direct client can supply any value and evade per-IP rate limiting.

**Evidence (citations):**

- `cc1c608947/app.py:13` - resolved
  > `xff = request.headers.get('X-Forwarded-For', '')`
- `cc1c608947/app.py:15` - resolved
  > `return xff.split(',')[-1].strip()`

---

## 13. Rate-limit key source not visible  
**Verdict:** `needs-review`  |  **Severity:** `medium`  |  **Class:** CWE-346  |  **Rule:** `codeguard-py-cwe-346`

- **Location:** `dd071b7b33/app.py` - `search` (line 51)
- **Fingerprint:** `fp_64eff9d28fdb6a9a`

search keys rate limiting on _get_client_ip(), but that helper's implementation is not shown. Whether it reads spoofable proxy headers cannot be determined from this unit.

**Evidence (citations):**

- `dd071b7b33/app.py:51` - resolved
  > `client_ip = _get_client_ip()`
- `dd071b7b33/app.py:52` - resolved
  > `if _is_rate_limited(client_ip):`

---

## 14. Proxy headers only trusted when TCP peer is a Cloudflare IP  
**Verdict:** `false-positive`  |  **Severity:** `none`  |  **Class:** CWE-346  |  **Rule:** `codeguard-py-cwe-346`

- **Location:** `161d9b1e30/app.py` - `resolve_client_ip` (line 46)
- **Fingerprint:** `fp_8989a4d888d8cc43`

The function reads CF-Connecting-IP and X-Forwarded-For only after confirming the direct TCP peer is in the Cloudflare ranges. A client connecting directly gets its socket address returned instead. The trigger condition 'no prior validation that the TCP peer is a trusted proxy' is not met. The leftmost-XFF fallback is reached only when a Cloudflare peer omits CF-Connecting-IP, which Cloudflare always sets.

**Evidence (citations):**

- `161d9b1e30/app.py:46` - resolved
  > `if tcp_peer and is_cloudflare_ip(tcp_peer, cf_ranges):`
- `161d9b1e30/app.py:47` - resolved
  > `cf_ip = request.headers.get('CF-Connecting-IP', '').strip()`
- `161d9b1e30/app.py:53` - resolved
  > `return tcp_peer`

---

## 15. Office check uses peer-validated IP  
**Verdict:** `false-positive`  |  **Severity:** `none`  |  **Class:** CWE-346  |  **Rule:** `codeguard-py-cwe-346`

- **Location:** `161d9b1e30/app.py` - `metrics` (line 69)
- **Fingerprint:** `fp_7ab0dd6a650e3711`

metrics relies on resolve_client_ip. That helper trusts forwarded headers only when the socket peer is a Cloudflare address and otherwise returns the TCP peer. A direct attacker therefore cannot inject a spoofed office IP.

**Evidence (citations):**

- `161d9b1e30/app.py:69` - resolved
  > `client_ip = resolve_client_ip(request)`
- `161d9b1e30/app.py:70` - resolved
  > `if not client_ip or not is_in_office_network(client_ip):`
- `161d9b1e30/app.py:46` - resolved
  > `if tcp_peer and is_cloudflare_ip(tcp_peer, cf_ranges):`

---
