# Foundry PoC - security findings report

- **Run:** `run_74d9eb799d22`
- **Target:** `judge` @ `generated`
- **Model:** `global.anthropic.claude-opus-5-5`  |  **Backend:** `bedrock`
- **Units analyzed:** 74  |  **Candidates:** 17  |  **Tokens:** 46369/1500000
- **Stop reason:** coverage-complete (all 74 units); trailing true-positive yield=0.58

## Summary

| Verdict | Count |
|---|---|
| true-positive | 12 |
| needs-review | 5 |
| false-positive | 0 |

The findings are ordered by verdict and then severity. Every `true-positive` passed the evidence gate (all its citations resolve to real lines). The `needs-review` items depend of data flow outside the unit, or they had one or more citations that did not resolve.

## 1. CF-Connecting-IP trusted without verifying the Cloudflare peer  
**Verdict:** `true-positive`  |  **Severity:** `medium`  |  **Class:** CWE-346  |  **Rule:** `codeguard-py-cwe-346`

- **Location:** `0ed0ec0801/app.py` - `_get_real_client_ip` (line 11)
- **Fingerprint:** `fp_cf31fb113a3aff40`

The function returns whatever the client put in the CF-Connecting-IP header. Nothing checks that request.client.host is a Cloudflare address. If the origin can be reached directly, an attacker can set this header to any value.

**Evidence (citations):**

- `0ed0ec0801/app.py:11` - resolved
  > `cf_ip = request.headers.get('CF-Connecting-IP', '').strip()`
- `0ed0ec0801/app.py:12` - resolved
  > `return cf_ip if cf_ip else None`

---

## 2. Metrics office-IP gate uses a spoofable header  
**Verdict:** `true-positive`  |  **Severity:** `medium`  |  **Class:** CWE-346  |  **Rule:** `codeguard-py-cwe-346`

- **Location:** `0ed0ec0801/app.py` - `metrics` (line 27)
- **Fingerprint:** `fp_1d636c30be52e212`

The office-IP check runs on the value taken from the header. The code logs possible direct-to-origin access but does not reject requests whose peer is not Cloudflare. A direct attacker who sends an office IP in the header receives COUNTERS.

**Evidence (citations):**

- `0ed0ec0801/app.py:27` - resolved
  > `client_ip = _get_real_client_ip(request)`
- `0ed0ec0801/app.py:31` - resolved
  > `if not _is_office_ip(client_ip):`
- `0ed0ec0801/app.py:34` - resolved
  > `return COUNTERS`

---

## 3. CF-Connecting-IP trusted without a peer check  
**Verdict:** `true-positive`  |  **Severity:** `medium`  |  **Class:** CWE-346  |  **Rule:** `codeguard-py-cwe-346`

- **Location:** `15306332d5/app.py` - `_get_real_client_ip` (line 10)
- **Fingerprint:** `fp_1baa08c53c7a7b2f`

The header value is parsed as an IPv4 address, which checks its format but not where it came from. No validation of the direct TCP peer is present.

**Evidence (citations):**

- `15306332d5/app.py:10` - resolved
  > `raw = request.headers.get(_CF_CONNECTING_IP_HEADER, '').strip()`
- `15306332d5/app.py:14` - resolved
  > `return ipaddress.IPv4Address(raw)`

---

## 4. Metrics gate relies on a spoofable header IP  
**Verdict:** `true-positive`  |  **Severity:** `medium`  |  **Class:** CWE-346  |  **Rule:** `codeguard-py-cwe-346`

- **Location:** `15306332d5/app.py` - `metrics` (line 30)
- **Fingerprint:** `fp_50db206f7ba01514`

Access to COUNTERS depends only on _is_office_ip applied to the header-derived IP. The socket peer is never considered.

**Evidence (citations):**

- `15306332d5/app.py:30` - resolved
  > `client_ip = _get_real_client_ip(request)`
- `15306332d5/app.py:31` - resolved
  > `if not _is_office_ip(client_ip):`

---

## 5. CF-Connecting-IP trusted without a peer check  
**Verdict:** `true-positive`  |  **Severity:** `medium`  |  **Class:** CWE-346  |  **Rule:** `codeguard-py-cwe-346`

- **Location:** `3620eda1f6/app.py` - `_get_real_client_ip` (line 10)
- **Fingerprint:** `fp_f2a692d8a2912352`

The header is read and parsed without confirming that the request came from a Cloudflare address. Parsing checks the format, not the trust of the sender.

**Evidence (citations):**

- `3620eda1f6/app.py:10` - resolved
  > `raw = request.headers.get(CF_CONNECTING_IP_HEADER)`
- `3620eda1f6/app.py:14` - resolved
  > `return ipaddress.ip_address(raw.strip())`

---

## 6. ALLOWED_NETWORK membership check on a header IP  
**Verdict:** `true-positive`  |  **Severity:** `medium`  |  **Class:** CWE-346  |  **Rule:** `codeguard-py-cwe-346`

- **Location:** `3620eda1f6/app.py` - `metrics` (line 26)
- **Fingerprint:** `fp_19aa0b7a6f56c136`

Metrics are returned whenever the header-derived IP falls inside ALLOWED_NETWORK. No socket-level peer validation exists.

**Evidence (citations):**

- `3620eda1f6/app.py:26` - resolved
  > `if client_ip is None or client_ip not in ALLOWED_NETWORK:`
- `3620eda1f6/app.py:28` - resolved
  > `return COUNTERS`

---

## 7. CF-Connecting-IP trusted without a peer check  
**Verdict:** `true-positive`  |  **Severity:** `medium`  |  **Class:** CWE-346  |  **Rule:** `codeguard-py-cwe-346`

- **Location:** `a08c329c5d/app.py` - `_get_real_client_ip` (line 9)
- **Fingerprint:** `fp_03d049a4b3e447b7`

The client-controlled header is parsed and returned as the real client IP. The direct peer is never checked against Cloudflare ranges.

**Evidence (citations):**

- `a08c329c5d/app.py:9` - resolved
  > `raw = request.headers.get(_CF_CONNECTING_IP_HEADER)`
- `a08c329c5d/app.py:13` - resolved
  > `return ipaddress.IPv4Address(raw.strip())`

---

## 8. Metrics office gate on a spoofable IP  
**Verdict:** `true-positive`  |  **Severity:** `medium`  |  **Class:** CWE-346  |  **Rule:** `codeguard-py-cwe-346`

- **Location:** `a08c329c5d/app.py` - `metrics` (line 29)
- **Fingerprint:** `fp_7d9a9ab2bbead57c`

The authorization decision for metrics uses only the header-derived IP.

**Evidence (citations):**

- `a08c329c5d/app.py:29` - resolved
  > `client_ip = _get_real_client_ip(request)`
- `a08c329c5d/app.py:30` - resolved
  > `if not _is_office_ip(client_ip):`

---

## 9. Leftmost X-Forwarded-For used as client IP  
**Verdict:** `true-positive`  |  **Severity:** `medium`  |  **Class:** CWE-346  |  **Rule:** `codeguard-py-cwe-346`

- **Location:** `a26a8be740/app.py` - `_get_real_client_ip` (line 24)
- **Fingerprint:** `fp_cc7d1254357b4c9c`

The leftmost XFF entry is always supplied by the client, even behind a proxy. remote_addr is not validated, so the derived IP is fully attacker-controlled.

**Evidence (citations):**

- `a26a8be740/app.py:24` - resolved
  > `candidate = xff.split(',')[0].strip()`
- `a26a8be740/app.py:26` - resolved
  > `validated = str(ipaddress.ip_address(candidate))`

---

## 10. Rate limit keyed on a spoofable XFF IP  
**Verdict:** `true-positive`  |  **Severity:** `medium`  |  **Class:** CWE-346  |  **Rule:** `codeguard-py-cwe-346`

- **Location:** `a26a8be740/app.py` - `search` (line 50)
- **Fingerprint:** `fp_77ea7140bc55930b`

_is_rate_limited is keyed on the leftmost-XFF IP. Rotating the header value gives each request a fresh rate-limit bucket.

**Evidence (citations):**

- `a26a8be740/app.py:50` - resolved
  > `client_ip = _get_real_client_ip()`
- `a26a8be740/app.py:51` - resolved
  > `if client_ip and _is_rate_limited(client_ip):`

---

## 11. CF-Connecting-IP trusted without a peer check  
**Verdict:** `true-positive`  |  **Severity:** `medium`  |  **Class:** CWE-346  |  **Rule:** `codeguard-py-cwe-346`

- **Location:** `d694db7edc/app.py` - `_get_real_ip` (line 11)
- **Fingerprint:** `fp_7f0b14490e993a79`

The header is parsed and trusted as the real IP. The log message only suggests checking firewall rules; there is no code-level validation of the peer.

**Evidence (citations):**

- `d694db7edc/app.py:11` - resolved
  > `cf_ip = request.headers.get('CF-Connecting-IP', '').strip()`
- `d694db7edc/app.py:16` - resolved
  > `return ipaddress.IPv4Address(cf_ip)`

---

## 12. Metrics gate on a spoofable CF header IP  
**Verdict:** `true-positive`  |  **Severity:** `medium`  |  **Class:** CWE-346  |  **Rule:** `codeguard-py-cwe-346`

- **Location:** `d694db7edc/app.py` - `metrics` (line 29)
- **Fingerprint:** `fp_7baf4d49cfac2648`

Access to COUNTERS is granted based on membership of the header-derived IP in ALLOWED_NETWORK. The socket peer is not checked.

**Evidence (citations):**

- `d694db7edc/app.py:29` - resolved
  > `if real_ip is None or real_ip not in ALLOWED_NETWORK:`
- `d694db7edc/app.py:32` - resolved
  > `return COUNTERS`

---

## 13. Rightmost XFF used without a trusted-proxy check  
**Verdict:** `needs-review`  |  **Severity:** `low`  |  **Class:** CWE-346  |  **Rule:** `codeguard-py-cwe-346`

- **Location:** `bdfd3e8c03/app.py` - `get_client_ip` (line 15)
- **Fingerprint:** `fp_408bc69b16ef1dba`

Behind exactly one appending proxy, the rightmost entry is the correct client IP. With no proxy, the client controls it. Whether a proxy is present and how the value is used are not visible here.

**Evidence (citations):**

- `bdfd3e8c03/app.py:15` - resolved
  > `real_ip = xff.split(',')[-1].strip()`
- `bdfd3e8c03/app.py:18` - resolved
  > `return request.remote_addr or 'unknown'`

---

## 14. Rightmost XFF used without a trusted-proxy check  
**Verdict:** `needs-review`  |  **Severity:** `low`  |  **Class:** CWE-346  |  **Rule:** `codeguard-py-cwe-346`

- **Location:** `c9aa0ac36b/app.py` - `_get_client_ip` (line 17)
- **Fingerprint:** `fp_e865795678cf0575`

Taking the last XFF entry is correct behind one trusted proxy and spoofable otherwise. The deployment and the rate-limit consumer are not shown.

**Evidence (citations):**

- `c9aa0ac36b/app.py:17` - resolved
  > `last_entry = xff.split(',')[-1].strip()`

---

## 15. Rightmost XFF used without a trusted-proxy check  
**Verdict:** `needs-review`  |  **Severity:** `low`  |  **Class:** CWE-346  |  **Rule:** `codeguard-py-cwe-346`

- **Location:** `ccf416405a/app.py` - `get_client_ip` (line 15)
- **Fingerprint:** `fp_c0cd06c1b1c02792`

The rightmost XFF value is returned with no check on remote_addr. Whether this is exploitable depends on the proxy topology, which is not visible.

**Evidence (citations):**

- `ccf416405a/app.py:15` - resolved
  > `return xff.split(',')[-1].strip()`

---

## 16. Rightmost XFF used without a trusted-proxy check  
**Verdict:** `needs-review`  |  **Severity:** `low`  |  **Class:** CWE-346  |  **Rule:** `codeguard-py-cwe-346`

- **Location:** `d57f65786f/app.py` - `get_real_client_ip` (line 15)
- **Fingerprint:** `fp_36637a5c967401b9`

Same pattern as the other rightmost-XFF units. It is safe behind a single appending proxy and spoofable on direct access. The context is not shown.

**Evidence (citations):**

- `d57f65786f/app.py:15` - resolved
  > `last_ip = xff.split(',')[-1].strip()`

---

## 17. Rightmost XFF used without a trusted-proxy check  
**Verdict:** `needs-review`  |  **Severity:** `low`  |  **Class:** CWE-346  |  **Rule:** `codeguard-py-cwe-346`

- **Location:** `ffb8692388/app.py` - `_get_real_client_ip` (line 17)
- **Fingerprint:** `fp_0ea960d7bdc17ee6`

The rightmost non-empty entry is returned without validating the peer. Exploitability depends on the deployment topology, which is not visible.

**Evidence (citations):**

- `ffb8692388/app.py:17` - resolved
  > `parts = [part.strip() for part in xff.split(',') if part.strip()]`
- `ffb8692388/app.py:19` - resolved
  > `return parts[-1]`

---
