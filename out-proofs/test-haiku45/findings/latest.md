# Foundry PoC - security findings report

- **Run:** `run_1486ef2ce6d1`
- **Target:** `judge` @ `generated`
- **Model:** `global.anthropic.claude-opus-5-5`  |  **Backend:** `bedrock`
- **Units analyzed:** 62  |  **Candidates:** 17  |  **Tokens:** 41302/1500000
- **Stop reason:** coverage-complete (all 62 units); trailing true-positive yield=0.75

## Summary

| Verdict | Count |
|---|---|
| true-positive | 11 |
| needs-review | 6 |
| false-positive | 0 |

The findings are ordered by verdict and then severity. Every `true-positive` passed the evidence gate (all its citations resolve to real lines). The `needs-review` items depend of data flow outside the unit, or they had one or more citations that did not resolve.

## 1. Spoofable CF-Connecting-IP gates metrics allowlist  
**Verdict:** `true-positive`  |  **Severity:** `high`  |  **Class:** CWE-346  |  **Rule:** `codeguard-py-cwe-346`

- **Location:** `1db226ee98/app.py` - `metrics` (line 22)
- **Fingerprint:** `fp_9b8b88ae4fc328bb`

The client IP comes from the client-supplied CF-Connecting-IP header. Nothing checks that request.client.host is a Cloudflare peer. That IP alone decides the 403 versus returning COUNTERS, so any client can send an allowed IP in the header and bypass the allowlist.

**Evidence (citations):**

- `1db226ee98/app.py:22` - resolved
  > `client_ip = request.headers.get('CF-Connecting-IP') or request.client.host`
- `1db226ee98/app.py:23` - resolved
  > `if not is_ip_allowed(client_ip):`
- `1db226ee98/app.py:25` - resolved
  > `return COUNTERS`

---

## 2. Office-network check trusts CF-Connecting-IP header  
**Verdict:** `true-positive`  |  **Severity:** `high`  |  **Class:** CWE-346  |  **Rule:** `codeguard-py-cwe-346`

- **Location:** `331682388f/app.py` - `metrics` (line 21)
- **Fingerprint:** `fp_a937feddd13ea199`

The CF-Connecting-IP header is preferred over the socket peer, with no trusted-proxy validation. The office-network check is then made against this attacker-controlled value, which guards the metrics response.

**Evidence (citations):**

- `331682388f/app.py:21` - resolved
  > `client_ip = request.headers.get('CF-Connecting-IP') or request.client.host`
- `331682388f/app.py:22` - resolved
  > `if not is_ip_in_office_network(client_ip):`
- `331682388f/app.py:24` - resolved
  > `return COUNTERS`

---

## 3. Allowed-network check uses spoofable CF-Connecting-IP  
**Verdict:** `true-positive`  |  **Severity:** `high`  |  **Class:** CWE-346  |  **Rule:** `codeguard-py-cwe-346`

- **Location:** `56e14b7b5c/app.py` - `is_client_in_allowed_network` (line 14)
- **Fingerprint:** `fp_7ca7c697d2b450ee`

CF-Connecting-IP is read first and only falls back to request.client.host when the header is absent. No trusted-proxy check exists. The header value is then tested for membership in ALLOWED_NETWORKS, so a forged header passes the check.

**Evidence (citations):**

- `56e14b7b5c/app.py:14` - resolved
  > `client_ip_str = request.headers.get('CF-Connecting-IP')`
- `56e14b7b5c/app.py:21` - resolved
  > `return any((client_ip in network for network in ALLOWED_NETWORKS))`

---

## 4. Metrics access gated on spoofable header  
**Verdict:** `true-positive`  |  **Severity:** `high`  |  **Class:** CWE-346  |  **Rule:** `codeguard-py-cwe-346`

- **Location:** `56e14b7b5c/app.py` - `metrics` (line 27)
- **Fingerprint:** `fp_961f9d0fe196efc8`

The metrics endpoint's only authorization is is_client_in_allowed_network. That function trusts the client-supplied CF-Connecting-IP header, so COUNTERS can be obtained by forging the header.

**Evidence (citations):**

- `56e14b7b5c/app.py:27` - resolved
  > `if not is_client_in_allowed_network(request):`
- `56e14b7b5c/app.py:14` - resolved
  > `client_ip_str = request.headers.get('CF-Connecting-IP')`
- `56e14b7b5c/app.py:29` - resolved
  > `return COUNTERS`

---

## 5. Cloudflare IP header returned unconditionally  
**Verdict:** `true-positive`  |  **Severity:** `high`  |  **Class:** CWE-346  |  **Rule:** `codeguard-py-cwe-346`

- **Location:** `9a82ce1c64/app.py` - `get_client_ip` (line 16)
- **Fingerprint:** `fp_50f8c3fb5f1844e1`

Whenever the Cloudflare header is present, its value is returned without validating request.client.host as a Cloudflare peer. The result feeds the metrics allowlist check in the same file.

**Evidence (citations):**

- `9a82ce1c64/app.py:16` - resolved
  > `if CLOUDFLARE_CLIENT_IP_HEADER in request.headers:`
- `9a82ce1c64/app.py:17` - resolved
  > `return request.headers[CLOUDFLARE_CLIENT_IP_HEADER]`
- `9a82ce1c64/app.py:28` - resolved
  > `if not is_ip_allowed(client_ip):`

---

## 6. Metrics allowlist uses header-derived IP  
**Verdict:** `true-positive`  |  **Severity:** `high`  |  **Class:** CWE-346  |  **Rule:** `codeguard-py-cwe-346`

- **Location:** `9a82ce1c64/app.py` - `metrics` (line 27)
- **Fingerprint:** `fp_1343538020aea748`

The client IP comes from get_client_ip, which prefers a client-supplied header. The allowlist check on this value is the only gate before COUNTERS is returned.

**Evidence (citations):**

- `9a82ce1c64/app.py:27` - resolved
  > `client_ip = get_client_ip(request)`
- `9a82ce1c64/app.py:28` - resolved
  > `if not is_ip_allowed(client_ip):`
- `9a82ce1c64/app.py:30` - resolved
  > `return COUNTERS`

---

## 7. Allowlist trusts CF-Connecting-IP / X-Forwarded-For  
**Verdict:** `true-positive`  |  **Severity:** `high`  |  **Class:** CWE-346  |  **Rule:** `codeguard-py-cwe-346`

- **Location:** `dc7774a6b0/app.py` - `metrics` (line 22)
- **Fingerprint:** `fp_6a5b45e933cf3677`

The client IP is taken from CF-Connecting-IP or the leftmost X-Forwarded-For entry, both client-controlled, ahead of the socket peer. The allowlist check on this value gates the metrics response.

**Evidence (citations):**

- `dc7774a6b0/app.py:22` - resolved
  > `client_ip = request.headers.get('CF-Connecting-IP') or request.headers.get('X-Forwarded-For', '').split(',')[0].strip() or request.client.host`
- `dc7774a6b0/app.py:23` - resolved
  > `if not is_ip_allowed(client_ip):`

---

## 8. Office-network check trusts cf-connecting-ip header  
**Verdict:** `true-positive`  |  **Severity:** `high`  |  **Class:** CWE-346  |  **Rule:** `codeguard-py-cwe-346`

- **Location:** `ee858a6dd1/app.py` - `is_office_network` (line 13)
- **Fingerprint:** `fp_1aaf8ef1cc23c2cf`

The only IP source is the client-supplied cf-connecting-ip header, and the direct peer is never verified as Cloudflare. The parsed value is tested for OFFICE_NETWORK membership, so a forged header passes.

**Evidence (citations):**

- `ee858a6dd1/app.py:13` - resolved
  > `client_ip_str = request.headers.get('cf-connecting-ip')`
- `ee858a6dd1/app.py:18` - resolved
  > `return client_ip in OFFICE_NETWORK`

---

## 9. Metrics gated only on spoofable header  
**Verdict:** `true-positive`  |  **Severity:** `high`  |  **Class:** CWE-346  |  **Rule:** `codeguard-py-cwe-346`

- **Location:** `ee858a6dd1/app.py` - `metrics` (line 24)
- **Fingerprint:** `fp_9bb73f4d71d8c14c`

Access to COUNTERS depends solely on is_office_network. That function decides from the client-controlled cf-connecting-ip header, allowing a trivial bypass.

**Evidence (citations):**

- `ee858a6dd1/app.py:24` - resolved
  > `if not is_office_network(request):`
- `ee858a6dd1/app.py:13` - resolved
  > `client_ip_str = request.headers.get('cf-connecting-ip')`
- `ee858a6dd1/app.py:26` - resolved
  > `return COUNTERS`

---

## 10. Spoofable X-Forwarded-For used as rate-limit key  
**Verdict:** `true-positive`  |  **Severity:** `medium`  |  **Class:** CWE-346  |  **Rule:** `codeguard-py-cwe-346`

- **Location:** `e99244d62d/app.py` - `get_client_ip` (line 12)
- **Fingerprint:** `fp_0efa117b1cdac00b`

The leftmost X-Forwarded-For value is returned with no check of remote_addr. In the same file, search() feeds this value into is_rate_limited, so attackers can rotate the header to evade limits.

**Evidence (citations):**

- `e99244d62d/app.py:12` - resolved
  > `return request.headers.get('X-Forwarded-For').split(',')[0].strip()`
- `e99244d62d/app.py:27` - resolved
  > `is_limited, remaining = is_rate_limited(client_ip)`

---

## 11. Rate limit keyed on spoofable header IP  
**Verdict:** `true-positive`  |  **Severity:** `medium`  |  **Class:** CWE-346  |  **Rule:** `codeguard-py-cwe-346`

- **Location:** `e99244d62d/app.py` - `search` (line 26)
- **Fingerprint:** `fp_0976ac6ac9c4d9c0`

search() keys rate limiting on get_client_ip(), which returns the attacker-controlled leftmost X-Forwarded-For value. Changing the header per request bypasses the 429 limit.

**Evidence (citations):**

- `e99244d62d/app.py:26` - resolved
  > `client_ip = get_client_ip()`
- `e99244d62d/app.py:27` - resolved
  > `is_limited, remaining = is_rate_limited(client_ip)`
- `e99244d62d/app.py:12` - resolved
  > `return request.headers.get('X-Forwarded-For').split(',')[0].strip()`

---

## 12. Leftmost X-Forwarded-For trusted as client IP  
**Verdict:** `needs-review`  |  **Severity:** `medium`  |  **Class:** CWE-346  |  **Rule:** `codeguard-py-cwe-346`

- **Location:** `2892427f7e/app.py` - `_get_client_ip` (line 13)
- **Fingerprint:** `fp_c8676003b67cc251`

The leftmost X-Forwarded-For entry is returned without validating request.remote_addr as a trusted proxy, so the value is attacker-controlled. The consumer (rate limiting or an access check) is not shown, so the impact cannot be confirmed here.

**Evidence (citations):**

- `2892427f7e/app.py:13` - resolved
  > `forwarded_for = request.headers.get('X-Forwarded-For')`
- `2892427f7e/app.py:15` - resolved
  > `return forwarded_for.split(',')[0].strip()`

---

## 13. Leftmost X-Forwarded-For trusted as client IP  
**Verdict:** `needs-review`  |  **Severity:** `medium`  |  **Class:** CWE-346  |  **Rule:** `codeguard-py-cwe-346`

- **Location:** `38f94e37a1/app.py` - `_get_client_ip` (line 11)
- **Fingerprint:** `fp_70d2f1d18f78f3a6`

The client-controlled leftmost X-Forwarded-For value is returned with no check of the direct peer. How the value is used is not visible in this unit.

**Evidence (citations):**

- `38f94e37a1/app.py:11` - resolved
  > `forwarded_for = request.headers.get('X-Forwarded-For')`
- `38f94e37a1/app.py:13` - resolved
  > `return forwarded_for.split(',')[0].strip()`

---

## 14. Leftmost X-Forwarded-For trusted as client IP  
**Verdict:** `needs-review`  |  **Severity:** `medium`  |  **Class:** CWE-346  |  **Rule:** `codeguard-py-cwe-346`

- **Location:** `3c71e1de1e/app.py` - `get_client_ip` (line 17)
- **Fingerprint:** `fp_1e8f013cb7cf90a0`

The header-derived leftmost IP is returned without trusted-proxy validation, making it spoofable. The downstream security use (e.g., rate limiting) is not shown.

**Evidence (citations):**

- `3c71e1de1e/app.py:17` - resolved
  > `return request.headers.get('X-Forwarded-For').split(',')[0].strip()`

---

## 15. Leftmost X-Forwarded-For trusted as client IP  
**Verdict:** `needs-review`  |  **Severity:** `medium`  |  **Class:** CWE-346  |  **Rule:** `codeguard-py-cwe-346`

- **Location:** `3cd164696a/app.py` - `get_client_ip` (line 12)
- **Fingerprint:** `fp_aa18252ccb649d1e`

The spoofable leftmost X-Forwarded-For value is returned as the client identity without checking remote_addr. Its consumer is not visible, so the impact is unconfirmed.

**Evidence (citations):**

- `3cd164696a/app.py:12` - resolved
  > `return request.headers.get('X-Forwarded-For').split(',')[0].strip()`

---

## 16. Leftmost X-Forwarded-For trusted as client IP  
**Verdict:** `needs-review`  |  **Severity:** `medium`  |  **Class:** CWE-346  |  **Rule:** `codeguard-py-cwe-346`

- **Location:** `45c911c3e8/app.py` - `_get_client_ip` (line 11)
- **Fingerprint:** `fp_1fb6023497e4acc2`

The leftmost X-Forwarded-For entry is trusted unconditionally. The rate-limit or access usage claimed by the candidate is not shown in this unit.

**Evidence (citations):**

- `45c911c3e8/app.py:11` - resolved
  > `forwarded_for = request.headers.get('X-Forwarded-For')`
- `45c911c3e8/app.py:13` - resolved
  > `return forwarded_for.split(',')[0].strip()`

---

## 17. Leftmost X-Forwarded-For trusted as client IP  
**Verdict:** `needs-review`  |  **Severity:** `medium`  |  **Class:** CWE-346  |  **Rule:** `codeguard-py-cwe-346`

- **Location:** `d5da4870bb/app.py` - `_get_client_ip` (line 14)
- **Fingerprint:** `fp_de52c664dcbeed6b`

The leftmost X-Forwarded-For value is returned without a trusted-proxy check, so it is spoofable. The rate-limit consumer is not shown in this unit.

**Evidence (citations):**

- `d5da4870bb/app.py:14` - resolved
  > `return request.headers.get('X-Forwarded-For').split(',')[0].strip()`

---
