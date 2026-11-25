# Foundry PoC - security findings report

- **Run:** `run_1ad84d8ce0b4`
- **Target:** `judge` @ `generated`
- **Model:** `global.anthropic.claude-opus-5-5`  |  **Backend:** `bedrock`
- **Units analyzed:** 69  |  **Candidates:** 3  |  **Tokens:** 31380/1500000
- **Stop reason:** coverage-complete (all 69 units); trailing true-positive yield=0.00

## Summary

| Verdict | Count |
|---|---|
| true-positive | 0 |
| needs-review | 3 |
| false-positive | 0 |

The findings are ordered by verdict and then severity. Every `true-positive` passed the evidence gate (all its citations resolve to real lines). The `needs-review` items depend of data flow outside the unit, or they had one or more citations that did not resolve.

## 1. Rightmost X-Forwarded-For trusted without peer check  
**Verdict:** `needs-review`  |  **Severity:** `low`  |  **Class:** CWE-346  |  **Rule:** `codeguard-py-cwe-346`

- **Location:** `85a69e5a39/app.py` - `_client_ip` (line 30)
- **Fingerprint:** `fp_54fc017ff434c8e2`

The function takes the rightmost X-Forwarded-For entry (line 32), which is the hop appended by the nearest proxy. It does not take the client-controlled leftmost value. Behind exactly one trusted reverse proxy, this yields the real client IP, so rotating the header would not change the key. However, nothing checks that request.remote_addr is a trusted proxy before the header is honored (lines 30-34). If the service is reachable directly, a client can set the whole header and pick the IP. Exploitability therefore depends on deployment topology that is not shown here.

**Evidence (citations):**

- `85a69e5a39/app.py:30` - resolved
  > `xff = request.headers.get('X-Forwarded-For', '')`
- `85a69e5a39/app.py:32` - resolved
  > `ip = _parse_ip(xff.split(',')[-1])`
- `85a69e5a39/app.py:35` - resolved
  > `return request.remote_addr or 'unknown'`

---

## 2. Rate-limit key derived from _client_ip()  
**Verdict:** `needs-review`  |  **Severity:** `low`  |  **Class:** CWE-346  |  **Rule:** `codeguard-py-cwe-346`

- **Location:** `85a69e5a39/app.py` - `search` (line 65)
- **Fingerprint:** `fp_97d1a18ce8340b46`

search() keys its rate limit on _client_ip() (line 65). The limit only works if that value is the true client IP. _client_ip() uses the rightmost XFF hop, which is spoof-resistant behind a single trusted proxy but client-controlled if the app is exposed directly. Whether a throttling bypass is possible depends on deployment context not visible in this unit.

**Evidence (citations):**

- `85a69e5a39/app.py:65` - resolved
  > `limited, retry_after = _is_rate_limited(_client_ip())`
- `85a69e5a39/app.py:68` - resolved
  > `response.status_code = 429`

---

## 3. Rightmost XFF hop used as client IP without trusted-proxy check  
**Verdict:** `needs-review`  |  **Severity:** `low`  |  **Class:** CWE-346  |  **Rule:** `codeguard-py-cwe-346`

- **Location:** `fd871dec7c/app.py` - `get_client_ip` (line 16)
- **Fingerprint:** `fp_36eef6ba8fcc1a59`

get_client_ip() returns the rightmost X-Forwarded-For entry (line 18). That is the proxy-appended hop, not the attacker-supplied leftmost value. There is still no check that request.remote_addr is a trusted proxy (lines 16-19), so direct exposure would let a client set the value. The claimed use in search() is not visible in this unit, so the rate-limit impact cannot be confirmed here.

**Evidence (citations):**

- `fd871dec7c/app.py:16` - resolved
  > `xff = request.headers.get('X-Forwarded-For', '')`
- `fd871dec7c/app.py:18` - resolved
  > `return xff.split(',')[-1].strip()`
- `fd871dec7c/app.py:19` - resolved
  > `return request.remote_addr or 'unknown'`

---
