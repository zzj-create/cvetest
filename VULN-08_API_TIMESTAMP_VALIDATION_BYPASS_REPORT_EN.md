# VULN-08: PbootCMS 3.2.12 API Timestamp Validation Bypass

## Title

PbootCMS 3.2.12 API Timestamp Validation Bypass via Spoofed `Referer` Header

## Product

PbootCMS

## Affected Version

3.2.12

## Vulnerability Type

- CWE-345: Insufficient Verification of Data Authenticity

## Severity

- Medium
- Suggested CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N
- Base Score: 5.3

## Overview

The API timestamp freshness check is bypassed when the HTTP `Referer` header contains the site URL. Because `Referer` is client-controlled, an attacker can spoof it and avoid expiration enforcement on timestamp validation.

## Audit Methodology

The issue was identified through static review of API validation logic and trust assumptions around request headers.

## Audit Workflow

1. Reviewed API validation logic in `apps/common/ApiController.php`.
2. Identified the timestamp expiration check.
3. Confirmed that stale timestamps are rejected only when the `Referer` check fails.
4. Determined that the check can be bypassed by supplying a forged `Referer` containing the site URL.

## Affected Code Location

File: `apps/common/ApiController.php`

```php
if (strpos($_SERVER['HTTP_REFERER'], get_http_url()) === false && time() - $timestamp > 15) {
    json(0, '请求失败：接口时间戳验证失败！');
}
```

## Root Cause

The application relies on a client-controlled HTTP header as part of a security decision. `Referer` is spoofable and should not be trusted for request freshness enforcement.

## Reproduction Steps

1. Identify an API endpoint protected by timestamp validation.
2. Send a request using an expired timestamp.
3. Add a forged header such as:

```http
Referer: https://target-site.example/
```

4. Observe that the request is not rejected for timestamp expiration.

## Impact

- Weakening of anti-replay protections
- Increased feasibility of replaying stale API requests

## Remediation

- Always validate timestamps independently of `Referer`
- Use nonce-based or signature-based anti-replay protections
- Treat `Referer` as untrusted metadata only
