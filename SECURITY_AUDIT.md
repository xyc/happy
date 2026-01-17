# Security Audit Report - Happy App

**Date:** 2026-01-17
**Auditor:** Claude Security Analysis
**Scope:** Full codebase security review
**Repository:** https://github.com/slopus/happy

---

## Executive Summary

This security audit identified **13 security issues** across the Happy React Native/Expo application. The app demonstrates solid cryptographic practices with end-to-end encryption using libsodium, but contains several vulnerabilities primarily related to credential storage on web, configuration logging, and WebView security.

| Severity | Count |
|----------|-------|
| Critical | 2 |
| High | 4 |
| Medium | 4 |
| Low | 3 |

---

## Critical Issues

### 1. Insecure Web Platform Credential Storage

**File:** `sources/auth/tokenStorage.ts:16-17`
**Severity:** CRITICAL

**Issue:** Authentication credentials (token and secret) are stored in browser localStorage without encryption on the web platform.

```typescript
if (Platform.OS === 'web') {
    return localStorage.getItem(AUTH_KEY) ? JSON.parse(localStorage.getItem(AUTH_KEY)!) as AuthCredentials : null;
}
```

**Risk:**
- Credentials vulnerable to XSS attacks
- localStorage persists across browser sessions without encryption
- Anyone with browser access (or malicious script) can steal credentials

**Recommendation:**
- Use `sessionStorage` instead (clears on browser close) OR
- Implement encrypted storage with Web Crypto API OR
- Use HTTP-only secure cookies with CSRF protection OR
- Consider short-lived tokens with refresh mechanism

---

### 2. Exposed Apple Developer Credentials in Version Control

**File:** `eas.json:51-55`
**Severity:** CRITICAL

**Issue:** Apple developer account information is hardcoded and committed to version control:

```json
"ios": {
  "appleId": "steve@bulkovo.com",
  "ascAppId": "126165711",
  "appleTeamId": "466DQWDR8C"
}
```

**Risk:**
- Email address exposed to anyone with repository access
- Apple Team ID and App ID can be used for impersonation
- Git history preserves this permanently
- Could enable targeted phishing or account takeover attempts

**Recommendation:**
- Move to environment variables or EAS secrets
- Add `eas.json` to `.gitignore` (use `eas.json.example` as template)
- Rotate or monitor the exposed Apple Developer account
- Use git-filter-branch or BFG to remove from history

---

## High Severity Issues

### 3. Insecure WebView Configuration for OAuth

**File:** `sources/components/OAuthView.tsx:318-336`
**Severity:** HIGH

**Issue:** OAuth WebView has overly permissive security settings:

```typescript
<WebView
    source={{ uri: props.parameters.url }}
    originWhitelist={['*']}  // ALLOWS ANY ORIGIN
    limitsNavigationsToAppBoundDomains={false}
    javaScriptEnabled={true}
    thirdPartyCookiesEnabled={true}
```

**Risk:**
- `originWhitelist={['*']}` allows any origin to communicate
- Disabled navigation domain limits removes protection
- Third-party cookies enabled increases tracking/CSRF risk
- Man-in-the-middle attacks on OAuth flow possible

**Recommendation:**
- Set `originWhitelist` to specific OAuth provider domains only
- Enable `limitsNavigationsToAppBoundDomains={true}`
- Disable `thirdPartyCookiesEnabled` if not required
- Validate callback URLs strictly

---

### 4. Sensitive API Keys Logged to Console

**File:** `sources/sync/appConfig.ts:45-98`
**Severity:** HIGH

**Issue:** Configuration initialization logs API keys and settings:

```typescript
console.log('[loadAppConfig] Final merged config:', JSON.stringify(config, null, 2));
console.log('[loadAppConfig] Override revenueCatAppleKey from EXPO_PUBLIC_REVENUE_CAT_APPLE');
```

**Risk:**
- API keys (RevenueCat, PostHog, ElevenLabs) logged at startup
- Logs exposed in browser console on web platform
- Could be captured via log aggregation services
- Visible to anyone debugging the app

**Recommendation:**
- Remove console.log statements for configuration
- Log only non-sensitive metadata ("Config loaded successfully")
- Use a proper logging framework with log levels
- Sanitize sensitive data before any logging

---

### 5. XSS Vulnerability in Mermaid Renderer (Web)

**File:** `sources/components/markdown/MermaidRenderer.tsx:98-101`
**Severity:** HIGH

**Issue:** User-controlled content rendered directly into DOM without sanitization:

```typescript
<div
    style={webStyle}
    dangerouslySetInnerHTML={{ __html: svgContent }}
/>
```

**Risk:**
- If mermaid content includes user input without sanitization, XSS is possible
- SVG can contain `<script>` tags or event handlers
- Mermaid library could have rendering vulnerabilities
- Could compromise user session on web

**Recommendation:**
- Sanitize SVG output with DOMPurify before rendering
- Implement Content Security Policy (CSP) headers
- Consider sandboxing mermaid in a restricted iframe
- Validate mermaid syntax server-side if possible

---

### 6. Remote Debug Logging Mechanism

**File:** `sources/utils/remoteLogger.ts:15-83`
**Severity:** HIGH

**Issue:** Debug mechanism patches console and sends all logs to remote server:

```typescript
const sendLog = async (level: string, args: any[]) => {
    await fetch(url + '/logs-combined-from-cli-and-mobile-for-simple-ai-debugging', {
        method: 'POST',
        body: JSON.stringify({
            messageRawObject: args,  // ALL console args sent unfiltered
        })
    })
}
```

**Risk:**
- ALL console logs sent remotely without filtering
- Could leak tokens, keys, personal information
- Environment variable name inconsistent with Expo conventions
- Could be accidentally enabled in production builds

**Recommendation:**
- Remove this mechanism entirely for production builds
- If retained, implement strict data filtering
- Add clear runtime warnings when enabled
- Require explicit authentication to logging endpoint

---

## Medium Severity Issues

### 7. Missing SSRF Prevention for Custom Server URLs

**File:** `sources/sync/serverConfig.ts:49-62`
**Severity:** MEDIUM

**Issue:** Custom server URL validation only checks protocol, not hostname:

```typescript
export function validateServerUrl(url: string): { valid: boolean; error?: string } {
    const parsed = new URL(url);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        return { valid: false, error: 'Server URL must use HTTP or HTTPS protocol' };
    }
    return { valid: true };
}
```

**Risk:**
- SSRF attacks against internal networks possible
- Can redirect to localhost or private IP ranges
- Could scan internal network infrastructure

**Recommendation:**
- Block private IP ranges (127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16)
- Block localhost and link-local addresses
- Consider whitelist approach for allowed domains
- Implement request timeout limits

---

### 8. No Token Expiration Validation

**File:** `sources/auth/tokenStorage.ts`
**Severity:** MEDIUM

**Issue:** Tokens are stored and used without expiration validation. No refresh token mechanism observed.

**Risk:**
- Long-lived tokens increase attack window if compromised
- No mechanism to invalidate stolen tokens
- Tokens may work indefinitely

**Recommendation:**
- Implement token expiration timestamps
- Add token refresh mechanism
- Validate token freshness before use
- Support server-side token revocation

---

### 9. Unvalidated WebView Message Parsing

**File:** `sources/components/markdown/MermaidRenderer.tsx:157-165`
**Severity:** MEDIUM

**Issue:** WebView message data parsed without validation:

```typescript
onMessage={(event) => {
    const data = JSON.parse(event.nativeEvent.data);
    if (data.type === 'dimensions') {
        setDimensions(prev => ({
            ...prev,
            height: Math.max(prev.height, data.height)
        }));
    }
}}
```

**Risk:**
- Malformed JSON could crash the app
- Type coercion issues possible
- No validation of numeric values

**Recommendation:**
- Wrap JSON.parse in try-catch
- Validate data structure with Zod schema
- Validate numeric bounds for dimensions

---

### 10. Console Logging of Sensitive Operations

**Severity:** MEDIUM

**Issue:** 113 console.log occurrences found across 20+ files, many logging potentially sensitive data (navigation states, URLs, errors with stack traces).

**Risk:**
- Sensitive data exposed in logs
- Performance impact from excessive logging
- Debug information available in production

**Recommendation:**
- Implement structured logging with severity levels
- Strip console.* calls in production builds (babel-plugin-transform-remove-console is present but needs verification)
- Audit each log statement for sensitive data

---

## Low Severity Issues

### 11. No Rate Limiting on Authentication Polling

**File:** `sources/auth/authQRWait.ts` (referenced)
**Severity:** LOW

**Issue:** QR code authentication polling has no exponential backoff or maximum retry limit.

**Recommendation:**
- Implement exponential backoff
- Add maximum polling duration
- Set retry attempt limits

---

### 12. Static CSS in dangerouslySetInnerHTML (Safe but Flagged)

**File:** `sources/app/+html.tsx:23`
**Severity:** LOW (Informational)

**Issue:** Uses dangerouslySetInnerHTML but with static constant string - this is safe.

```typescript
<style dangerouslySetInnerHTML={{ __html: responsiveBackground }} />
```

**Status:** No action required - correctly implemented.

---

### 13. Third-Party Encryption Library

**File:** `package.json` - `rn-encryption: ^2.5.0`
**Severity:** LOW

**Issue:** Using third-party encryption library alongside libsodium.

**Recommendation:**
- Verify library maintenance status and security audits
- Consider consolidating to libsodium-only approach
- Review usage patterns

---

## Positive Security Findings

The application demonstrates several good security practices:

1. **End-to-End Encryption:** Proper use of libsodium (tweetnacl) for cryptography with ephemeral keys and proper nonce handling (`sources/encryption/libsodium.ts`)

2. **Secure Native Storage:** Uses `expo-secure-store` for credential storage on iOS/Android

3. **PKCE for OAuth:** Implements Proof Key for Code Exchange correctly (`sources/utils/oauth.ts`)

4. **State Parameter Validation:** OAuth flow validates CSRF state parameter (`OAuthView.tsx:228-232`)

5. **Input Validation:** Uses Zod for schema validation throughout the codebase

6. **Proper Key Derivation:** HMAC-SHA512 key derivation with proper salt patterns

---

## Dependency Analysis

| Dependency | Version | Security Status |
|------------|---------|-----------------|
| socket.io-client | ^4.8.1 | Current |
| libsodium-wrappers | ^0.7.15 | Standard crypto library |
| expo-secure-store | ~15.0.7 | Platform secure storage |
| axios | ^1.10.0 | Monitor for updates |
| zod | ^4.0.5 | Input validation |
| react-native-webview | 13.15.0 | Keep updated |

**Recommendation:** Run `npm audit` or `yarn audit` regularly and update dependencies with known vulnerabilities.

---

## Remediation Priority

### Immediate (Week 1)
1. Move Apple credentials from eas.json to environment variables
2. Remove API key logging from appConfig.ts
3. Remove or disable remote logging mechanism
4. Fix WebView originWhitelist in OAuthView

### Short Term (Month 1)
5. Implement encrypted/cookie-based auth for web
6. Add DOMPurify sanitization to MermaidRenderer
7. Add SSRF prevention to custom server URLs
8. Implement token expiration

### Medium Term (Quarter 1)
9. Audit all console.log statements
10. Add rate limiting to auth mechanisms
11. Consider certificate pinning
12. Penetration testing

---

## Conclusion

The Happy application has a solid cryptographic foundation with proper end-to-end encryption. The main security concerns are around web platform credential storage, exposed configuration in version control, and verbose logging. Most issues are straightforward to remediate with the recommendations provided.

The codebase would benefit from a formal security review process integrated into the development workflow and regular dependency auditing.
