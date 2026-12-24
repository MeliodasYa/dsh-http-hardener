# dsh-http-hardener

<p align="center">
  <a href="https://github.com/MeliodasYa/dsh-http-hardener/releases/latest">
    <img src="https://img.shields.io/github/v/release/MeliodasYa/dsh-http-hardener?label=Release&color=2563eb" alt="Latest Release" />
  </a>
  <a href="LICENSE">
    <img src="https://img.shields.io/github/license/MeliodasYa/dsh-http-hardener?label=License" alt="License" />
  </a>
  <img src="https://img.shields.io/badge/Dependencies-0-16a34a" alt="Zero Dependencies" />
  <img src="https://img.shields.io/badge/LLM%20Tokens-0-0071e3" alt="Zero Tokens" />
</p>

Zero-token, zero-dependency CORS, Cookie attributes, CSP, Open Redirect, and HTTP security header auditor plus hardened middleware generator for **DeepSeek Harness (`dsh`)**.

## Diagnostics / 诊断维度

1. **`CORS_CREDENTIALS_WILDCARD_OR_REFLECTION`**: Flags `credentials: true` paired with wildcard `*` or blind `Origin` header reflection.
2. **`INSECURE_COOKIE_ATTRIBUTES`**: Catches session/auth cookies missing `HttpOnly`, `Secure`, or safe `SameSite` flags.
3. **`WEAK_CSP_POLICY`**: Detects Content-Security-Policy rules weakened by `'unsafe-eval'`, `'unsafe-inline'`, or wildcard `*` script sources.
4. **`UNVALIDATED_OPEN_REDIRECT`**: Flags redirects constructed directly from unvalidated user query/body parameters.
5. **`EXPOSED_FINGERPRINT_OR_HSTS_DISABLED`**: Catches exposed server fingerprints (`X-Powered-By`) or explicitly disabled HSTS/CSP protections.

## Registered Tools

| Tool | Purpose |
| :--- | :--- |
| `http_hardener_scan` | Audit Express, Next.js, and FastAPI codebases for HTTP header, cookie, CORS, and redirect vulnerabilities. |
| `http_hardener_generate_middleware` | Generate hardened security-header middleware and safe relative redirect helpers for Express, Next.js, or FastAPI. |

## Verification

```bash
npm run check
```

## License

Released under the [MIT License](LICENSE).
