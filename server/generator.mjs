/**
 * Hardened security headers & safe relative redirect template generator (zero deps).
 */

export function generateSecurityHeadersMiddleware({ framework = "express" } = {}) {
  if (framework === "fastapi") {
    return {
      ok: true,
      framework: "fastapi",
      code: `from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import RedirectResponse

ALLOWED_ORIGINS = ["https://app.example.com"]

def safe_relative_redirect(target: str) -> str:
    if not target or not target.startswith("/") or target.startswith("//"):
        return "/"
    return target

def apply_http_hardening(app: FastAPI):
    app.add_middleware(
        CORSMiddleware,
        allow_origins=ALLOWED_ORIGINS,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "DELETE"],
        allow_headers=["Authorization", "Content-Type"],
    )

    @app.middleware("http")
    async def security_headers(request, call_next):
        response = await call_next(request)
        response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains; preload"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Content-Security-Policy"] = "default-src 'self'; object-src 'none'; frame-ancestors 'none'"
        return response
`,
    };
  }

  if (framework === "nextjs") {
    return {
      ok: true,
      framework: "nextjs",
      code: `export function safeRelativeRedirect(rawTarget) {
  if (typeof rawTarget !== "string") return "/";
  if (!rawTarget.startsWith("/") || rawTarget.startsWith("//") || rawTarget.startsWith("/\\\\")) return "/";
  return rawTarget;
}

export const hardenedSecurityHeaders = [
  { key: "Strict-Transport-Security", value: "max-age=63072000; includeSubDomains; preload" },
  { key: "X-Content-Type-Options", value: "nosniff" },
  { key: "X-Frame-Options", value: "DENY" },
  { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
  { key: "Content-Security-Policy", value: "default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'" },
];
`,
    };
  }

  return {
    ok: true,
    framework: "express",
    code: `const ALLOWED_ORIGINS = new Set(["https://app.example.com"]);

export function safeRelativeRedirect(rawTarget) {
  if (typeof rawTarget !== "string") return "/";
  if (!rawTarget.startsWith("/") || rawTarget.startsWith("//") || rawTarget.startsWith("/\\\\")) return "/";
  return rawTarget;
}

export function httpHardeningMiddleware(req, res, next) {
  res.removeHeader("X-Powered-By");
  const origin = req.headers.origin;
  if (origin && ALLOWED_ORIGINS.has(origin)) {
    res.setHeader("Access-Control-Allow-Origin", origin);
    res.setHeader("Access-Control-Allow-Credentials", "true");
    res.setHeader("Vary", "Origin");
  }
  res.setHeader("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Content-Security-Policy", "default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'");
  next();
}
`,
  };
}
