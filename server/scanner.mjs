/**
 * CORS, Cookie flags, CSP, Open Redirect & HTTP security headers scanner (zero deps).
 */
import path from "node:path";

const ELIGIBLE_EXTS = new Set([".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx", ".py"]);

export function isEligibleHttpFile(filePath) {
  return ELIGIBLE_EXTS.has(path.extname(String(filePath || "")).toLowerCase());
}

function stripCommentsPreserveLines(code, isPy) {
  if (isPy) return String(code || "").split("\n").map((l) => l.replace(/#.*$/, "")).join("\n");
  return String(code || "")
    .replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, " "))
    .replace(/\/\/[^\n]*/g, "");
}

export function scanHttpHardeningText(rawText, fileLabel = "server.ts") {
  const isPy = fileLabel.toLowerCase().endsWith(".py");
  const cleaned = stripCommentsPreserveLines(rawText, isPy);
  const lines = cleaned.split(/\r?\n/);
  const findings = [];

  const push = ({ ruleId, severity, cwe, line, snippet, message, fixHint }) => {
    findings.push({ ruleId, severity, cwe, file: fileLabel, line, snippet: String(snippet || "").trim().slice(0, 140), message, fixHint });
  };

  for (let i = 0; i < lines.length; i += 1) {
    const lineNum = i + 1;
    const line = lines[i];
    if (!line.trim()) continue;
    const win = `${lines[i - 1] || ""}\n${line}\n${lines[i + 1] || ""}\n${lines[i + 2] || ""}`;

    // 1. CORS wildcard or reflected origin combined with credentials
    if (/(?:cors\s*\(|CORSMiddleware|Access-Control-Allow-Origin|allow_origins)/i.test(line)) {
      const hasCreds = /(?:credentials\s*:\s*true|allow_credentials\s*=\s*True|Access-Control-Allow-Credentials['"]?\s*[:=]\s*['"]?true)/i.test(win);
      const hasWildcardOrReflect =
        /(?:origin\s*:\s*(?:true|['"]\*['"])|allow_origins\s*=\s*\[\s*['"]\*['"]\s*\]|Access-Control-Allow-Origin['"]?\s*[:=,]\s*(?:['"]\*['"]|req\.headers\.origin))/.test(win);
      if (hasCreds && hasWildcardOrReflect) {
        push({
          ruleId: "CORS_CREDENTIALS_WILDCARD_OR_REFLECTION",
          severity: "CRITICAL",
          cwe: "CWE-942",
          line: lineNum,
          snippet: line,
          message: "CORS enables credentials with wildcard '*' or unconditional origin reflection (cross-origin credential theft).",
          fixHint: "Maintain an explicit origin allowlist Set and validate incoming Origin before enabling credentials.",
        });
      }
    }

    // 2. Insecure cookie flags
    if (/(?:res\.cookie|cookies\(\)\.set|set_cookie|serialize\s*\()/i.test(line)) {
      const httpOnlyFalse = /httpOnly\s*:\s*false|httponly\s*=\s*False/i.test(win);
      const secureFalse = /\bsecure\s*[:=]\s*(?:false|False)\b/.test(win);
      const sameSiteNoneNoSecure = /sameSite\s*[:=]\s*['"]none['"]/i.test(win) && !/\bsecure\s*[:=]\s*(?:true|True)\b/.test(win);
      const missingHttpOnlyOnAuth = /(?:session|token|auth|sid)/i.test(line) && !/httpOnly|httponly/i.test(win);
      if (httpOnlyFalse || secureFalse || sameSiteNoneNoSecure || missingHttpOnlyOnAuth) {
        push({
          ruleId: "INSECURE_COOKIE_ATTRIBUTES",
          severity: "HIGH",
          cwe: "CWE-614",
          line: lineNum,
          snippet: line,
          message: "Auth/session cookie omits or disables HttpOnly/Secure or uses SameSite=None without Secure.",
          fixHint: "Set `{ httpOnly: true, secure: true, sameSite: 'lax' }` on all auth/session cookies.",
        });
      }
    }

    // 3. Weak CSP policy ('unsafe-eval' or wildcard '*')
    if (/Content-Security-Policy/i.test(line) && (/'unsafe-eval'/.test(win) || /(?:default-src|script-src)\s+\*/i.test(win))) {
      push({
        ruleId: "WEAK_CSP_POLICY",
        severity: "HIGH",
        cwe: "CWE-693",
        line: lineNum,
        snippet: line,
        message: "Content-Security-Policy allows `'unsafe-eval'` or wildcard `*` script sources.",
        fixHint: "Use nonce-based or `'self'` CSP directives and remove `'unsafe-eval'` and wildcards.",
      });
    }

    // 4. Unvalidated Open Redirect
    if (/\b(?:res\.redirect|NextResponse\.redirect|redirect\s*\(|RedirectResponse\s*\()/i.test(line)) {
      const usesQueryTarget = /\b(?:req\.query|searchParams\.get|request\.args\.get|query_params\.get)\b/.test(win);
      const hasSafeGuard = /startsWith\s*\(\s*['"]\/['"]\s*\)\s*&&\s*!.*startsWith\s*\(\s*['"]\/\/['"]/.test(win) || /safeRelativeRedirect/.test(win);
      if (usesQueryTarget && !hasSafeGuard) {
        push({
          ruleId: "UNVALIDATED_OPEN_REDIRECT",
          severity: "HIGH",
          cwe: "CWE-601",
          line: lineNum,
          snippet: line,
          message: "Unvalidated query redirect target enables phishing via `https://...` or protocol-relative `//evil.example.com`.",
          fixHint: "Validate redirect targets start with a single `/` and NOT `//` or allowlist hostnames via `new URL()`.",
        });
      }
    }

    // 5. Disabled helmet CSP/HSTS or x-powered-by left on
    if (/helmet\s*\(\s*\{[^}]*(?:contentSecurityPolicy\s*:\s*false|hsts\s*:\s*false)/.test(win)) {
      push({
        ruleId: "EXPOSED_FINGERPRINT_OR_HSTS_DISABLED",
        severity: "MEDIUM",
        cwe: "CWE-693",
        line: lineNum,
        snippet: line,
        message: "Helmet security protections (CSP or HSTS) explicitly disabled.",
        fixHint: "Keep HSTS and strict CSP enabled in production HTTP headers.",
      });
    }
  }

  return findings;
}
