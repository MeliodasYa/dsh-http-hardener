import assert from "node:assert/strict";
import test from "node:test";
import { apply as applyPlugin } from "../index.mjs";
import { generateSecurityHeadersMiddleware } from "../server/generator.mjs";
import { scanHttpHardeningText } from "../server/scanner.mjs";

test("Catches all 5 HTTP hardening defects across JS/TS & Python", () => {
  const broken = `
app.use(cors({ origin: "*", credentials: true }));
app.use(helmet({ contentSecurityPolicy: false }));
res.cookie("session", tok, { httpOnly: false, sameSite: "none" });
res.setHeader("Content-Security-Policy", "default-src *; script-src 'unsafe-eval'");
res.redirect(req.query.next);
`;
  const rules = new Set(scanHttpHardeningText(broken, "server.ts").map((f) => f.ruleId));
  assert.ok(rules.has("CORS_CREDENTIALS_WILDCARD_OR_REFLECTION"));
  assert.ok(rules.has("EXPOSED_FINGERPRINT_OR_HSTS_DISABLED"));
  assert.ok(rules.has("INSECURE_COOKIE_ATTRIBUTES"));
  assert.ok(rules.has("WEAK_CSP_POLICY"));
  assert.ok(rules.has("UNVALIDATED_OPEN_REDIRECT"));
});

test("Generated hardened middleware passes self-audit cleanly", () => {
  for (const fw of ["express", "nextjs", "fastapi"]) {
    const res = generateSecurityHeadersMiddleware({ framework: fw });
    const ext = fw === "fastapi" ? "py" : "mjs";
    assert.equal(scanHttpHardeningText(res.code, `mw.${ext}`).length, 0);
  }
});

test("Cordis plugin registration enforces ownerAdmission 403/200", async () => {
  const routes = []; const tools = [];
  applyPlugin({
    inject(deps, fn) {
      if (deps.includes("tools")) fn({ tools: { register: (t) => tools.push(t) } });
      if (deps.includes("webServer")) fn({ connection: { admit: () => ({ peer: { principal: { kind: "owner" } } }) }, webServer: { register: (r) => routes.push(r) } });
    },
  });
  assert.equal(tools.length, 2);
  let status = 0;
  const res = { headersSent: false, writeHead(s) { status = s; }, end() {} };
  await routes[0].handler({ url: "/dsh-http-hardener/api/state", method: "GET" }, res, { principal: { kind: "guest" } });
  assert.equal(status, 403);
  await routes[0].handler({ url: "/dsh-http-hardener/api/state", method: "GET" }, res, { principal: { kind: "owner" } });
  assert.equal(status, 200);
});
