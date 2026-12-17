/**
 * dsh-http-hardener — Browser UI (Apple HIG Web Security Workbench, zero external deps).
 */
window.__ModuleLoader__.load({
  id: "dsh-http-hardener",
  factory: (require) => {
    const React = require("react");
    const { useState, useEffect, useCallback } = React;
    const h = React.createElement;

    const PANEL_ID = "dsh-http-hardener-panel";
    const SIDE_ID = "dsh-http-hardener-side";
    const API_BASE = "/dsh-http-hardener/api";
    const STYLE_ID = "dsh-http-hardener-style";

    const I18N = {
      en: {
        title: "HTTP Hardener",
        subtitle: "CORS Credentials · Cookie Flags · CSP Policy · Open Redirect & Headers",
        auditTab: "HTTP Findings",
        genTab: "Middleware Generator",
        filesScanned: "Files Scanned",
        hits: "Web Vulnerabilities",
        critical: "Critical (CORS)",
        liveAlerts: "Live Alerts",
        scanBtn: "Audit Web Security",
        scanning: "Auditing...",
        genBtn: "Generate Hardened Headers",
        noScan: "Click Audit Web Security to catch CORS wildcard+credentials, insecure cookies, weak CSP, and open redirects.",
        cleanMsg: "CORS, cookies, CSP, redirects, and security headers pass baseline hardening checks.",
      },
      zh: {
        title: "HTTP Hardener 响应安全盾",
        subtitle: "CORS 凭证越界 · Cookie 属性缺失 · 弱 CSP · 开放重定向与安全响应头",
        auditTab: "安全隐患",
        genTab: "生成安全中间件",
        filesScanned: "已扫文件",
        hits: "Web 安全风险",
        critical: "高危 (CORS)",
        liveAlerts: "写入告警",
        scanBtn: "审计 Web 安全配置",
        scanning: "审计中...",
        genBtn: "生成加固模板",
        noScan: "点击「审计 Web 安全配置」，捕获 CORS 通配符+凭证泄露、Cookie 缺 HttpOnly 及开放重定向。",
        cleanMsg: "所有 CORS、Cookie、CSP 与跳转逻辑均符合安全基线！",
      },
    };

    const CSS = `
.hh-root { --hh-bg:#f5f5f7; --hh-surface:#ffffff; --hh-glass:rgba(255,255,255,0.78); --hh-fill:rgba(118,118,128,0.12); --hh-border:rgba(60,60,67,0.12); --hh-text:#1d1d1f; --hh-text-2:rgba(29,29,31,0.68); --hh-blue:#0071e3; --hh-green:#248a3d; --hh-red:#d70015; --hh-red-tint:rgba(255,59,48,0.14); --hh-font:-apple-system,BlinkMacSystemFont,"SF Pro Display","SF Pro Text","PingFang SC",sans-serif; --hh-mono:ui-monospace,"SF Mono",Menlo,Consolas,monospace; font-family:var(--hh-font); color:var(--hh-text); background:var(--hh-bg); height:100%; display:flex; flex-direction:column; overflow:hidden; -webkit-font-smoothing:antialiased; }
html.dark .hh-root,[data-theme="dark"] .hh-root,[data-color-mode="dark"] .hh-root { --hh-bg:#000000; --hh-surface:#1c1c1e; --hh-glass:rgba(28,28,30,0.78); --hh-fill:rgba(118,118,128,0.24); --hh-border:rgba(255,255,255,0.12); --hh-text:#f5f5f7; --hh-text-2:rgba(245,245,247,0.70); --hh-blue:#0a84ff; --hh-green:#30d158; --hh-red:#ff453a; --hh-red-tint:rgba(255,69,58,0.18); }
@media (prefers-color-scheme:dark) { .hh-root { --hh-bg:#000000; --hh-surface:#1c1c1e; --hh-glass:rgba(28,28,30,0.78); --hh-fill:rgba(118,118,128,0.24); --hh-border:rgba(255,255,255,0.12); --hh-text:#f5f5f7; --hh-text-2:rgba(245,245,247,0.70); --hh-blue:#0a84ff; --hh-green:#30d158; --hh-red:#ff453a; --hh-red-tint:rgba(255,69,58,0.18); } }
.hh-num { font-variant-numeric:tabular-nums; }
.hh-bar { display:flex; align-items:center; justify-content:space-between; gap:10px; padding:12px 16px; background:var(--hh-glass); backdrop-filter:blur(20px) saturate(180%); border-bottom:1px solid var(--hh-border); flex-wrap:wrap; }
.hh-seg { display:inline-flex; padding:2px; gap:2px; background:var(--hh-fill); border-radius:10px; }
.hh-seg button { border:0; background:transparent; color:var(--hh-text-2); font-size:12px; font-weight:500; padding:4px 10px; border-radius:8px; cursor:pointer; }
.hh-seg button[aria-selected="true"] { background:var(--hh-surface); color:var(--hh-text); box-shadow:0 1px 3px rgba(0,0,0,0.12); }
.hh-btn { border:0; border-radius:9999px; font-size:12px; font-weight:500; padding:6px 13px; cursor:pointer; background:var(--hh-fill); color:var(--hh-text); }
.hh-btn-primary { background:var(--hh-blue); color:#fff; }
.hh-body { flex:1; overflow-y:auto; padding:14px 16px; display:flex; flex-direction:column; gap:12px; }
.hh-bento { display:grid; grid-template-columns:repeat(auto-fit,minmax(135px,1fr)); gap:10px; }
.hh-card { background:var(--hh-surface); border:1px solid var(--hh-border); border-radius:14px; padding:13px 15px; }
.hh-kpi-label { font-size:11px; color:var(--hh-text-2); font-weight:500; }
.hh-kpi-val { font-size:21px; font-weight:600; letter-spacing:-0.025em; margin-top:3px; }
.hh-pill { display:inline-flex; align-items:center; gap:6px; padding:3px 9px; border-radius:9999px; font-size:11px; font-weight:600; border:1px solid var(--hh-border); background:var(--hh-fill); cursor:pointer; }
.hh-badge { display:inline-flex; align-items:center; padding:2px 8px; border-radius:9999px; font-size:11px; font-weight:600; }
.hh-select { background:var(--hh-fill); border:1px solid var(--hh-border); border-radius:8px; padding:5px 8px; font-size:12px; color:var(--hh-text); }
`;

    function ensureStyle() { if (typeof document !== "undefined" && !document.getElementById(STYLE_ID)) { const el = document.createElement("style"); el.id = STYLE_ID; el.textContent = CSS; document.head.appendChild(el); } }
    function GlobeLockIcon({ size = 18 }) {
      return h("svg", { width: size, height: size, viewBox: "0 0 24 24", fill: "none", stroke: "currentColor", strokeWidth: 1.75, strokeLinecap: "round", strokeLinejoin: "round" },
        h("rect", { x: 4, y: 5, width: 16, height: 14, rx: 3 }), h("path", { d: "M4 9.5h16" }), h("circle", { cx: 12, cy: 14, r: 2 })
      );
    }
    async function apiFetch(route, opts = {}) { const res = await fetch(`${API_BASE}${route}`, { headers: { "Content-Type": "application/json", ...(opts.headers || {}) }, ...opts }); return res.json(); }
    class ErrorBoundary extends React.Component {
      constructor(props) { super(props); this.state = { error: null }; }
      static getDerivedStateFromError(error) { return { error }; }
      render() { return this.state.error ? h("div", { className: "hh-root", style: { padding: 16 } }, String(this.state.error.message || this.state.error)) : this.props.children; }
    }

    function HttpHardenerPanel({ defaultLang = "zh" }) {
      const [lang, setLang] = useState(defaultLang);
      const t = I18N[lang] || I18N.en;
      const [tab, setTab] = useState("audit");
      const [state, setState] = useState(null);
      const [scan, setScan] = useState(null);
      const [fw, setFw] = useState("express");
      const [tpl, setTpl] = useState(null);
      const [busy, setBusy] = useState(false);

      useEffect(() => { ensureStyle(); }, []);
      const refresh = useCallback(async () => { try { const res = await apiFetch("/state"); if (res?.ok) { setState(res); if (res.lastScan) setScan(res.lastScan); } } catch {} }, []);
      useEffect(() => { refresh(); }, [refresh]);

      async function runScan() { setBusy(true); try { const r = await apiFetch("/scan", { method: "POST", body: JSON.stringify({}) }); if (r?.ok) setScan(r); } finally { setBusy(false); } }
      async function runGen() { setBusy(true); try { setTpl(await apiFetch("/generate", { method: "POST", body: JSON.stringify({ framework: fw }) })); } finally { setBusy(false); } }

      return h("div", { className: "hh-root" },
        h("div", { className: "hh-bar" },
          h("div", { style: { display: "flex", alignItems: "center", gap: 10 } }, h(GlobeLockIcon, { size: 19 }),
            h("div", null, h("div", { style: { fontSize: 14, fontWeight: 600, letterSpacing: "-0.02em" } }, t.title), h("div", { style: { fontSize: 11, color: "var(--hh-text-2)" } }, t.subtitle))
          ),
          h("div", { style: { display: "flex", alignItems: "center", gap: 8 } },
            h("div", { className: "hh-seg" },
              h("button", { "aria-selected": tab === "audit", onClick: () => setTab("audit") }, t.auditTab),
              h("button", { "aria-selected": tab === "gen", onClick: () => setTab("gen") }, t.genTab)
            ),
            h("button", { className: "hh-btn", onClick: () => setLang(lang === "zh" ? "en" : "zh") }, lang === "zh" ? "EN" : "中文"),
            h("button", { className: "hh-btn hh-btn-primary", disabled: busy, onClick: runScan }, busy ? t.scanning : t.scanBtn)
          )
        ),
        h("div", { className: "hh-body" },
          h("div", { className: "hh-bento hh-num" },
            h("div", { className: "hh-card" }, h("div", { className: "hh-kpi-label" }, t.filesScanned), h("div", { className: "hh-kpi-val" }, scan?.filesScanned ?? 0)),
            h("div", { className: "hh-card" }, h("div", { className: "hh-kpi-label" }, t.hits), h("div", { className: "hh-kpi-val", style: { color: (scan?.totalFindings || 0) > 0 ? "var(--hh-red)" : "var(--hh-green)" } }, scan?.totalFindings ?? 0)),
            h("div", { className: "hh-card" }, h("div", { className: "hh-kpi-label" }, t.critical), h("div", { className: "hh-kpi-val", style: { color: (scan?.criticalCount || 0) > 0 ? "var(--hh-red)" : "var(--hh-text)" } }, scan?.criticalCount ?? 0)),
            h("div", { className: "hh-card" }, h("div", { className: "hh-kpi-label" }, t.liveAlerts), h("div", { className: "hh-kpi-val" }, state?.liveAlerts?.length ?? 0))
          ),
          tab === "audit" && (!scan ? h("div", { className: "hh-card", style: { color: "var(--hh-text-2)", fontSize: 13 } }, t.noScan)
            : scan.totalFindings === 0 ? h("div", { className: "hh-card", style: { color: "var(--hh-green)", fontSize: 13, fontWeight: 500 } }, t.cleanMsg)
            : h("div", { style: { display: "flex", flexDirection: "column", gap: 8 } },
                ...scan.findings.slice(0, 60).map((f, idx) => h("div", { key: idx, className: "hh-card" },
                  h("div", { style: { display: "flex", justifyContent: "space-between", alignItems: "center" } },
                    h("span", { style: { fontFamily: "var(--hh-mono)", fontWeight: 600, fontSize: 12.5 } }, `${f.file}:${f.line}`),
                    h("span", { className: "hh-badge", style: { background: "var(--hh-red-tint)", color: "var(--hh-red)" } }, `${f.severity} · ${f.cwe} · ${f.ruleId}`)
                  ),
                  h("div", { style: { fontSize: 12, color: "var(--hh-text-2)", marginTop: 4 } }, f.message),
                  h("div", { style: { fontSize: 11.5, color: "var(--hh-green)", marginTop: 4 } }, f.fixHint)
                )))),
          tab === "gen" && h("div", { className: "hh-card", style: { display: "flex", flexDirection: "column", gap: 10 } },
            h("div", { style: { display: "flex", gap: 8 } },
              h("select", { className: "hh-select", value: fw, onChange: (e) => setFw(e.target.value) },
                h("option", { value: "express" }, "Express"), h("option", { value: "nextjs" }, "Next.js Headers"), h("option", { value: "fastapi" }, "FastAPI")
              ),
              h("button", { className: "hh-btn hh-btn-primary", disabled: busy, onClick: runGen }, t.genBtn)
            ),
            tpl && h("pre", { style: { fontFamily: "var(--hh-mono)", fontSize: 11.5, background: "var(--hh-fill)", padding: "8px 10px", borderRadius: 10, margin: 0, overflowX: "auto" } }, tpl.code)
          )
        )
      );
    }

    function HeaderPill({ onClick }) {
      const [scan, setScan] = useState(null);
      useEffect(() => { ensureStyle(); let a = true; const l = async () => { try { const r = await apiFetch("/state"); if (a && r?.ok) setScan(r.lastScan); } catch {} }; l(); const t = setInterval(l, 15000); return () => { a = false; clearInterval(t); }; }, []);
      const c = scan?.totalFindings ?? 0;
      return h("button", { className: "hh-pill hh-num", onClick, title: "Open HTTP Hardener" },
        h("span", { style: { width: 7, height: 7, borderRadius: "50%", background: !scan ? "#8e8e93" : c > 0 ? "#ff3b30" : "#34c759", display: "inline-block" } }),
        h("span", null, scan ? `HTTP · ${c} risks` : "HTTP · Ready")
      );
    }

    function apply(ctx) {
      const lang = String(ctx?.locale?.current || (typeof navigator !== "undefined" ? navigator.language : "zh")).toLowerCase().startsWith("zh") ? "zh" : "en";
      const wrap = () => () => h(ErrorBoundary, null, h(HttpHardenerPanel, { defaultLang: lang }));
      try {
        ctx.slots?.inject?.("main", function* () { yield ctx.slots.register({ name: "main", key: PANEL_ID }, wrap()); });
        ctx.slots?.inject?.("sidebar.panellist", () => ctx.slots.register({ name: "sidebar.panellist", id: PANEL_ID, order: 67, label: () => "HTTP Hardener" }, () => h(GlobeLockIcon, { size: 18 })));
      } catch {}
      try {
        ctx.effect?.(() => ctx.sidebarRightTabs?.register?.({
          id: SIDE_ID, kind: SIDE_ID, priority: "extension", title: () => "HTTP Hardener",
          guide: [{ id: "httphardener", order: 57, title: () => "HTTP Hardener", description: () => "CORS, Cookie, CSP & Redirect Security Shield" }],
        }), "dsh-http-hardener: side tab");
        ctx.slots?.inject?.("sidebar.right.pane.tab", () => ctx.slots.register({ name: "sidebar.right.pane.tab", key: SIDE_ID }, wrap()));
        ctx.slots?.inject?.("conversation.session.header.utilities", () => ctx.slots.register({ name: "conversation.session.header.utilities", id: "dsh-http-hardener-hdr", order: 39 }, () =>
          h(HeaderPill, { onClick: () => ctx.sidebarRight?.open?.({ kind: SIDE_ID }) || ctx.layout?.openPanel?.(PANEL_ID) })
        ));
      } catch {}
    }

    return { apply, inject: ["slots", "locale", "sidebarRightTabs", "sidebarRight", "layout"] };
  },
});
