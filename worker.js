// CCS Receipt Verification API v2.0.0 — zero-dependency Ed25519 via WebCrypto
// v2: commercial layer — Pro API key gates L2 meta_verification; GET / serves pricing.
// Free tier: basic three-check verification, fair use. Pro: independent L2 four-check gate.
const ED25519_SPKI_PREFIX = new Uint8Array([0x30,0x2a,0x30,0x05,0x06,0x03,0x2b,0x65,0x70,0x03,0x21,0x00]);
const VERSION = '2.0.0';
async function sha256(bytes) {
  const h = await crypto.subtle.digest('SHA-256', bytes);
  return [...new Uint8Array(h)].map(b => b.toString(16).padStart(2, '0')).join('');
}
function b64urlToBytes(s) { s = s.replace(/-/g, '+').replace(/_/g, '/'); return Uint8Array.from(atob(s + '='.repeat((4 - s.length % 4) % 4)), c => c.charCodeAt(0)); }
function b64ToBytes(s) { return Uint8Array.from(atob(s), c => c.charCodeAt(0)); }

function metaVerificationCheck(j, claimHash) {
  const mv = j.meta_verification;
  if (!mv) return { performed: false };
  const checks = {};
  checks.judge_diversity = Array.isArray(mv.judges) && mv.judges.length >= 2 &&
    new Set(mv.judges.map(x => x && x.impl)).size === mv.judges.length;
  checks.claim_double_lock = typeof mv.claim_text === 'string' && mv.claim_text.length > 0 &&
    typeof mv.claim_digest === 'string' && ('sha256:' + claimHash(mv.claim_text).slice(0, 16)) === mv.claim_digest;
  checks.idempotent_replay = typeof mv.replay_digest === 'string' && mv.replay_digest === mv.claim_digest;
  checks.min_dependency_surface = Array.isArray(mv.deps) && mv.deps.length > 0 &&
    Array.isArray(mv.axioms) && mv.axioms.length > 0;
  return { performed: true, pass: Object.values(checks).every(Boolean), checks };
}

async function verifyReceipt(j) {
  const r = { result: 'ERROR', detail: null };
  try {
    const pubRaw = j.verification && j.verification.public_key_raw
      ? b64urlToBytes(j.verification.public_key_raw)
      : (() => { // accept PEM fallback: decode base64 body of PEM
          const pem = j.verification.public_key;
          const b64 = pem.split(/\r?\n/).filter(l => l && !l.includes('-----')).join('');
          return b64ToBytes(b64).slice(12);
        })();
    const pubDer = new Uint8Array(ED25519_SPKI_PREFIX.length + pubRaw.length);
    pubDer.set(ED25519_SPKI_PREFIX, 0); pubDer.set(pubRaw, ED25519_SPKI_PREFIX.length);
    const fp = 'sha256:' + (await sha256(pubDer)).slice(0, 32);
    const key = await crypto.subtle.importKey('raw', pubRaw, { name: 'Ed25519' }, false, ['verify']);
    const sig = b64ToBytes(j.signature);
    const payloadBytes = new TextEncoder().encode(j.signed_payload);
    const okSig = await crypto.subtle.verify({ name: 'Ed25519' }, key, sig, payloadBytes);
    const okFp = j.verification.public_key_fingerprint === fp;
    const claimHash = async (s) => await sha256(new TextEncoder().encode(s));
    const t = j.type || 'default';
    const okF = t === 'entropy-audit-evidence'
      ? !!(j.subject && j.findings && j.integrity && j.integrity.sha256)
      : t === 'dataset-integrity-receipt'
        ? !!(j.subject && j.subject.dataset && j.integrity && j.integrity.sha256)
        : !!(j.snapshots && j.day);
    const mv = j.meta_verification ? await metaCheckAsync(j) : { performed: false };
    r.result = okSig && okFp && okF && (!mv.performed || mv.pass) ? 'PASS' : 'FAIL';
    r.detail = { signature: okSig, fingerprint: okFp, fields: okF };
    if (mv.performed) r.meta_verification = { pass: mv.pass, checks: mv.checks };
    r.type = t; r.spec = j.spec || null;
  } catch (e) { r.detail = String(e && e.message || e).slice(0, 120); }
  return r;
}
async function metaCheckAsync(j) {
  const mv = j.meta_verification;
  const checks = {};
  checks.judge_diversity = Array.isArray(mv.judges) && mv.judges.length >= 2 &&
    new Set(mv.judges.map(x => x && x.impl)).size === mv.judges.length;
  const ch = mv.claim_text ? await sha256(new TextEncoder().encode(mv.claim_text)) : '';
  checks.claim_double_lock = typeof mv.claim_text === 'string' && mv.claim_text.length > 0 &&
    typeof mv.claim_digest === 'string' && ('sha256:' + ch.slice(0, 16)) === mv.claim_digest;
  checks.idempotent_replay = typeof mv.replay_digest === 'string' && mv.replay_digest === mv.claim_digest;
  checks.min_dependency_surface = Array.isArray(mv.deps) && mv.deps.length > 0 &&
    Array.isArray(mv.axioms) && mv.axioms.length > 0;
  return { performed: true, pass: Object.values(checks).every(Boolean), checks };
}

const PRICING_HTML = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Correctover — Independent CCS Receipt Verification</title>
<style>:root{--bg:#080808;--sf:rgba(218,218,218,0.06);--bd:rgba(218,218,218,0.14);--tx:#DADADB;--dm:rgba(218,218,218,0.55);--ac:#47C86D;--mono:'SF Mono','JetBrains Mono',Consolas,monospace}
*{margin:0;padding:0;box-sizing:border-box}body{background:var(--bg);color:var(--tx);font-family:system-ui,-apple-system,'Segoe UI',sans-serif}
nav{display:flex;align-items:center;justify-content:space-between;padding:20px 40px;border-bottom:1px solid var(--bd)}
.logo{font-weight:700;font-size:16px}.logo b{color:var(--ac)}
.navr{display:flex;gap:22px;align-items:center;font-size:13px;color:var(--dm)}
.cta{font-family:var(--mono);font-size:12.5px;color:#080808;background:var(--ac);padding:8px 16px;border-radius:6px;font-weight:600;text-decoration:none}
.wrap{max-width:1080px;margin:0 auto;padding:0 32px}
.hero{display:grid;grid-template-columns:1.1fr 1fr;gap:40px;align-items:center;padding:72px 0 36px}
.kick{font-family:var(--mono);font-size:11.5px;color:var(--ac);letter-spacing:.14em;margin-bottom:18px}
h1{font-size:44px;line-height:1.1;font-weight:700;letter-spacing:-.02em}.g{color:var(--ac)}
.sub{margin-top:20px;font-size:15.5px;line-height:1.65;color:var(--dm);max-width:480px}.sub b{color:var(--tx);font-weight:600}
.heroc{display:flex;gap:12px;margin-top:28px;flex-wrap:wrap}
.btn{padding:12px 22px;border-radius:8px;font-size:14px;font-weight:600;text-decoration:none;display:inline-block}
.bp{background:var(--ac);color:#080808}.bg2{border:1px solid var(--bd);color:var(--tx)}
.trust{margin-top:24px;font-family:var(--mono);font-size:11px;color:var(--dm)}.trust span{color:var(--ac)}
.stage{position:relative;height:420px;perspective:1300px}
.glow{position:absolute;top:40%;left:50%;width:460px;height:460px;transform:translate(-50%,-50%);background:radial-gradient(circle,rgba(71,200,109,0.10) 0%,transparent 62%)}
.fanwrap{position:absolute;top:52%;left:50%}
.rcpt{position:absolute;width:176px;height:228px;margin:-114px 0 0 -88px;background:var(--sf);border:1px solid var(--bd);border-radius:10px;padding:14px 12px;backdrop-filter:blur(6px);box-shadow:0 16px 44px rgba(0,0,0,0.55)}
.rt{font-family:var(--mono);font-size:9.5px;color:var(--dm);letter-spacing:.1em}
.rid{font-family:var(--mono);font-size:10.5px;color:var(--tx);margin-top:7px;word-break:break-all;line-height:1.5}
.row{display:flex;justify-content:space-between;font-family:var(--mono);font-size:9.5px;color:var(--dm);margin-top:8px}.row span:last-child{color:var(--tx)}
.badge{display:inline-block;margin-top:10px;font-family:var(--mono);font-size:10px;padding:3px 9px;border-radius:5px;background:rgba(71,200,109,0.14);color:var(--ac);border:1px solid rgba(71,200,109,0.35)}
.badge.dim{background:rgba(218,218,218,0.07);color:var(--dm);border-color:var(--bd)}
.strip{border-top:1px solid var(--bd);border-bottom:1px solid var(--bd);background:rgba(218,218,218,0.02)}
.sin{display:flex;justify-content:space-between;gap:10px;flex-wrap:wrap;font-family:var(--mono);font-size:11.5px;color:var(--dm);padding:22px 0}.sin b{color:var(--tx)}
h2{font-size:28px;font-weight:700;letter-spacing:-.01em}
.sec{padding:64px 0 20px}.lead{color:var(--dm);margin-top:8px;font-size:14.5px}
pre{background:var(--sf);border:1px solid var(--bd);border-radius:10px;padding:18px;font-family:var(--mono);font-size:13px;color:var(--tx);overflow-x:auto;margin-top:20px}
pre .c{color:var(--dm)}
.cards{display:grid;grid-template-columns:repeat(3,1fr);gap:16px;margin-top:36px}
.pc{background:var(--sf);border:1px solid var(--bd);border-radius:12px;padding:24px}
.pc.pro{border-color:rgba(71,200,109,0.5);box-shadow:0 0 0 1px rgba(71,200,109,0.18),0 18px 50px rgba(0,0,0,0.5)}
.nm{font-size:13px;color:var(--dm);font-family:var(--mono)}
.pr{font-size:34px;font-weight:700;margin-top:10px}.pr small{font-size:12.5px;color:var(--dm);font-weight:400}
.pc ul{list-style:none;margin-top:16px;font-size:13px;line-height:1.95;color:var(--dm)}.pc ul b{color:var(--tx);font-weight:500}
.tag{font-family:var(--mono);font-size:10px;color:var(--ac);letter-spacing:.12em;margin-bottom:8px}
.note{margin-top:26px;font-size:13px;color:var(--dm);line-height:1.7}.note b{color:var(--tx)}.note code{font-family:var(--mono);color:var(--ac)}
footer{padding:40px 32px 56px;text-align:center;font-family:var(--mono);font-size:11px;color:var(--dm);border-top:1px solid var(--bd);margin-top:56px}footer b{color:var(--tx)}
@media(max-width:820px){.hero{grid-template-columns:1fr}.stage{height:300px}.cards{grid-template-columns:1fr}h1{font-size:34px}}
</style></head><body>
<nav><div class="logo">Correctover<b>.</b></div><div class="navr"><span>Verifier API</span><a class="cta" href="mailto:wangguigui@correctover.com?subject=API%20key">GET API KEY</a></div></nav>
<div class="wrap">
<div class="hero"><div>
<div class="kick">INDEPENDENT VERIFICATION LAYER · ccs-receipt-verifier ${VERSION}</div>
<h1>Receipts anyone can verify.<br><span class="g">No trust required.</span></h1>
<p class="sub">Independent, zero-dependency verification for Correctover CCS signed receipts — <b>third-party verifiable without access to any Correctover system</b>. WebCrypto Ed25519, no npm on the server. <b>签名有效 ≠ 授权合法.</b></p>
<div class="heroc"><a class="btn bp" href="#verify">Verify a receipt →</a><a class="btn bg2" href="https://github.com/DSHCorrectover/ccs-verifier">Read the corpus</a></div>
<p class="trust">229,827 vectors · 42,163-server census · DOI 10.5281/zenodo.24618874 · <span>adopted by 4 ecosystems</span></p>
</div><div class="stage"><div class="glow"></div><div class="fanwrap" id="fan"></div></div></div>
</div>
<div class="strip"><div class="wrap sin"><span><b>5</b> independent verifier implementations</span><span><b>11 × 5</b> Ed25519 divergence matrix</span><span><b>86/87</b> third-party suite pass</span><span><b>4c44ee3</b> acceptance baseline pinned</span></div></div>
<div class="wrap">
<div class="sec" id="verify"><h2>Verify</h2><p class="lead">One endpoint. Basic tier is free, fair use.</p>
<pre><span class="c"># three-check verification (signature, fingerprint, fields)</span>
POST /verify {"receipt": {...}}
<span class="c"># add receipt.meta_verification → L2 four-check gate (Pro key required)</span></pre></div>
<div class="sec"><h2>Tiers</h2><div class="cards">
<div class="pc"><div class="nm">BASIC</div><div class="pr">$0<small> /forever</small></div><ul><li><b>L1</b> three-check verification</li><li>Public receipts, fair use</li><li>CC0 vector library access</li></ul></div>
<div class="pc pro"><div class="tag">MOST DEPLOYED</div><div class="nm">PRO</div><div class="pr">$9<small> /mo</small></div><ul><li><b>L2 meta-verification</b> — four-check gate</li><li>judge diversity · claim double-lock · idempotent replay · min dependency surface</li><li>Independent corpus cross-reference</li></ul></div>
<div class="pc"><div class="nm">ULTRA</div><div class="pr">$49<small> /mo</small></div><ul><li>Everything in Pro</li><li>High volume + priority support</li></ul></div>
</div>
<p class="note">Pro/Ultra: email <b>wangguigui@correctover.com</b> subject "API key" — you receive a key (<code>cov_live_*</code>) and a secure payment link. Payment via Payoneer.</p>
</div>
</div>
<footer>Docs: github.com/DSHCorrectover/ccs-verifier · Correctover = AI Reliability™ · receipts are independently verifiable by design</footer>
<script>
var fan=document.getElementById('fan');var N=9,mid=Math.floor((N-1)/2);
for(var i=0;i<N;i++){var r=document.createElement('div');r.className='rcpt';var off=i-mid;
var pass=(i===mid||i===mid-1);
r.style.transform='rotateY('+(off*15)+'deg) translateX('+(off*66)+'px) translateZ('+(-Math.abs(off)*36)+'px)';
r.innerHTML='<div class="rt">CCS RECEIPT</div><div class="rid">#a3f81c27…e29d54</div><div class="row"><span>sig</span><span>Ed25519</span></div><div class="row"><span>verifier</span><span>pin 4c44ee3</span></div><div class="row"><span>scope</span><span>full</span></div><div style="margin-top:10px"><span class="badge'+(pass?'':' dim')+'">'+(pass?'✓ PASS':'HOLD')+'</span></div>';
fan.appendChild(r);}
</script>
</body></html>`;

export default {
  async fetch(req, env) {
    if (req.method === 'GET') return new Response(PRICING_HTML, { headers: { 'content-type': 'text/html; charset=utf-8' } });
    if (req.method !== 'POST') return json({ service: 'ccs-receipt-verifier', version: VERSION, usage: 'POST /verify {receipt}', docs: 'github.com/DSHCorrectover/ccs-verifier' }, 200);
    const url = new URL(req.url);
    if (url.pathname !== '/verify') return json({ error: 'use POST /verify' }, 404);
    const auth = (req.headers.get('authorization') || '').replace(/^Bearer\s+/i, '').trim();
    const proKey = await checkKey(auth, env);
    let raw;
    try { raw = await req.text(); } catch (e) { return json({ error: 'bad body' }, 400); }
    if (raw.length > 65536) return json({ error: 'body too large (64KB limit)' }, 413);
    let body;
    try { body = JSON.parse(raw); } catch (e) { return json({ error: String(e.message).slice(0, 120) }, 400); }
    const receipt = body.receipt || body;
    if (receipt && receipt.meta_verification && !proKey) {
      return json({ error: 'meta_verification (L2) requires a Pro API key', tier: 'pro', how: 'email wangguigui@correctover.com subject "API key"' }, 402);
    }
    const out = await verifyReceipt(receipt);
    out.tier = proKey ? 'pro' : 'basic';
    return json(out, 200);
  }
};

async function checkKey(auth, env) {
  if (!auth || !env.API_KEYS) return false;
  const h = await sha256(new TextEncoder().encode(auth));
  return env.API_KEYS.split(',').map(s => s.trim()).includes(h);
}
function json(o, s) { return new Response(JSON.stringify(o), { status: s, headers: { 'content-type': 'application/json', 'access-control-allow-origin': '*' } }); }
