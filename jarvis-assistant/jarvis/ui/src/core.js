// JARVIS holographic core: Three.js scene driven by JARVIS events (SSE).
// Built into ../static/jarvis-ui.js with `node build.mjs` (see ui/src/README.md).
import {
  AdditiveBlending, BufferAttribute, BufferGeometry, Color, Group, IcosahedronGeometry,
  LineBasicMaterial, LineLoop, LineSegments, Mesh, PerspectiveCamera, Points, Scene,
  ShaderMaterial, TorusGeometry, WebGLRenderer, WireframeGeometry,
} from "three";

const STATES = {
  idle:         { color: [0.25, 0.80, 1.00], energy: 0.18, spin: 0.10, ring: 0.25, label: "standby" },
  listening:    { color: [0.35, 0.95, 1.00], energy: 0.55, spin: 0.25, ring: 0.60, label: "listening" },
  transcribing: { color: [0.40, 0.85, 1.00], energy: 0.45, spin: 0.60, ring: 1.20, label: "processing" },
  thinking:     { color: [0.35, 0.55, 1.00], energy: 0.50, spin: 0.90, ring: 2.60, label: "thinking" },
  executing:    { color: [0.20, 0.70, 1.00], energy: 0.65, spin: 1.30, ring: 4.00, label: "executing" },
  speaking:     { color: [0.65, 0.95, 1.00], energy: 0.70, spin: 0.35, ring: 0.80, label: "speaking" },
  approval:     { color: [1.00, 0.72, 0.30], energy: 0.40, spin: 0.15, ring: 0.40, label: "awaiting approval" },
  offline:      { color: [0.40, 0.45, 0.55], energy: 0.05, spin: 0.05, ring: 0.10, label: "offline" },
};

const NOISE = /* glsl */`
vec3 mod289(vec3 x){return x-floor(x*(1.0/289.0))*289.0;}
vec4 mod289(vec4 x){return x-floor(x*(1.0/289.0))*289.0;}
vec4 permute(vec4 x){return mod289(((x*34.0)+1.0)*x);}
vec4 taylorInvSqrt(vec4 r){return 1.79284291400159-0.85373472095314*r;}
float snoise(vec3 v){
  const vec2 C=vec2(1.0/6.0,1.0/3.0); const vec4 D=vec4(0.0,0.5,1.0,2.0);
  vec3 i=floor(v+dot(v,C.yyy)); vec3 x0=v-i+dot(i,C.xxx);
  vec3 g=step(x0.yzx,x0.xyz); vec3 l=1.0-g; vec3 i1=min(g.xyz,l.zxy); vec3 i2=max(g.xyz,l.zxy);
  vec3 x1=x0-i1+C.xxx; vec3 x2=x0-i2+C.yyy; vec3 x3=x0-D.yyy; i=mod289(i);
  vec4 p=permute(permute(permute(i.z+vec4(0.0,i1.z,i2.z,1.0))+i.y+vec4(0.0,i1.y,i2.y,1.0))+i.x+vec4(0.0,i1.x,i2.x,1.0));
  float n_=0.142857142857; vec3 ns=n_*D.wyz-D.xzx; vec4 j=p-49.0*floor(p*ns.z*ns.z);
  vec4 x_=floor(j*ns.z); vec4 y_=floor(j-7.0*x_); vec4 x=x_*ns.x+ns.yyyy; vec4 y=y_*ns.x+ns.yyyy;
  vec4 h=1.0-abs(x)-abs(y); vec4 b0=vec4(x.xy,y.xy); vec4 b1=vec4(x.zw,y.zw);
  vec4 s0=floor(b0)*2.0+1.0; vec4 s1=floor(b1)*2.0+1.0; vec4 sh=-step(h,vec4(0.0));
  vec4 a0=b0.xzyw+s0.xzyw*sh.xxyy; vec4 a1=b1.xzyw+s1.xzyw*sh.zzww;
  vec3 p0=vec3(a0.xy,h.x); vec3 p1=vec3(a0.zw,h.y); vec3 p2=vec3(a1.xy,h.z); vec3 p3=vec3(a1.zw,h.w);
  vec4 norm=taylorInvSqrt(vec4(dot(p0,p0),dot(p1,p1),dot(p2,p2),dot(p3,p3)));
  p0*=norm.x; p1*=norm.y; p2*=norm.z; p3*=norm.w;
  vec4 m=max(0.6-vec4(dot(x0,x0),dot(x1,x1),dot(x2,x2),dot(x3,x3)),0.0); m=m*m;
  return 42.0*dot(m*m,vec4(dot(p0,x0),dot(p1,x1),dot(p2,x2),dot(p3,x3)));
}`;

export function createCore(canvas) {
  const renderer = new WebGLRenderer({ canvas, antialias: true, alpha: true, powerPreference: "high-performance" });
  renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 1.5));
  const scene = new Scene();
  const camera = new PerspectiveCamera(42, 1, 0.1, 100);
  camera.position.set(0, 0, 7.2);
  const root = new Group();
  scene.add(root);

  const uniforms = {
    uTime: { value: 0 }, uEnergy: { value: 0.2 }, uLevel: { value: 0 },
    uColor: { value: new Color(0.25, 0.8, 1.0) },
  };

  // 1. Plasma core: noise-displaced sphere with fresnel glow.
  const coreMat = new ShaderMaterial({
    uniforms, transparent: true, depthWrite: false, blending: AdditiveBlending,
    vertexShader: NOISE + /* glsl */`
      uniform float uTime, uEnergy, uLevel; varying float vFres; varying float vN;
      void main(){
        vec3 p = position;
        float n = snoise(normal * 1.6 + vec3(uTime * 0.35));
        float n2 = snoise(normal * 2.4 - vec3(uTime * 0.8));
        float d = n * (0.05 + uEnergy * 0.08) + n2 * uLevel * 0.11;
        p += normal * d; vN = n;
        vec4 mv = modelViewMatrix * vec4(p, 1.0);
        vec3 viewN = normalize(normalMatrix * normal);
        vFres = pow(1.0 - abs(dot(viewN, normalize(-mv.xyz))), 2.2);
        gl_Position = projectionMatrix * mv;
      }`,
    fragmentShader: /* glsl */`
      uniform vec3 uColor; uniform float uEnergy, uLevel; varying float vFres; varying float vN;
      void main(){
        float core = 0.10 + 0.22 * uEnergy + 0.22 * uLevel;
        vec3 c = uColor * (vFres * 1.15 + core) + vec3(0.85, 0.97, 1.0) * pow(vFres, 7.0) * 0.32;
        c += uColor * max(vN, 0.0) * 0.25;
        gl_FragColor = vec4(c, clamp(vFres + core, 0.0, 1.0));
      }`,
  });
  const core = new Mesh(new IcosahedronGeometry(1, 48), coreMat);
  root.add(core);

  // 2. Geodesic shell (wireframe), slowly counter-rotating.
  const shellMat = new LineBasicMaterial({ color: 0x3fd0ff, transparent: true, opacity: 0.16,
                                           blending: AdditiveBlending, depthWrite: false });
  const shell = new LineSegments(new WireframeGeometry(new IcosahedronGeometry(1.42, 2)), shellMat);
  root.add(shell);

  // 3. Orbit rings with travelling dash segments.
  const ringMat = (seed) => new ShaderMaterial({
    uniforms: { ...uniforms, uSeed: { value: seed }, uSpeed: { value: 1 } },
    transparent: true, depthWrite: false, blending: AdditiveBlending,
    vertexShader: `varying vec2 vUv; void main(){ vUv = uv; gl_Position = projectionMatrix * modelViewMatrix * vec4(position,1.0); }`,
    fragmentShader: /* glsl */`
      uniform vec3 uColor; uniform float uTime, uSeed, uEnergy, uSpeed; varying vec2 vUv;
      void main(){
        float a = fract(vUv.x * (3.0 + uSeed) - uTime * 0.08 * uSpeed * (1.0 + uSeed));
        float dash = smoothstep(0.0, 0.02, a) * (1.0 - smoothstep(0.30 + 0.25 * uSeed, 0.34 + 0.25 * uSeed, a));
        float base = 0.10 + 0.25 * uEnergy;
        gl_FragColor = vec4(uColor * (base + dash * (0.55 + uEnergy)), base + dash * 0.8);
      }`,
  });
  const rings = [];
  [[1.85, 0.0, 0.2], [2.15, 1.0, 1.1], [2.5, 2.0, -0.7]].forEach(([r, seed, tilt], i) => {
    const m = new Mesh(new TorusGeometry(r, 0.006 + i * 0.002, 6, 220), ringMat(seed * 0.5));
    m.rotation.x = Math.PI / 2 + tilt * 0.35;
    m.rotation.y = tilt * 0.4;
    rings.push(m);
    root.add(m);
  });

  // 4. Voice ring: 160-point loop whose radius follows the live audio bands.
  const VN = 160;
  const voicePos = new Float32Array(VN * 3);
  const voiceGeo = new BufferGeometry();
  voiceGeo.setAttribute("position", new BufferAttribute(voicePos, 3));
  const voiceMat = new LineBasicMaterial({ color: 0x9ff3ff, transparent: true, opacity: 0.0,
                                           blending: AdditiveBlending, depthWrite: false });
  const voice = new LineLoop(voiceGeo, voiceMat);
  root.add(voice);

  // 5. Particle halo.
  const PN = 1400;
  const pPos = new Float32Array(PN * 3);
  const pSeed = new Float32Array(PN);
  for (let i = 0; i < PN; i++) {
    const u = Math.random() * 2 - 1, th = Math.random() * Math.PI * 2, r = 2.6 + Math.random() * 2.2;
    const s = Math.sqrt(1 - u * u);
    pPos.set([r * s * Math.cos(th), r * u * 0.75, r * s * Math.sin(th)], i * 3);
    pSeed[i] = Math.random();
  }
  const pGeo = new BufferGeometry();
  pGeo.setAttribute("position", new BufferAttribute(pPos, 3));
  pGeo.setAttribute("seed", new BufferAttribute(pSeed, 1));
  const pMat = new ShaderMaterial({
    uniforms, transparent: true, depthWrite: false, blending: AdditiveBlending,
    vertexShader: /* glsl */`
      uniform float uTime, uEnergy, uLevel; attribute float seed; varying float vA;
      void main(){
        vec3 p = position * (1.0 + 0.06 * sin(uTime * 0.6 + seed * 6.28) - 0.08 * uLevel);
        vec4 mv = modelViewMatrix * vec4(p, 1.0);
        gl_PointSize = (1.2 + 2.2 * seed) * (1.0 + uEnergy) * (6.0 / -mv.z);
        vA = (0.25 + 0.75 * seed) * (0.35 + uEnergy);
        gl_Position = projectionMatrix * mv;
      }`,
    fragmentShader: /* glsl */`
      uniform vec3 uColor; varying float vA;
      void main(){ float d = length(gl_PointCoord - 0.5); if (d > 0.5) discard;
        gl_FragColor = vec4(uColor, vA * (1.0 - d * 2.0)); }`,
  });
  root.add(new Points(pGeo, pMat));

  // ---------------------------------------------------------------- state
  let state = "idle";
  const target = { ...STATES.idle };
  const cur = { color: [...STATES.idle.color], energy: 0.18, spin: 0.1, ring: 0.25 };
  let level = 0, levelTarget = 0;
  let bands = new Float32Array(16), bandsTarget = new Float32Array(16);
  let last = performance.now(), t = 0, running = true, lastAudio = 0;

  function setState(s) {
    if (!STATES[s]) return;
    state = s;
    Object.assign(target, STATES[s]);
  }
  function setAudio(lv, b) {
    levelTarget = Math.max(0, Math.min(1, lv || 0));
    if (b && b.length) for (let i = 0; i < 16; i++) bandsTarget[i] = b[i % b.length] || 0;
    lastAudio = performance.now();
  }
  function resize() {
    const w = canvas.clientWidth, h = canvas.clientHeight;
    renderer.setSize(w, h, false);
    camera.aspect = w / Math.max(1, h);
    camera.position.z = camera.aspect < 0.8 ? 9.5 : 7.2;   // keep the core framed on tall windows
    camera.updateProjectionMatrix();
  }
  window.addEventListener("resize", resize);
  resize();
  document.addEventListener("visibilitychange", () => {
    running = !document.hidden;
    if (running) { last = performance.now(); requestAnimationFrame(frame); }
  });

  let lastRender = 0;
  function frame(now) {
    if (!running) return;
    // Idle and silent: ~30 fps is indistinguishable here and halves GPU work.
    const calm = (state === "idle" || state === "offline") && level < 0.02 && levelTarget < 0.02;
    if (calm && now - lastRender < 32) { requestAnimationFrame(frame); return; }
    lastRender = now;
    const dt = Math.min(0.05, (now - last) / 1000);
    last = now;
    t += dt;
    const k = 1 - Math.pow(0.02, dt);                  // frame-rate independent easing
    for (let i = 0; i < 3; i++) cur.color[i] += (target.color[i] - cur.color[i]) * k;
    cur.energy += (target.energy - cur.energy) * k;
    cur.spin += (target.spin - cur.spin) * k;
    cur.ring += (target.ring - cur.ring) * k;
    if (now - lastAudio > 400) levelTarget *= 0.9;     // decay when audio events stop
    level += (levelTarget - level) * (1 - Math.pow(0.0005, dt));
    for (let i = 0; i < 16; i++) { bands[i] += (bandsTarget[i] - bands[i]) * k * 1.5; bandsTarget[i] *= 0.97; }

    uniforms.uTime.value = t;
    uniforms.uEnergy.value = cur.energy + (state === "thinking" ? 0.12 * Math.sin(t * 5) : 0);
    uniforms.uLevel.value = level;
    uniforms.uColor.value.setRGB(cur.color[0], cur.color[1], cur.color[2]);
    shellMat.color.setRGB(cur.color[0], cur.color[1], cur.color[2]);
    shellMat.opacity = 0.10 + cur.energy * 0.18;

    core.rotation.y += dt * cur.spin * 0.6;
    core.scale.setScalar(1 + 0.03 * Math.sin(t * 1.4) + level * 0.09);
    shell.rotation.y -= dt * cur.spin * 0.35;
    shell.rotation.x += dt * cur.spin * 0.12;
    rings.forEach((r, i) => {
      r.rotation.z += dt * cur.ring * (0.25 + i * 0.18) * (i % 2 ? -1 : 1);
      r.material.uniforms.uSpeed.value = cur.ring;
    });
    root.rotation.y = Math.sin(t * 0.15) * 0.15;
    root.rotation.x = Math.sin(t * 0.11) * 0.08;

    // Voice ring geometry.
    const active = state === "listening" || state === "speaking" || level > 0.04;
    voiceMat.opacity += ((active ? 0.85 : 0.0) - voiceMat.opacity) * k;
    voiceMat.color.setRGB(Math.min(1, cur.color[0] + 0.3), Math.min(1, cur.color[1] + 0.1), 1);
    for (let i = 0; i < VN; i++) {
      const a = (i / VN) * Math.PI * 2;
      const bi = Math.floor((i / VN) * 32) % 32;
      const band = bands[bi < 16 ? bi : 31 - bi];       // mirrored spectrum around the circle
      const wobble = Math.sin(a * 6 + t * 3) * 0.02 + Math.sin(a * 11 - t * 4.3) * 0.015;
      const r = 1.55 + band * 0.55 + level * 0.25 + wobble * (0.5 + level * 2);
      voicePos[i * 3] = Math.cos(a) * r;
      voicePos[i * 3 + 1] = Math.sin(a) * r;
      voicePos[i * 3 + 2] = 0;
    }
    voiceGeo.attributes.position.needsUpdate = true;
    voice.rotation.z = -root.rotation.y * 0.5;

    renderer.render(scene, camera);
    requestAnimationFrame(frame);
  }
  requestAnimationFrame(frame);
  return { setState, setAudio, get state() { return state; } };
}

// ------------------------------------------------------------------ app
const TOKEN = document.querySelector('meta[name="jarvis-token"]').content;
// "local" = the window on the PC; "tailnet"/"public" = a phone or laptop elsewhere.
const ZONE = (document.querySelector('meta[name="jarvis-zone"]') || {}).content || "local";
const REMOTE = ZONE === "tailnet" || ZONE === "public";
// The link's ?t= token is now in a cookie (remote) or the page; keep it out of the address bar.
if (/[?&]t=/.test(location.search)) history.replaceState(null, "", location.pathname);
const $ = (id) => document.getElementById(id);
const coreApi = createCore($("core"));
const caption = $("caption"), you = $("you"), label = $("label"), activity = $("activity");
let streaming = "", pendingApproval = null, captionTimer = null, base = "idle";

const post = (path, body) => fetch(path, { method: "POST", headers: {
  "Content-Type": "application/json", "X-Jarvis-Token": TOKEN }, body: JSON.stringify(body || {}) });

function show(el, text, ms) {
  el.textContent = text;
  el.classList.add("on");
  if (ms) { clearTimeout(el._t); el._t = setTimeout(() => el.classList.remove("on"), ms); }
}
function setLabel(s, detail) {
  label.textContent = detail || (STATES[s] ? STATES[s].label : s);
}
function state(s, detail) {
  if (pendingApproval && s !== "approval") return;
  coreApi.setState(s);
  setLabel(s, detail);
  document.body.dataset.state = s;
}
function flash(text) {
  const d = document.createElement("div");
  d.className = "act";
  d.textContent = text;
  activity.prepend(d);
  setTimeout(() => d.classList.add("gone"), 3500);
  setTimeout(() => d.remove(), 4500);
  while (activity.children.length > 4) activity.lastChild.remove();
}

function handle(e) {
  switch (e.kind) {
    case "audio": coreApi.setAudio(e.level, e.bands); break;
    case "state": base = e.state; state(e.state); break;
    case "speaking": state(e.active ? "speaking" : base === "speaking" ? "idle" : base); break;
    case "wake": state("listening"); break;
    case "user": show(you, e.text, 6000); streaming = ""; caption.classList.remove("on"); break;
    case "token":
      streaming += e.text;
      show(caption, streaming.slice(-220));
      clearTimeout(captionTimer); break;
    case "assistant":
      if (e.channel === "remote" || e.channel === "public") speak(e.text);
      show(caption, (e.text || "").slice(0, 260));
      clearTimeout(captionTimer);
      captionTimer = setTimeout(() => caption.classList.remove("on"), 9000);
      streaming = ""; break;
    case "tool_start": state("executing", e.summary || e.tool); flash("▸ " + (e.summary || e.tool)); break;
    case "tool_end": if (coreApi.state === "executing") state("thinking"); if (!e.ok) flash("✕ " + e.tool + " failed"); break;
    case "tool_denied": flash("⛔ " + e.tool + " not approved"); break;
    case "plan": flash("Plan: " + e.steps.length + " steps"); break;
    case "plan_step": if (e.status === "running") setLabel("executing", `step ${e.index + 1}: ${e.step}`); break;
    case "memory": flash("Remembered: " + e.text); break;
    case "reminder": show(caption, "Reminder: " + e.text, 10000); break;
    case "notice": flash(e.text); break;
    case "approval_request":
      pendingApproval = e.id;
      $("ap-text").textContent = e.summary;
      $("ap-risk").textContent = e.risk === "HIGH"
        ? (ZONE === "public" ? "High-risk action · approve it on your PC or over Tailscale"
          : REMOTE ? "High-risk action · tap Approve to allow" : "High-risk action · say “confirm” or click")
        : REMOTE ? "Tap Approve or Deny" : "Say “yes” or click";
      document.body.classList.add("asking");
      coreApi.setState("approval"); setLabel("approval");
      break;
    case "approval_resolved":
      if (pendingApproval === e.id) { pendingApproval = null; document.body.classList.remove("asking"); state("thinking"); }
      flash(e.approved ? "Approved" : "Declined");
      break;
  }
}

function connect() {
  // Remote pages authenticate with their HttpOnly cookie, so the token stays out of URLs.
  const es = new EventSource(REMOTE ? "/events" : `/events?t=${encodeURIComponent(TOKEN)}`);
  es.onopen = () => { document.body.classList.remove("offline"); state(base); };
  es.onerror = () => { document.body.classList.add("offline"); coreApi.setState("offline"); setLabel("offline"); };
  es.onmessage = (m) => { try { handle(JSON.parse(m.data)); } catch (err) { console.error(err); } };
}

// Talking: on the PC the PC's microphone listens (push-to-talk); on a phone or laptop
// elsewhere the device's own speech recognition is used and replies are spoken there.
const input = $("text");
const Recognition = window.SpeechRecognition || window.webkitSpeechRecognition;
let speechUnlocked = false;
function unlockSpeech() {          // iOS only lets a page speak after a tap
  if (!REMOTE || speechUnlocked || !window.speechSynthesis) return;
  speechSynthesis.speak(new SpeechSynthesisUtterance(""));
  speechUnlocked = true;
}
function speak(text) {
  if (!REMOTE || !speechUnlocked || !text) return;
  speechSynthesis.cancel();
  const u = new SpeechSynthesisUtterance(text.slice(0, 1200));
  u.lang = "en-GB";
  speechSynthesis.speak(u);
}
function openTyping() { document.body.classList.add("typing"); input.focus(); }
function talk() {
  if (!REMOTE) { post("/api/ptt"); state("listening"); return; }
  unlockSpeech();
  if (!Recognition) { openTyping(); return; }
  const rec = new Recognition();
  rec.lang = "en-GB"; rec.interimResults = false; rec.maxAlternatives = 1;
  rec.onresult = (ev) => {
    const t = (ev.results[0][0].transcript || "").trim();
    if (t) post("/api/send", { text: t });
  };
  rec.onerror = () => { state(base); flash("Didn't catch that"); };
  rec.onend = () => { if (coreApi.state === "listening") state(base); };
  state("listening");
  try { rec.start(); } catch (err) { openTyping(); }
}

// Keyboard: Space = talk, "/" = type, Esc = stop / close input.
document.addEventListener("keydown", (ev) => {
  if (document.activeElement === input) {
    if (ev.key === "Escape") { input.blur(); document.body.classList.remove("typing"); }
    return;
  }
  if (ev.key === "/" ) { ev.preventDefault(); openTyping(); }
  else if (ev.code === "Space") { ev.preventDefault(); talk(); }
  else if (ev.key === "Escape") post("/api/stop");
});
$("form").addEventListener("submit", (ev) => {
  ev.preventDefault();
  unlockSpeech();
  const t = input.value.trim();
  if (t) post("/api/send", { text: t });
  input.value = ""; input.blur(); document.body.classList.remove("typing");
});
$("ap-yes").onclick = () => post("/api/approve", { id: pendingApproval, approved: true });
$("ap-no").onclick = () => post("/api/approve", { id: pendingApproval, approved: false });
$("core").addEventListener("click", talk);
if (REMOTE) {
  document.body.classList.add("remote");
  $("hint").addEventListener("click", openTyping);
}

fetch("/api/status", { headers: { "X-Jarvis-Token": TOKEN } }).then((r) => r.json()).then((s) => {
  $("model").textContent = s.model || "";
  if (REMOTE) $("hint").textContent = "Tap the core to talk · tap here to type";
  else if (s.wake) $("hint").textContent = `“${s.wake}” · Space to talk · / to type · Esc to stop`;
}).catch(() => {});
connect();
window.__jarvis = { handle, core: coreApi };   // used by the automated UI test
