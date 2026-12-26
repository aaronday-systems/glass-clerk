const canvas = document.getElementById("proof-canvas");
const ctx = canvas.getContext("2d");
const title = document.getElementById("caption-title");
const copy = document.getElementById("caption-copy");
const facts = document.getElementById("facts");

let step = "result";
let started = performance.now();

const colors = {
  ink: "#171b1d",
  muted: "#66706e",
  paper: "#fffaf0",
  result: "#1f7374",
  evidence: "#c27634",
  authority: "#81527d",
  refusal: "#a33f39",
  packet: "#2f5f8e",
  request: "#405e9f",
};

const story = {
  result: {
    title: "The result is not enough.",
    copy:
      "The agent made an output. By itself, that output does not explain what caused it, what it proves, who accepted it, or where it must stop.",
    facts: [
      ["Made", "machine result"],
      ["Missing", "custody context"],
      ["Next", "wrap before handoff"],
    ],
  },
  evidence: {
    title: "Evidence clamps the claim.",
    copy:
      "Evidence binds the request, action, and result. It says what this exact result can support, and it keeps unsupported claims out of the handoff.",
    facts: [
      ["Binds", "request + action + result"],
      ["Supports", "limited claim"],
      ["Rejects", "unsupported claim"],
    ],
  },
  authority: {
    title: "Authority clamps the handoff.",
    copy:
      "Authority only counts when the right reviewer accepts the exact subject for the declared purpose. That approval travels with the result.",
    facts: [
      ["Who", "allowed reviewer"],
      ["Subject", "exact result"],
      ["Purpose", "handoff acceptance"],
    ],
  },
  refusal: {
    title: "Refusal is part of custody.",
    copy:
      "A bad request stops before work. Bad evidence or missing authority stops before handoff. Those stop states are recorded instead of hidden.",
    facts: [
      ["Before work", "request refused"],
      ["After work", "evidence refused"],
      ["Before handoff", "authority refused"],
    ],
  },
  packet: {
    title: "The packet carries it forward.",
    copy:
      "The packet is the handoff object: result plus request, evidence, claim limits, authority, decision, and any refusal state.",
    facts: [
      ["Contains", "result + request"],
      ["Carries", "evidence + authority"],
      ["Decision", "pass or refuse"],
    ],
  },
};

function resize() {
  const box = canvas.getBoundingClientRect();
  const dpr = Math.max(1, Math.min(2, window.devicePixelRatio || 1));
  canvas.width = Math.floor(box.width * dpr);
  canvas.height = Math.floor(box.height * dpr);
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
}

function geom() {
  const w = canvas.clientWidth;
  const h = canvas.clientHeight;
  const base = Math.min(w, h);
  const mobile = w < 720;
  return {
    w,
    h,
    base,
    mobile,
    cx: w * 0.5,
    cy: h * (mobile ? 0.5 : 0.52),
    r0: base * (mobile ? 0.14 : 0.13),
    rClamp: base * (mobile ? 0.26 : 0.245),
    rPacket: base * (mobile ? 0.38 : 0.36),
  };
}

function draw() {
  resize();
  const g = geom();
  const t = (performance.now() - started) / 1000;
  ctx.clearRect(0, 0, g.w, g.h);
  drawField(g);
  drawCustody(g, t);
  requestAnimationFrame(draw);
}

function drawField(g) {
  ctx.save();
  ctx.fillStyle = "rgba(255, 250, 240, 0.18)";
  ctx.fillRect(0, 0, g.w, g.h);

  ctx.strokeStyle = "rgba(23, 27, 29, 0.055)";
  ctx.lineWidth = 1;
  for (let r = g.r0 + 44; r <= g.rPacket + 70; r += 58) {
    ctx.beginPath();
    ctx.arc(g.cx, g.cy, r, 0, Math.PI * 2);
    ctx.stroke();
  }
  ctx.restore();
}

function drawCustody(g, t) {
  const pulse = (Math.sin(t * 2.6) + 1) / 2;
  const active = activeSpec(pulse);

  drawRequestPath(g, active.request);
  drawEvidenceClamp(g, active.evidence, pulse);
  drawAuthorityClamp(g, active.authority, pulse);
  drawPacketBoundary(g, active.packet, pulse);
  drawRefusalCuts(g, active.refusal, pulse);

  node(g.cx, g.cy, g.r0, colors.result, "Result", step === "result");
  outerNode(g, Math.PI, colors.request, "Request", step === "result");
  outerNode(g, -Math.PI / 2, colors.evidence, "Evidence", step === "evidence");
  outerNode(g, Math.PI / 2, colors.authority, "Authority", step === "authority");
  outerNode(g, 0, colors.packet, "Packet", step === "packet");
}

function activeSpec(pulse) {
  return {
    request: step === "result" ? 0.9 : step === "packet" ? 0.58 : 0.28,
    evidence: step === "evidence" ? 0.96 : step === "packet" ? 0.5 : 0.24,
    authority: step === "authority" ? 0.96 : step === "packet" ? 0.5 : 0.22,
    packet: step === "packet" ? 0.96 : step === "result" ? 0.46 : 0.3,
    refusal: step === "refusal" ? 0.72 + pulse * 0.24 : 0,
  };
}

function drawRequestPath(g, opacity) {
  const left = polar(g, g.rPacket, Math.PI);
  const center = polar(g, g.r0, Math.PI);
  const right = polar(g, g.r0, 0);
  const packet = polar(g, g.rPacket, 0);

  ctx.save();
  ctx.strokeStyle = alpha(colors.request, opacity);
  ctx.lineWidth = 8;
  ctx.lineCap = "round";
  path(left, center);
  ctx.strokeStyle = alpha(colors.packet, opacity * 0.88);
  path(right, packet);
  ctx.restore();
}

function drawEvidenceClamp(g, opacity, pulse) {
  const top = polar(g, g.rPacket, -Math.PI / 2);
  const result = polar(g, g.r0, -Math.PI / 2);
  drawArc(g, g.rClamp, colors.evidence, opacity, 13, -Math.PI * 0.92, -Math.PI * 0.08);
  drawBridge(top, result, colors.evidence, opacity * 0.54, step === "evidence" ? 9 : 5);
  if (step === "evidence") drawClampEnds(g, g.rClamp, -Math.PI * 0.92, -Math.PI * 0.08, colors.evidence, pulse);
}

function drawAuthorityClamp(g, opacity, pulse) {
  const bottom = polar(g, g.rPacket, Math.PI / 2);
  const result = polar(g, g.r0, Math.PI / 2);
  drawArc(g, g.rClamp * 0.9, colors.authority, opacity, 13, Math.PI * 0.08, Math.PI * 0.92);
  drawBridge(bottom, result, colors.authority, opacity * 0.56, step === "authority" ? 9 : 5);
  if (step === "authority") drawClampEnds(g, g.rClamp * 0.9, Math.PI * 0.08, Math.PI * 0.92, colors.authority, pulse);
}

function drawPacketBoundary(g, opacity, pulse) {
  ctx.save();
  ctx.strokeStyle = alpha(colors.packet, opacity);
  ctx.lineWidth = step === "packet" ? 17 : 11;
  ctx.lineCap = "round";
  ctx.beginPath();
  ctx.arc(g.cx, g.cy, g.rPacket, -Math.PI * 0.86, -Math.PI * 0.14);
  ctx.stroke();
  ctx.beginPath();
  ctx.arc(g.cx, g.cy, g.rPacket, Math.PI * 0.14, Math.PI * 0.86);
  ctx.stroke();

  if (step === "packet") {
    ctx.strokeStyle = alpha(colors.packet, 0.22 + pulse * 0.18);
    ctx.lineWidth = 2;
    ctx.setLineDash([10, 12]);
    ctx.beginPath();
    ctx.arc(g.cx, g.cy, g.rPacket + 18, -Math.PI * 0.86, Math.PI * 0.86);
    ctx.stroke();
  }
  ctx.restore();
}

function drawRefusalCuts(g, opacity, pulse) {
  const active = step === "refusal";
  if (!active || opacity <= 0) return;

  const cuts = [
    { angle: Math.PI, radius: (g.r0 + g.rPacket) * 0.5 },
    { angle: -Math.PI * 0.28, radius: g.rClamp },
    { angle: Math.PI * 0.28, radius: g.rClamp * 0.9 },
  ];

  ctx.save();
  cuts.forEach((cut) => {
    const p = polar(g, cut.radius, cut.angle);
    const size = active ? 24 + pulse * 4 : 14;
    ctx.strokeStyle = alpha(colors.refusal, opacity);
    ctx.lineWidth = active ? 7 : 4;
    ctx.lineCap = "round";
    ctx.beginPath();
    ctx.moveTo(p.x - size, p.y - size);
    ctx.lineTo(p.x + size, p.y + size);
    ctx.stroke();
    ctx.beginPath();
    ctx.moveTo(p.x + size, p.y - size);
    ctx.lineTo(p.x - size, p.y + size);
    ctx.stroke();

    if (active) {
      const labelPoint = polar(g, cut.radius + (g.mobile ? 44 : 54), cut.angle);
      node(labelPoint.x, labelPoint.y, g.mobile ? 30 : 34, colors.refusal, "Stop", true);
    }
  });
  ctx.restore();
}

function drawClampEnds(g, radius, start, end, color, pulse) {
  ctx.save();
  ctx.fillStyle = color;
  [start, end].forEach((angle) => {
    const p = polar(g, radius, angle);
    ctx.beginPath();
    ctx.arc(p.x, p.y, 7 + pulse * 3, 0, Math.PI * 2);
    ctx.fill();
  });
  ctx.restore();
}

function drawArc(g, radius, color, opacity, width, start, end) {
  ctx.save();
  ctx.strokeStyle = alpha(color, opacity);
  ctx.lineWidth = width;
  ctx.lineCap = "round";
  ctx.beginPath();
  ctx.arc(g.cx, g.cy, radius, start, end);
  ctx.stroke();
  ctx.restore();
}

function drawBridge(a, b, color, opacity, width) {
  ctx.save();
  ctx.strokeStyle = alpha(color, opacity);
  ctx.lineWidth = width;
  ctx.lineCap = "round";
  path(a, b);
  ctx.restore();
}

function outerNode(g, angle, color, text, active) {
  const p = polar(g, g.rPacket, angle);
  node(p.x, p.y, g.mobile ? 35 : 42, color, text, active);
}

function node(x, y, r, color, text, active) {
  ctx.save();
  ctx.shadowColor = alpha(color, active ? 0.34 : 0.11);
  ctx.shadowBlur = active ? 30 : 12;
  ctx.fillStyle = color;
  ctx.beginPath();
  ctx.arc(x, y, r + (active ? 4 : 0), 0, Math.PI * 2);
  ctx.fill();
  ctx.shadowBlur = 0;
  ctx.strokeStyle = "rgba(255, 250, 240, 0.94)";
  ctx.lineWidth = active ? 5 : 3;
  ctx.stroke();
  ctx.fillStyle = colors.paper;
  ctx.font = `${active ? 900 : 850} ${Math.max(12, r * 0.33)}px Inter, system-ui`;
  ctx.textAlign = "center";
  ctx.textBaseline = "middle";
  ctx.fillText(text, x, y);
  ctx.restore();
}

function path(a, b) {
  ctx.beginPath();
  ctx.moveTo(a.x, a.y);
  ctx.lineTo(b.x, b.y);
  ctx.stroke();
}

function polar(g, r, angle) {
  return { x: g.cx + Math.cos(angle) * r, y: g.cy + Math.sin(angle) * r };
}

function alpha(hex, opacity) {
  const v = hex.replace("#", "");
  const r = parseInt(v.slice(0, 2), 16);
  const g = parseInt(v.slice(2, 4), 16);
  const b = parseInt(v.slice(4, 6), 16);
  return `rgba(${r}, ${g}, ${b}, ${opacity})`;
}

function setStep(next) {
  step = next;
  const s = story[step];
  title.textContent = s.title;
  copy.textContent = s.copy;
  facts.innerHTML = "";
  s.facts.forEach(([k, v]) => {
    const row = document.createElement("div");
    row.className = "fact";
    const key = document.createElement("b");
    key.textContent = k;
    const value = document.createElement("span");
    value.textContent = v;
    row.append(key, value);
    facts.appendChild(row);
  });
  document.querySelectorAll(".step").forEach((button) => {
    button.classList.toggle("active", button.dataset.step === step);
  });
}

document.querySelectorAll(".step").forEach((button) => {
  button.addEventListener("click", () => setStep(button.dataset.step || "result"));
});

window.addEventListener("resize", resize);
setStep("result");
draw();
