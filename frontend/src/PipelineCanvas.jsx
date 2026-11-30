import { useEffect, useRef } from "react";
import { REPLAY_WINDOWS } from "./pipeline-example.mjs";

const WIDTH = 720;
const HEIGHT = 440;
const INK = "#e7f4ff";
const MUTED = "#a7bdcb";
const MINT = "#78f5cb";
const BLUE = "#92c6ff";
const AMBER = "#ffd194";
const PINK = "#ffb2a5";
const VIOLET = "#c5b4ff";
const COLORS = [MINT, BLUE, AMBER];
const LINE = "#375267";
const PANEL = "#101f2c";

const LANES = [
  { label: "Known class", model: "Random Forest", color: MINT },
  { label: "Outlier score", model: "Isolation Forest", color: BLUE },
  { label: "Attack score", model: "Binary classifier", color: AMBER },
];

const FLOWS = [
  { id: "F-01", detail: "No flags", color: MUTED },
  { id: "F-02", detail: "Known class", color: MINT },
  { id: "F-03", detail: "Outlier", color: BLUE },
];

function ease(value) {
  return value * value * (3 - 2 * value);
}

function line(ctx, coordinates, color = LINE, width = 1) {
  ctx.beginPath();
  coordinates.forEach(([x, y], index) => {
    if (index === 0) ctx.moveTo(x, y);
    else ctx.lineTo(x, y);
  });
  ctx.strokeStyle = color;
  ctx.lineWidth = width;
  ctx.stroke();
}

function curve(ctx, [x, y], [targetX, targetY], color = LINE, width = 1.5) {
  const center = (x + targetX) / 2;
  ctx.beginPath();
  ctx.moveTo(x, y);
  ctx.bezierCurveTo(center, y, center, targetY, targetX, targetY);
  ctx.strokeStyle = color;
  ctx.lineWidth = width;
  ctx.stroke();
}

function box(ctx, x, y, width, height, border = LINE, fill = PANEL) {
  ctx.beginPath();
  ctx.roundRect(x, y, width, height, 12);
  ctx.fillStyle = fill;
  ctx.fill();
  ctx.strokeStyle = border;
  ctx.lineWidth = 1;
  ctx.stroke();
}

function dot(ctx, x, y, color, radius = 4) {
  ctx.beginPath();
  ctx.arc(x, y, radius, 0, Math.PI * 2);
  ctx.fillStyle = color;
  ctx.fill();
}

function text(ctx, value, x, y, { color = INK, size = 18, mono = false, align = "left" } = {}) {
  ctx.font = `600 ${size}px ${mono ? "ui-monospace, monospace" : "system-ui, sans-serif"}`;
  ctx.textAlign = align;
  ctx.textBaseline = "middle";
  ctx.fillStyle = color;
  ctx.fillText(value, x, y);
}

function drawGrid(ctx, position) {
  ctx.save();
  ctx.globalAlpha = 0.22;
  const offset = position * 7;
  ctx.beginPath();
  for (let x = 28 + offset; x < WIDTH; x += 34) {
    ctx.moveTo(x, 14);
    ctx.lineTo(x, HEIGHT - 14);
  }
  for (let y = 14 + offset; y < HEIGHT; y += 34) {
    ctx.moveTo(28, y);
    ctx.lineTo(WIDTH - 28, y);
  }
  ctx.strokeStyle = LINE;
  ctx.stroke();
  ctx.restore();
}

function drawCapture(ctx, progress) {
  const centerX = 185;
  const centerY = 210;
  const radius = 103;
  ctx.beginPath();
  ctx.arc(centerX, centerY, radius, 0, Math.PI * 2);
  ctx.strokeStyle = LINE;
  ctx.stroke();
  ctx.beginPath();
  ctx.arc(centerX, centerY, radius - 35, 0, Math.PI * 2);
  ctx.setLineDash([4, 7]);
  ctx.stroke();
  ctx.setLineDash([]);

  text(ctx, "PACKETS", centerX, centerY, { color: MINT, mono: true, size: 20, align: "center" });

  for (let index = 0; index < 17; index += 1) {
    const angle = index * Math.PI * 2 / 17 + progress * 1.8;
    const orbit = index % 2 === 0 ? radius : radius - 35;
    dot(ctx, centerX + Math.cos(angle) * orbit, centerY + Math.sin(angle) * orbit,
      COLORS[index % COLORS.length], index % 3 === 0 ? 5 : 3);
  }

  FLOWS.forEach(({ id, color }, index) => {
    const y = 108 + index * 101;
    curve(ctx, [291, centerY], [419, y + 33], color, 1.2);
    box(ctx, 420, y, 220, 66, LINE);
    dot(ctx, 446, y + 33, color, 5);
    text(ctx, id, 464, y + 33, { color, mono: true });
    const heights = [12, 22, 17, 24, 15, 28, 19];
    heights.forEach((height, bar) => {
      const resized = height * (0.86 + 0.2 * Math.sin(bar + index + progress * 7));
      line(ctx, [[531 + bar * 12, y + 33 - resized / 2], [531 + bar * 12, y + 33 + resized / 2]], color, 2);
    });
  });
}

function drawDetection(ctx, progress) {
  LANES.forEach(({ label, model, color }, index) => {
    const y = 99 + index * 114;
    curve(ctx, [95, 213], [215, y], color);
    line(ctx, [[464, y], [513, y]], color, 1.5);
    box(ctx, 215, y - 33, 249, 66, color);
    box(ctx, 513, y - 23, 142, 46);
    dot(ctx, 240, y, color, 5);
    text(ctx, model, 258, y, { size: 21 });
    text(ctx, label, 584, y, { color, size: 16, align: "center" });
    const trace = (progress * 4 + index * 0.27) % 1;
    dot(ctx, 465 + trace * 48, y, color, 3);
  });
  dot(ctx, 88, 213, MINT, 7);
  text(ctx, "FLOW", 88, 244, { color: MUTED, size: 15, mono: true, align: "center" });
}

function drawEvidence(ctx, progress) {
  box(ctx, 68, 54, 584, 324);
  text(ctx, "FLOW ID", 98, 87, { color: MUTED, mono: true, size: 15 });
  text(ctx, "CAPTURE TIME", 262, 87, { color: MUTED, mono: true, size: 15 });
  text(ctx, "DETECTOR SIGNAL", 445, 87, { color: MUTED, mono: true, size: 15 });
  line(ctx, [[88, 109], [632, 109]]);

  FLOWS.forEach(({ id, detail, color }, index) => {
    const y = 150 + index * 79;
    const drift = (1 - ease(progress % 1)) * index * 3;
    if (index === 1) box(ctx, 83, y - 31, 554, 64, "#68ebcb81", "#132f35");
    text(ctx, id, 98, y + drift, { color, mono: true });
    text(ctx, `14:03:${["01", "17", "22"][index]}`, 262, y + drift, { color: INK, mono: true, size: 17 });
    dot(ctx, 450, y + drift, color);
    text(ctx, detail, 466, y + drift, { color, size: 17 });
    if (index !== 0 && index !== 1) line(ctx, [[89, y - 40], [631, y - 40]]);
  });
}

function drawIncident(ctx, progress) {
  const left = 78;
  const center = 360;
  const right = 506;
  const rows = [134, 283];
  rows.forEach((y, index) => {
    const flow = FLOWS[index + 1];
    curve(ctx, [207, y], [308, 208], flow.color, 2);
    box(ctx, left, y - 33, 128, 66, flow.color);
    text(ctx, flow.id, left + 20, y - 10, { color: flow.color, mono: true });
    text(ctx, flow.detail, left + 20, y + 12, { color: MUTED, size: 15 });
  });
  curve(ctx, [412, 208], [right, 208], PINK, 2);

  ctx.save();
  ctx.strokeStyle = "#ffb2a556";
  ctx.beginPath();
  ctx.arc(center, 208, 58 + Math.sin(progress * Math.PI) * 7, 0, Math.PI * 2);
  ctx.stroke();
  ctx.restore();

  box(ctx, 306, 167, 108, 82, PINK, "#35242c");
  text(ctx, "EVENT", center, 198, { color: PINK, size: 18, mono: true, align: "center" });
  text(ctx, "14:03 UTC", center, 225, { size: 13, mono: true, align: "center" });
  box(ctx, right, 164, 143, 88, PINK);
  text(ctx, "INCIDENT", right + 72, 196, { color: PINK, size: 17, mono: true, align: "center" });
  text(ctx, "Review queue", right + 72, 224, { color: MUTED, size: 15, align: "center" });
}

function drawReplay(ctx, progress, replayWindow) {
  const selected = REPLAY_WINDOWS[replayWindow];
  const segment = 139;
  const left = 83;
  const baseline = 268;
  box(ctx, 63, 58, 594, 336);
  text(ctx, "RECORDED MINUTES", left + 15, 93, { mono: true, color: MUTED, size: 16 });
  line(ctx, [[left, baseline], [left + segment * REPLAY_WINDOWS.length, baseline]]);

  REPLAY_WINDOWS.forEach(({ minute, flows, signals }, index) => {
    const x = left + segment * index + 13;
    const isSelected = index === replayWindow;
    const barHeight = flows * 19;
    if (isSelected) box(ctx, x - 5, 118, segment - 15, 207, VIOLET, "#1f2540");
    ctx.fillStyle = isSelected ? VIOLET : "#6573a0";
    ctx.fillRect(x + 42, baseline - barHeight, 34, barHeight);
    for (let marker = 0; marker < signals; marker += 1) {
      dot(ctx, x + 51 + marker * 14, baseline - barHeight - 15, AMBER, isSelected ? 4.8 : 3.8);
    }
    text(ctx, minute, x + 59, 294, { color: isSelected ? VIOLET : MUTED, size: 16, mono: true, align: "center" });
  });

  const cursorX = left + segment * replayWindow + 72;
  line(ctx, [[cursorX - 14, 134], [cursorX + 14, 134]], VIOLET, 1.4 + Math.sin(progress * Math.PI) * 0.6);
  const plural = (value, noun) => `${value} ${noun}${value === 1 ? "" : "s"}`;
  text(ctx, [plural(selected.flows, "flow"), plural(selected.signals, "signal"), plural(selected.incidents, "incident")].join("  ·  "),
    WIDTH / 2, 358, { color: INK, size: 19, align: "center" });
}

const SCENES = [drawCapture, drawDetection, drawEvidence, drawIncident, drawReplay];

function drawScene(ctx, progress, replayWindow) {
  const position = progress * (SCENES.length - 1);
  const current = Math.floor(position);
  const next = Math.min(current + 1, SCENES.length - 1);
  const blend = ease(position - current);
  drawGrid(ctx, position);
  ctx.save();
  ctx.globalAlpha = 1 - blend;
  SCENES[current](ctx, progress * 2 + 0.15, replayWindow);
  if (blend > 0) {
    ctx.globalAlpha = blend;
    SCENES[next](ctx, progress * 2 + 0.15, replayWindow);
  }
  ctx.restore();
}

export default function PipelineCanvas({ drawRef }) {
  const element = useRef(null);

  useEffect(() => {
    const canvas = element.current;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;
    let progress = 0;
    let replayWindow = 1;

    function draw(next = progress, selection = replayWindow) {
      progress = next;
      replayWindow = selection;
      const { width, height } = canvas;
      const scale = Math.min(width / WIDTH, height / HEIGHT);
      ctx.setTransform(1, 0, 0, 1, 0, 0);
      ctx.clearRect(0, 0, width, height);
      ctx.setTransform(scale, 0, 0, scale, (width - WIDTH * scale) / 2, (height - HEIGHT * scale) / 2);
      drawScene(ctx, progress, replayWindow);
    }

    function resize() {
      const density = Math.min(window.devicePixelRatio || 1, 2);
      const width = Math.max(1, Math.round(canvas.clientWidth * density));
      const height = Math.max(1, Math.round(canvas.clientHeight * density));
      if (canvas.width === width && canvas.height === height) return;
      canvas.width = width;
      canvas.height = height;
      draw();
    }

    const observer = typeof ResizeObserver === "undefined" ? null : new ResizeObserver(resize);
    drawRef.current = draw;
    observer?.observe(canvas);
    if (!observer) window.addEventListener("resize", resize);
    resize();
    draw();
    return () => {
      observer?.disconnect();
      if (!observer) window.removeEventListener("resize", resize);
      drawRef.current = null;
    };
  }, [drawRef]);

  return <canvas className="pipeline-canvas" ref={element} />;
}
