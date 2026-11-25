import { useEffect, useRef } from "react";

const WIDTH = 720;
const HEIGHT = 520;
const MINT = "#78ffcf";
const BLUE = "#90bfff";
const AMBER = "#ffc479";
const COLORS = [MINT, BLUE, AMBER];
const PARTICLES_PER_LANE = 20;
const PARTICLES = Array.from({ length: COLORS.length * PARTICLES_PER_LANE }, (_, index) => {
  const lane = index % COLORS.length;
  const sample = Math.floor(index / COLORS.length);
  const angle = index * 2.39996;
  const height = 1 - 2 * (index + 0.5) / (COLORS.length * PARTICLES_PER_LANE);

  return { lane, sample, angle, height, radius: Math.sqrt(1 - height ** 2) };
});

function mix(start, end, weight) {
  return start + (end - start) * weight;
}

function ease(value, from, to) {
  const t = Math.max(0, Math.min(1, (value - from) / (to - from)));
  return t * t * (3 - 2 * t);
}

function stroke(ctx, color, opacity, width = 1) {
  ctx.globalAlpha = opacity;
  ctx.strokeStyle = color;
  ctx.lineWidth = width;
  ctx.stroke();
}

function circle(ctx, x, y, radius) {
  ctx.beginPath();
  ctx.arc(x, y, radius, 0, 2 * Math.PI);
}

function dot(ctx, x, y, color, radius, opacity) {
  circle(ctx, x, y, radius);
  ctx.globalAlpha = opacity;
  ctx.fillStyle = color;
  ctx.fill();
}

function drawGrid(ctx, progress) {
  const horizon = mix(274, 351, progress);
  const vanishing = mix(280, 540, progress);
  ctx.beginPath();
  for (let x = -640; x <= WIDTH + 640; x += 72) {
    ctx.moveTo(vanishing, horizon);
    ctx.lineTo(x, HEIGHT);
  }
  for (const t of [0.07, 0.13, 0.22, 0.36, 0.54, 0.75, 1]) {
    const y = mix(horizon, HEIGHT, t);
    ctx.moveTo(0, y);
    ctx.lineTo(WIDTH, y);
  }
  stroke(ctx, BLUE, 0.12);
}

function drawCapture(ctx, progress, opacity) {
  if (opacity <= 0) return;
  const pulse = ease(progress, 0, 0.43);
  const centerX = 356 + pulse * 52;

  for (const [radius, rotation] of [[160, -0.33], [189, 0.36], [219, -0.49]]) {
    ctx.beginPath();
    ctx.ellipse(centerX, 250, radius, 22 + radius * 0.31, rotation + pulse * 0.48, 0, Math.PI * 2);
    stroke(ctx, BLUE, 0.34 * opacity);
    const position = pulse * 2.6 + radius * 0.12;
    const x = Math.cos(position) * radius;
    const y = Math.sin(position) * (22 + radius * 0.31);
    const adjusted = rotation + pulse * 0.48;
    dot(ctx, centerX + x * Math.cos(adjusted) - y * Math.sin(adjusted),
      250 + x * Math.sin(adjusted) + y * Math.cos(adjusted), MINT, 3.3, opacity);
  }

  circle(ctx, centerX, 250, 102 + pulse * 28);
  ctx.setLineDash([2, 8]);
  stroke(ctx, MINT, opacity * 0.38);
  ctx.setLineDash([]);
  dot(ctx, centerX, 250, MINT, 15, opacity * 0.13);
  dot(ctx, centerX, 250, MINT, 4.2, opacity);
}

function routeY(position, lane) {
  const laneOffset = Math.sin(Math.PI * ease(position, 0, 1)) ** 0.65;
  return 250 + (lane - 1) * 109 * laneOffset;
}

function drawDetector(ctx, progress, opacity) {
  if (opacity <= 0) return;

  COLORS.forEach((color, lane) => {
    const y = routeY(0.5, lane);
    ctx.beginPath();
    for (let step = 0; step <= 42; step += 1) {
      const t = step / 42;
      ctx.lineTo(mix(48, 670, t), routeY(t, lane));
    }
    stroke(ctx, color, opacity * 0.12, 9);
    stroke(ctx, color, opacity * 0.72, 1.4);

    const trace = (progress * 3 + lane * 0.25) % 1;
    for (let index = 0; index < 5; index += 1) {
      const t = Math.max(0, trace - index * 0.022);
      dot(ctx, mix(48, 670, t), routeY(t, lane), color, 3.8 - index * 0.5, opacity * (1 - index * 0.17));
    }

    ctx.fillStyle = "#091b29";
    ctx.globalAlpha = opacity;
    ctx.fillRect(323, y - 27, 74, 54);
    ctx.strokeStyle = color;
    ctx.lineWidth = 1;
    ctx.strokeRect(323, y - 27, 74, 54);
    ctx.strokeRect(330, y - 20, 60, 40);
    ctx.beginPath();
    ctx.moveTo(345, y);
    ctx.lineTo(355, y - 9);
    ctx.lineTo(364, y + 7);
    ctx.lineTo(376, y - 6);
    stroke(ctx, color, opacity, 1.8);
  });
}

function drawEvidence(ctx, progress, opacity) {
  if (opacity <= 0) return;
  for (let row = 0; row < COLORS.length; row += 1) {
    const color = COLORS[row];
    const delay = ease(progress, 0.55 + row * 0.065, 0.79 + row * 0.055);
    const x = mix(211, 123, delay);
    const y = 122 + row * 78;
    ctx.globalAlpha = delay * opacity;
    ctx.fillStyle = "#0a2030";
    ctx.fillRect(x, y, 469, 56);
    ctx.strokeStyle = color;
    ctx.lineWidth = 1;
    ctx.strokeRect(x, y, 469, 56);
    ctx.fillStyle = color;
    ctx.fillRect(x, y, 3, 56);

    circle(ctx, x + 38, y + 28, 14);
    stroke(ctx, color, delay * opacity * 0.55);
    dot(ctx, x + 38, y + 28, color, 4, delay * opacity);

    ctx.fillStyle = color;
    for (let bar = 0; bar < 19; bar += 1) {
      const height = 5 + ((bar * 5 + row * 8) % 13);
      ctx.globalAlpha = delay * opacity * (0.27 + bar / 44);
      ctx.fillRect(x + 76 + bar * 11, y + 28 - height / 2, 4, height);
    }
    ctx.strokeStyle = color;
    ctx.globalAlpha = delay * opacity * 0.6;
    ctx.strokeRect(x + 341, y + 16, 95, 24);
    ctx.fillStyle = color;
    ctx.fillRect(x + 350, y + 26, 58 - row * 13, 3);
  }
}

function drawPackets(ctx, progress, flows, evidence) {
  const rotation = 0.34 + progress * 4.5;

  for (const { lane, sample, angle, height, radius } of PARTICLES) {
    const depth = Math.sin(angle + rotation) * radius;
    const orbitX = 356 + Math.cos(angle + rotation) * radius * 206;
    const orbitY = 249 + height * 142 + depth * 28;
    const t = (sample / PARTICLES_PER_LANE + progress * 0.33 + lane * 0.07) % 1;
    const pipeX = mix(48, 670, t);
    const pipeY = routeY(t, lane);
    const rowX = 196 + t * 257;
    const rowY = 150 + lane * 78;
    const x = mix(mix(orbitX, pipeX, flows), rowX, evidence);
    const y = mix(mix(orbitY, pipeY, flows), rowY, evidence);
    const size = mix(1.5, 3.8, (depth + 1) / 2);
    const opacity = mix(0.36, 0.98, (depth + 1) / 2) * (1 - evidence * 0.65);
    const color = COLORS[lane];

    if (sample % 4 === 0) dot(ctx, x, y, color, size * 3.1, opacity * 0.16);
    dot(ctx, x, y, color, size, opacity);
  }
}

function drawScene(ctx, progress) {
  const flows = ease(progress, 0.02, 0.49);
  const evidence = ease(progress, 0.53, 0.99);
  drawGrid(ctx, progress);
  drawCapture(ctx, progress, 1 - flows);
  drawDetector(ctx, progress, flows * (1 - evidence));
  drawEvidence(ctx, progress, evidence);
  drawPackets(ctx, progress, flows, evidence);
  ctx.globalAlpha = 1;
}

export default function PipelineCanvas({ drawRef }) {
  const element = useRef(null);

  useEffect(() => {
    const canvas = element.current;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;
    let progress = 0;

    function draw(next = progress) {
      progress = next;
      const { width, height } = canvas;
      const scale = Math.min(width / WIDTH, height / HEIGHT);
      ctx.resetTransform();
      ctx.clearRect(0, 0, width, height);
      ctx.setTransform(scale, 0, 0, scale, (width - WIDTH * scale) / 2, (height - HEIGHT * scale) / 2);
      drawScene(ctx, progress);
    }

    function resize() {
      const density = Math.min(window.devicePixelRatio || 1, 2);
      const width = Math.max(1, Math.round(canvas.clientWidth * density));
      const height = Math.max(1, Math.round(canvas.clientHeight * density));
      if (canvas.width !== width) canvas.width = width;
      if (canvas.height !== height) canvas.height = height;
      draw();
    }

    const observer = new ResizeObserver(resize);
    drawRef.current = draw;
    observer.observe(canvas);
    resize();
    return () => {
      observer.disconnect();
      drawRef.current = null;
    };
  }, [drawRef]);

  return <canvas className="pipeline-canvas" ref={element} />;
}
