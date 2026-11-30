import { useEffect, useRef } from "react";

const SIZE = 320;
const CENTER = SIZE / 2;
const RADIUS = 147;
const TURN = 2 * Math.PI;
const SWEEP_ARC = 1.1;
const INTRO_MS = 4600;
const LOCK_MS = 960;
const MINT = "128, 249, 220";
const BLUE = "137, 202, 255";
const AMBER = "250, 203, 129";

const NODES = [
  [160, 160, MINT], [62, 126, BLUE], [93, 81, MINT], [148, 58, BLUE],
  [206, 72, MINT], [258, 107, BLUE], [229, 149, AMBER], [267, 196, MINT],
  [221, 239, MINT], [166, 251, BLUE], [102, 227, MINT], [57, 183, BLUE],
  [112, 152, MINT], [185, 119, BLUE], [191, 197, MINT],
];

const ROUTES = [
  [1, 12, -11], [2, 12, 12], [3, 13, -14], [4, 13, 11], [5, 6, 11],
  [6, 13, 8], [7, 6, -12], [7, 14, 16], [8, 14, 13], [9, 14, -9],
  [10, 12, -17], [11, 12, 14], [0, 12, -8], [13, 0, -7], [0, 14, -5],
].map(([from, to, bend]) => {
  const [x0, y0] = NODES[from];
  const [x1, y1, color] = NODES[to];
  const distance = Math.hypot(x1 - x0, y1 - y0);
  return {
    start: [x0, y0],
    end: [x1, y1],
    control: [
      (x0 + x1) / 2 - (y1 - y0) * bend / distance,
      (y0 + y1) / 2 + (x1 - x0) * bend / distance,
    ],
    color,
  };
});

function rgba(color, opacity) {
  return `rgba(${color}, ${opacity})`;
}

function circle(ctx, x, y, radius) {
  ctx.beginPath();
  ctx.arc(x, y, radius, 0, TURN);
}

function makeGrid() {
  const rings = new Path2D();
  for (const radius of [38, 74, 111]) {
    rings.moveTo(CENTER + radius, CENTER);
    rings.arc(CENTER, CENTER, radius, 0, TURN);
  }

  const major = new Path2D();
  const minor = new Path2D();
  for (let tick = 0; tick < 60; tick += 1) {
    const angle = tick * TURN / 60;
    const cardinal = tick % 5 === 0;
    const inner = RADIUS - (cardinal ? 8 : 4);
    const path = cardinal ? major : minor;
    const cos = Math.cos(angle);
    const sin = Math.sin(angle);
    path.moveTo(CENTER + inner * cos, CENTER + inner * sin);
    path.lineTo(CENTER + RADIUS * cos, CENTER + RADIUS * sin);
  }

  const perimeter = new Path2D();
  perimeter.arc(CENTER, CENTER, RADIUS, 0, TURN);
  return { rings, perimeter, major, minor };
}

function drawGrid(ctx, grid) {
  ctx.lineWidth = 0.75;
  ctx.strokeStyle = rgba(BLUE, 0.17);
  ctx.stroke(grid.rings);
  ctx.strokeStyle = rgba(BLUE, 0.32);
  ctx.stroke(grid.perimeter);
  ctx.strokeStyle = rgba(BLUE, 0.43);
  ctx.stroke(grid.major);
  ctx.strokeStyle = rgba(BLUE, 0.2);
  ctx.stroke(grid.minor);

  ctx.strokeStyle = rgba(BLUE, 0.13);
  ctx.setLineDash([2, 4]);
  ctx.beginPath();
  ctx.moveTo(CENTER - RADIUS, CENTER);
  ctx.lineTo(CENTER + RADIUS, CENTER);
  ctx.moveTo(CENTER, CENTER - RADIUS);
  ctx.lineTo(CENTER, CENTER + RADIUS);
  ctx.stroke();
  ctx.setLineDash([]);
}

function drawSweep(ctx, angle, scanning) {
  const trail = ctx.createConicGradient(angle - SWEEP_ARC, CENTER, CENTER);
  trail.addColorStop(0, rgba(MINT, 0));
  trail.addColorStop(SWEEP_ARC / TURN * 0.7, rgba(MINT, 0.08));
  trail.addColorStop(SWEEP_ARC / TURN * 0.995, rgba(MINT, scanning ? 0.33 : 0.21));
  trail.addColorStop(SWEEP_ARC / TURN, rgba(MINT, 0));
  trail.addColorStop(1, rgba(MINT, 0));

  circle(ctx, CENTER, CENTER, RADIUS);
  ctx.fillStyle = trail;
  ctx.fill();

  const endX = CENTER + RADIUS * Math.cos(angle);
  const endY = CENTER + RADIUS * Math.sin(angle);
  const beam = ctx.createLinearGradient(CENTER, CENTER, endX, endY);
  beam.addColorStop(0, rgba(MINT, 0.2));
  beam.addColorStop(0.72, rgba(MINT, 0.78));
  beam.addColorStop(1, "rgba(226, 255, 249, 0.96)");
  ctx.beginPath();
  ctx.moveTo(CENTER, CENTER);
  ctx.lineTo(endX, endY);
  ctx.lineWidth = scanning ? 1.5 : 1;
  ctx.strokeStyle = beam;
  ctx.stroke();
}

function drawRoutes(ctx, elapsed, moving, focus) {
  ROUTES.forEach(({ start, control, end, color }, index) => {
    ctx.beginPath();
    ctx.moveTo(...start);
    ctx.quadraticCurveTo(...control, ...end);
    ctx.strokeStyle = rgba(color, 0.29 - focus * 0.17);
    ctx.lineWidth = 0.8;
    ctx.stroke();

    const phase = (elapsed / (1560 + index % 5 * 230) + index * 0.183) % 1;
    const tail = moving ? 4 : 1;
    for (let step = tail - 1; step >= 0; step -= 1) {
      const progress = phase - step * 0.035;
      if (progress < 0) continue;
      const inverse = 1 - progress;
      const x = inverse ** 2 * start[0] + 2 * inverse * progress * control[0] + progress ** 2 * end[0];
      const y = inverse ** 2 * start[1] + 2 * inverse * progress * control[1] + progress ** 2 * end[1];
      circle(ctx, x, y, 1.65 - step * 0.3);
      ctx.fillStyle = rgba(color, (0.74 - step * 0.17) * Math.sin(Math.PI * progress) * (1 - focus * 0.65));
      ctx.fill();
    }
  });
}

function drawNodes(ctx, angle, moving) {
  NODES.forEach(([x, y, color], index) => {
    const bearing = Math.atan2(y - CENTER, x - CENTER);
    const distanceFromBeam = (angle - bearing + TURN) % TURN;
    const echo = moving && distanceFromBeam < SWEEP_ARC ? 1 - distanceFromBeam / SWEEP_ARC : 0;
    const core = index === 0;
    const amber = color === AMBER;

    circle(ctx, x, y, (core ? 10 : 5.5) + (1 - echo) * 9);
    ctx.lineWidth = 0.8;
    ctx.strokeStyle = rgba(color, core ? 0.22 : echo * 0.52);
    ctx.stroke();
    circle(ctx, x, y, core ? 9 : amber ? 7 : 5);
    ctx.fillStyle = rgba(color, 0.14 + echo * 0.23);
    ctx.fill();
    circle(ctx, x, y, core ? 4 : amber ? 3.2 : 2.35);
    ctx.fillStyle = rgba(color, 0.88);
    ctx.fill();
  });
}

function drawCaptureRelay(ctx, progress, lock, elapsed, moving) {
  const strength = Math.max(progress, lock);
  if (strength === 0) return;

  const width = 31 - progress * 17;
  const outlet = CENTER + 130;
  const head = CENTER + 19;
  ctx.lineWidth = 1.25;
  ctx.strokeStyle = rgba(MINT, 0.6 * strength);
  ctx.beginPath();
  ctx.moveTo(CENTER - width, head);
  ctx.quadraticCurveTo(CENTER - width, CENTER + 67, CENTER, CENTER + 88);
  ctx.quadraticCurveTo(CENTER + width, CENTER + 67, CENTER + width, head);
  ctx.moveTo(CENTER, CENTER + 88);
  ctx.lineTo(CENTER, outlet);
  ctx.stroke();

  for (let index = 0; index < 3; index += 1) {
    const route = moving ? (elapsed / 330 + (index + 1) / 4) % 1 : (index + 1) / 4;
    const y = CENTER + 88 + (outlet - CENTER - 88) * route;
    circle(ctx, CENTER, y, 2.45 - index * 0.32);
    ctx.fillStyle = rgba(MINT, (0.83 - index * 0.17) * strength);
    ctx.fill();
  }

  const gateWidth = 5 + lock * 8;
  circle(ctx, CENTER, outlet, gateWidth);
  ctx.strokeStyle = rgba(MINT, 0.88 * strength);
  ctx.stroke();
  if (lock > 0) {
    circle(ctx, CENTER, CENTER, 14 + (1 - lock) * 32);
    ctx.strokeStyle = rgba(MINT, 0.75 * lock);
    ctx.stroke();
  }
}

export default function NetworkRadar({ scanning = false, captureId }) {
  const canvasRef = useRef(null);
  const radarRef = useRef(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;
    const hero = canvas.closest(".hero-header-card") ?? canvas;

    const grid = makeGrid();
    const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)");
    let frame = null;
    let lastFrame = null;
    let intro = 0;
    let elapsed = 0;
    let angle = -Math.PI / 4;
    let onScreen = false;
    let isScanning = false;
    let scrollDirty = false;
    let handoff = 0;
    let lockUntil = 0;
    let observedCapture;
    let captureReady = false;

    function draw(moving, time = performance.now()) {
      if (!canvas.width || !canvas.height) return;
      ctx.setTransform(canvas.width / SIZE, 0, 0, canvas.height / SIZE, 0, 0);
      ctx.clearRect(0, 0, SIZE, SIZE);
      drawGrid(ctx, grid);
      const beamAngle = angle + (Math.PI / 2 - angle) * handoff;
      const lock = reduceMotion.matches ? 0 : Math.max(0, (lockUntil - time) / LOCK_MS);
      drawSweep(ctx, beamAngle, isScanning);
      drawRoutes(ctx, elapsed, moving, handoff);
      drawNodes(ctx, beamAngle, moving);
      drawCaptureRelay(ctx, handoff, lock, elapsed, moving);
    }

    function canAnimate() {
      return onScreen && !document.hidden && !reduceMotion.matches;
    }

    function isMoving(time) {
      return canAnimate() && (intro < INTRO_MS || isScanning || time < lockUntil);
    }

    function tick(timestamp) {
      frame = null;
      if (!canAnimate()) return;
      if (scrollDirty) {
        scrollDirty = false;
        const bounds = hero.getBoundingClientRect();
        const progress = Math.max(0, Math.min(1, -bounds.top / Math.max(1, bounds.height * 0.74)));
        handoff = progress * progress * (3 - 2 * progress);
      }
      const moving = isMoving(timestamp);
      if (moving) {
        const delta = lastFrame === null ? 0 : Math.min(timestamp - lastFrame, 50);
        lastFrame = timestamp;
        intro = Math.min(INTRO_MS, intro + delta);
        elapsed += delta * (isScanning ? 1.25 : 1);
        angle = (angle + delta * TURN / (isScanning ? 3350 : INTRO_MS)) % TURN;
      } else {
        lastFrame = null;
      }
      draw(moving, timestamp);
      if (moving) frame = window.requestAnimationFrame(tick);
    }

    function scheduleScroll() {
      if (!canAnimate()) return;
      scrollDirty = true;
      if (frame === null) frame = window.requestAnimationFrame(tick);
    }

    function syncMotion() {
      if (reduceMotion.matches) {
        intro = INTRO_MS;
        handoff = 0;
      }
      if (canAnimate()) {
        scheduleScroll();
        return;
      }
      lastFrame = null;
      if (frame !== null) {
        window.cancelAnimationFrame(frame);
        frame = null;
      }
      if (onScreen && !document.hidden) draw(false);
    }

    function resize() {
      const { width, height } = canvas.getBoundingClientRect();
      if (!width || !height) return;
      const density = Math.min(window.devicePixelRatio || 1, 2);
      const pixelWidth = Math.round(width * density);
      const pixelHeight = Math.round(height * density);
      if (canvas.width !== pixelWidth) canvas.width = pixelWidth;
      if (canvas.height !== pixelHeight) canvas.height = pixelHeight;
      if (onScreen) syncMotion();
    }

    const resizeObserver = new ResizeObserver(resize);
    const intersection = new IntersectionObserver(([entry]) => {
      onScreen = entry.isIntersecting;
      syncMotion();
    });
    radarRef.current = (active, id) => {
      if (captureReady && id && id !== observedCapture && canAnimate()) lockUntil = performance.now() + LOCK_MS;
      observedCapture = id;
      captureReady = true;
      isScanning = active;
      syncMotion();
    };

    resizeObserver.observe(canvas);
    intersection.observe(canvas);
    window.addEventListener("resize", resize);
    window.addEventListener("scroll", scheduleScroll, { passive: true });
    document.addEventListener("visibilitychange", syncMotion);
    reduceMotion.addEventListener("change", syncMotion);
    resize();

    return () => {
      radarRef.current = null;
      if (frame !== null) window.cancelAnimationFrame(frame);
      resizeObserver.disconnect();
      intersection.disconnect();
      window.removeEventListener("resize", resize);
      window.removeEventListener("scroll", scheduleScroll);
      document.removeEventListener("visibilitychange", syncMotion);
      reduceMotion.removeEventListener("change", syncMotion);
    };
  }, []);

  useEffect(() => {
    radarRef.current?.(scanning, captureId);
  }, [scanning, captureId]);

  return <canvas ref={canvasRef} className="radar-canvas" aria-hidden="true" />;
}
