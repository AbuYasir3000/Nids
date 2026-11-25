import { useEffect, useRef } from "react";
import "./SignalCursor.css";

const CURSOR_MEDIA = "(any-hover: hover) and (any-pointer: fine) and (prefers-reduced-motion: no-preference) and (forced-colors: none)";
const NATIVE_TARGETS = 'dialog[open], iframe, select, textarea, [contenteditable]:not([contenteditable="false"]), [data-cursor="native"], :disabled, [aria-disabled="true"]';
const ACTION_TARGETS = 'a[href], button, label, summary, input[type="file"], [role="button"], [role="link"]';
const READING_TARGETS = "p, h1, h2, h3, h4, h5, h6, code, pre, td, th, dt, dd";
const LABELS = { scan: "Analyze", scroll: "Follow", inspect: "Inspect" };

function cursorMode(target) {
  if (!(target instanceof Element)) return null;
  if (target.closest(NATIVE_TARGETS)) return null;
  if (target.closest('input:not([type="file"]):not([type="button"]):not([type="submit"])')) return null;

  const mode = target.closest("[data-cursor]")?.dataset.cursor;
  if (Object.hasOwn(LABELS, mode)) return mode;
  if (target.closest(ACTION_TARGETS)) return "action";
  if (target.closest(READING_TARGETS)) return null;
  if (Array.from(target.childNodes).some((node) => node.nodeType === Node.TEXT_NODE && node.textContent.trim())) return null;
  return "rest";
}

export default function SignalCursor() {
  const cursor = useRef(null);
  const center = useRef(null);
  const follower = useRef(null);
  const label = useRef(null);

  useEffect(() => {
    const media = window.matchMedia(CURSOR_MEDIA);
    const root = document.documentElement;
    const overlay = cursor.current;
    const dot = center.current;
    const ring = follower.current;
    const caption = label.current;
    let mode = null;
    let pointerX = 0;
    let pointerY = 0;
    let followerX = 0;
    let followerY = 0;
    let frame = 0;
    let previousFrame = 0;
    let checkTarget = false;

    function position(element, x, y) {
      element.style.transform = `translate3d(${x}px, ${y}px, 0)`;
    }

    function update(time) {
      frame = 0;
      if (!mode) return;

      if (checkTarget) {
        checkTarget = false;
        const target = document.elementFromPoint(pointerX, pointerY);
        const next = cursorMode(target);
        if (!next) {
          hide();
          return;
        }
        setMode(next, target);
      }

      const elapsed = previousFrame ? Math.min(time - previousFrame, 40) : 16;
      const blend = 1 - Math.exp(-elapsed / 34);
      previousFrame = time;
      followerX += (pointerX - followerX) * blend;
      followerY += (pointerY - followerY) * blend;
      const settled = Math.hypot(pointerX - followerX, pointerY - followerY) < 0.35;
      position(dot, pointerX, pointerY);
      position(ring, settled ? pointerX : followerX, settled ? pointerY : followerY);

      if (settled) {
        followerX = pointerX;
        followerY = pointerY;
        previousFrame = 0;
      } else {
        frame = window.requestAnimationFrame(update);
      }
    }

    function hide() {
      mode = null;
      checkTarget = false;
      previousFrame = 0;
      if (frame) window.cancelAnimationFrame(frame);
      frame = 0;
      delete root.dataset.signalCursor;
      delete overlay.dataset.pressed;
    }

    function setMode(next, target) {
      overlay.toggleAttribute("data-dark-surface", Boolean(target.closest('[data-cursor-surface="dark"]')));
      if (mode === next) return;
      mode = next;
      overlay.dataset.mode = next;
      caption.textContent = LABELS[next] ?? "";
    }

    function show(next, target) {
      if (!mode) {
        followerX = pointerX;
        followerY = pointerY;
        position(dot, pointerX, pointerY);
        position(ring, pointerX, pointerY);
      }

      setMode(next, target);
      const edge = pointerX > window.innerWidth - 120 ? "right" : "left";
      if (overlay.dataset.edge !== edge) overlay.dataset.edge = edge;
      overlay.toggleAttribute("data-bottom-edge", pointerY > window.innerHeight - 55);
      if (!root.hasAttribute("data-signal-cursor")) root.dataset.signalCursor = "";
      if (!frame) frame = window.requestAnimationFrame(update);
    }

    function track(event) {
      if (!media.matches || event.pointerType !== "mouse" || document.hidden ||
        (event.buttons && !overlay.hasAttribute("data-pressed"))) {
        hide();
        return;
      }

      pointerX = event.clientX;
      pointerY = event.clientY;
      const next = cursorMode(event.target);
      if (!next) {
        hide();
        return;
      }
      show(next, event.target);
    }

    function recheckTarget() {
      if (!mode) return;
      checkTarget = true;
      if (!frame) frame = window.requestAnimationFrame(update);
    }

    function press(event) {
      if (event.pointerType !== "mouse") {
        hide();
      } else if (mode && event.button === 0) {
        overlay.dataset.pressed = "";
      }
    }

    function release() {
      delete overlay.dataset.pressed;
      recheckTarget();
    }

    function click(event) {
      if (event.target instanceof Element && event.target.closest('input[type="file"]')) {
        hide();
      } else {
        recheckTarget();
      }
    }

    function leave(event) {
      if (!event.relatedTarget) hide();
    }

    function modalFocus(event) {
      if (event.target instanceof Element && event.target.closest("dialog[open]")) hide();
    }

    window.addEventListener("pointermove", track, { passive: true });
    window.addEventListener("pointerdown", press, { passive: true });
    window.addEventListener("pointerup", release, { passive: true });
    window.addEventListener("click", click, true);
    window.addEventListener("pointercancel", hide);
    window.addEventListener("pointerout", leave);
    window.addEventListener("scroll", recheckTarget, { capture: true, passive: true });
    window.addEventListener("blur", hide);
    window.addEventListener("keydown", hide);
    document.addEventListener("focusin", modalFocus);
    document.addEventListener("visibilitychange", hide);
    media.addEventListener("change", hide);

    return () => {
      hide();
      window.removeEventListener("pointermove", track);
      window.removeEventListener("pointerdown", press);
      window.removeEventListener("pointerup", release);
      window.removeEventListener("click", click, true);
      window.removeEventListener("pointercancel", hide);
      window.removeEventListener("pointerout", leave);
      window.removeEventListener("scroll", recheckTarget, true);
      window.removeEventListener("blur", hide);
      window.removeEventListener("keydown", hide);
      document.removeEventListener("focusin", modalFocus);
      document.removeEventListener("visibilitychange", hide);
      media.removeEventListener("change", hide);
    };
  }, []);

  return (
    <div ref={cursor} className="signal-cursor" aria-hidden="true">
      <span ref={follower} className="signal-cursor-follower">
        <span className="signal-cursor-reticle" />
        <span ref={label} className="signal-cursor-label" />
      </span>
      <span ref={center} className="signal-cursor-center" />
    </div>
  );
}
