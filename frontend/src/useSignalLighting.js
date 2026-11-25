import { useEffect, useRef } from "react";

export default function useSignalLighting() {
  const rootRef = useRef(null);

  useEffect(() => {
    const root = rootRef.current;
    const motion = window.matchMedia("(prefers-reduced-motion: no-preference) and (any-pointer: fine) and (any-hover: hover)");
    let surface = null;
    let frame = null;
    let pointerX = 0;
    let pointerY = 0;

    function setSurface(next) {
      if (surface === next) return;
      surface?.removeAttribute("data-motion-active");
      surface = next;
    }

    function render() {
      frame = null;
      if (!surface) return;
      const rect = surface.getBoundingClientRect();
      if (rect.width === 0 || rect.height === 0) return;
      const x = Math.max(0, Math.min(1, (pointerX - rect.left) / rect.width));
      const y = Math.max(0, Math.min(1, (pointerY - rect.top) / rect.height));
      surface.style.setProperty("--light-x", `${(x * 100).toFixed(1)}%`);
      surface.style.setProperty("--light-y", `${(y * 100).toFixed(1)}%`);
      surface.style.setProperty("--pan-x", `${((x - 0.5) * 34).toFixed(1)}px`);
      surface.style.setProperty("--pan-y", `${((y - 0.5) * 26).toFixed(1)}px`);
      surface.setAttribute("data-motion-active", "");
    }

    function track(event) {
      if (!motion.matches || event.pointerType !== "mouse") return;
      const target = event.target instanceof Element ? event.target.closest("[data-motion-surface]") : null;
      setSurface(target);
      pointerX = event.clientX;
      pointerY = event.clientY;
      if (surface && frame === null) frame = window.requestAnimationFrame(render);
    }

    function reset() {
      if (frame !== null) {
        window.cancelAnimationFrame(frame);
        frame = null;
      }
      setSurface(null);
    }

    root.addEventListener("pointermove", track, { passive: true });
    root.addEventListener("pointerleave", reset);
    window.addEventListener("blur", reset);
    window.addEventListener("scroll", reset, { passive: true });
    motion.addEventListener("change", reset);

    return () => {
      root.removeEventListener("pointermove", track);
      root.removeEventListener("pointerleave", reset);
      window.removeEventListener("blur", reset);
      window.removeEventListener("scroll", reset);
      motion.removeEventListener("change", reset);
      reset();
    };
  }, []);

  return rootRef;
}
