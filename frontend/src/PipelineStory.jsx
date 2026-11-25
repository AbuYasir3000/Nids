import { useEffect, useRef, useState } from "react";
import { Activity, ArrowUpRight, Layers, Network } from "lucide-react";
import PipelineCanvas from "./PipelineCanvas.jsx";
import "./PipelineStory.css";

const CHAPTERS = [
  {
    label: "Capture",
    title: "From packets to flows",
    description: "The extractor groups packets into conversations and summarizes direction, timing, and volume. Compatible flow CSVs already contain these summaries.",
    icon: Network,
    tags: ["Packet timing", "Flow direction", "Traffic volume"],
  },
  {
    label: "Detection",
    title: "Three signals, different roles",
    description: "Random Forest predicts known classes. Isolation Forest flags statistical outliers. When installed, the binary classifier supplies a separate attack score.",
    icon: Activity,
    tags: ["Known classes", "Outlier score", "Attack score"],
  },
  {
    label: "Evidence",
    title: "Context for the verdict",
    description: "Minute-window rules flag unusual activity across groups of flows. The findings panel shows model predictions, outliers, and behavioral events for review.",
    icon: Layers,
    tags: ["Predictions", "Behavioral events", "Analyst review"],
  },
];

function sceneAnchor(viewer, compact, pinned = false) {
  const height = window.innerHeight;
  if (!compact) return height * 0.54;
  const pin = pinned ? Number.parseFloat(window.getComputedStyle(viewer).top) : NaN;
  const bottom = Number.isFinite(pin) ? pin + viewer.offsetHeight : viewer.getBoundingClientRect().bottom;
  return Math.max(height * 0.54, Math.min(height * 0.88, (bottom + height - 20) / 2));
}

export default function PipelineStory({ onOpenPipeline }) {
  const stage = useRef(null);
  const chapters = useRef(null);
  const visual = useRef(null);
  const draw = useRef(null);
  const [activeIndex, setActiveIndex] = useState(0);

  function jumpToChapter(index) {
    const chapter = chapters.current.children[index];
    if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
      chapter.scrollIntoView({ block: "start" });
      return;
    }

    const compact = window.matchMedia("(max-width: 760px)").matches;
    const anchor = sceneAnchor(visual.current, compact, true);
    const bounds = chapter.getBoundingClientRect();
    window.scrollTo({ top: window.scrollY + bounds.top + bounds.height / 2 - anchor, behavior: "smooth" });
  }

  useEffect(() => {
    const story = stage.current;
    const list = chapters.current;
    const items = Array.from(list.children);
    const motion = window.matchMedia("(prefers-reduced-motion: reduce)");
    const compact = window.matchMedia("(max-width: 760px)");
    let frame = 0;
    let active = -1;
    let renderedProgress = -1;
    let inView = true;

    function update() {
      frame = 0;
      if (motion.matches) {
        draw.current?.(0.5);
        renderedProgress = -1;
        return;
      }

      const bounds = list.getBoundingClientRect();
      const firstCenter = bounds.top + list.firstElementChild.offsetHeight / 2;
      const lastCenter = bounds.bottom - list.lastElementChild.offsetHeight / 2;
      const anchor = sceneAnchor(visual.current, compact.matches);
      const progress = Math.max(0, Math.min(1, (anchor - firstCenter) / Math.max(1, lastCenter - firstCenter)));
      const chapter = Math.round(progress * (CHAPTERS.length - 1));

      if (progress !== renderedProgress) {
        story.style.setProperty("--story-progress", progress.toFixed(3));
        for (const [index, item] of items.entries()) {
          const proximity = Math.max(0, 1 - Math.abs(progress * (CHAPTERS.length - 1) - index));
          item.style.setProperty("--chapter-focus", proximity.toFixed(3));
          story.style.setProperty(`--scene-weight-${index}`, proximity.toFixed(3));
        }
        draw.current?.(progress);
        renderedProgress = progress;
      }
      if (chapter !== active) {
        active = chapter;
        setActiveIndex(chapter);
      }
    }

    function schedule() {
      if (!frame && inView && !motion.matches) frame = window.requestAnimationFrame(update);
    }

    function syncMotion() {
      window.removeEventListener("scroll", schedule);
      if (motion.matches) {
        window.cancelAnimationFrame(frame);
        frame = 0;
        update();
      } else {
        window.addEventListener("scroll", schedule, { passive: true });
        schedule();
      }
    }

    const intersection = typeof IntersectionObserver === "undefined" ? null :
      new IntersectionObserver(([entry]) => {
        inView = entry.isIntersecting;
        schedule();
      }, { rootMargin: "120px" });
    const resize = typeof ResizeObserver === "undefined" ? null : new ResizeObserver(schedule);
    intersection?.observe(story);
    resize?.observe(story);
    window.addEventListener("resize", schedule);
    motion.addEventListener("change", syncMotion);
    syncMotion();

    return () => {
      intersection?.disconnect();
      resize?.disconnect();
      window.cancelAnimationFrame(frame);
      window.removeEventListener("scroll", schedule);
      window.removeEventListener("resize", schedule);
      motion.removeEventListener("change", syncMotion);
    };
  }, []);

  return (
    <section className="pipeline-story" id="pipeline-story" aria-labelledby="pipeline-story-title" tabIndex={-1}>
      <header className="pipeline-story-intro">
        <div>
          <p className="pipeline-intro-label"><Network size={15} aria-hidden="true" /> Detection pipeline</p>
          <h2 id="pipeline-story-title">
            <span>How traffic</span>{" "}<span>becomes evidence</span>
          </h2>
        </div>
        <p className="pipeline-intro-summary">Follow a capture from individual packets to the signals an analyst reviews.</p>
      </header>
      <div className="pipeline-story-stage" ref={stage} data-scene={CHAPTERS[activeIndex].label.toLowerCase()}>
        <div className="pipeline-visual" ref={visual} data-cursor-surface="dark">
          <div className="pipeline-visual-art" aria-hidden="true">
            {CHAPTERS.map(({ label }) => (
              <div className={`pipeline-visual-glow pipeline-visual-glow--${label.toLowerCase()}`} key={label} />
            ))}
            <div className="pipeline-canvas-frame">
              <PipelineCanvas drawRef={draw} />
            </div>
            <div className="pipeline-visual-label">
              <span>Illustrated pipeline</span>
              <span className="pipeline-visual-chapter" key={activeIndex}>{CHAPTERS[activeIndex].label}</span>
            </div>
          </div>
          <nav className="pipeline-scene-nav" aria-label="Pipeline chapters">
            <div className="pipeline-progress" aria-hidden="true"><span /></div>
            {CHAPTERS.map(({ label }, index) => (
              <button key={label} type="button" onClick={() => jumpToChapter(index)}
                aria-current={activeIndex === index ? "step" : undefined}
                data-cursor="inspect">
                <span className="pipeline-scene-node" aria-hidden="true" />
                {label}
              </button>
            ))}
          </nav>
        </div>
        <ol className="pipeline-chapters" ref={chapters}>
          {CHAPTERS.map(({ label, title, description, icon: Icon, tags }, index) => (
            <li className="pipeline-chapter" key={label} data-active={index === activeIndex}>
              <article>
                <span className="pipeline-chapter-label"><Icon size={17} aria-hidden="true" /> {label}</span>
                <h3>{title}</h3>
                <p>{description}</p>
                <ul className="pipeline-feature-list">
                  {tags.map((tag) => <li key={tag}>{tag}</li>)}
                </ul>
              </article>
            </li>
          ))}
        </ol>
      </div>
      <button className="pipeline-story-action export-csv-btn" type="button" data-cursor="inspect" onClick={onOpenPipeline}>
        Explore the detection pipeline <ArrowUpRight size={16} aria-hidden="true" />
      </button>
    </section>
  );
}
