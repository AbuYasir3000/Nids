import { useEffect, useRef, useState } from "react";
import { Activity, ArrowUpRight, ClipboardList, Clock3, Layers, Network } from "lucide-react";
import PipelineCanvas from "./PipelineCanvas.jsx";
import { REPLAY_WINDOWS } from "./pipeline-example.mjs";
import "./PipelineStory.css";

const STATIC_STORY = "(prefers-reduced-motion: reduce), (max-height: 540px)";
const COMPACT_STORY = "(max-width: 760px)";

const CHAPTERS = [
  {
    id: "capture",
    label: "Capture",
    title: "Group packets into flows",
    description: "A packet capture becomes flow records with direction, timing, and volume. A compatible CSV already provides those observations.",
    icon: Network,
    caption: "Packets are grouped by their endpoints and protocol.",
  },
  {
    id: "detection",
    label: "Detection",
    title: "Score each flow",
    description: "Random Forest predicts known classes. Isolation Forest flags outliers. A binary classifier can add a separate attack score.",
    icon: Activity,
    caption: "Each detector supplies a separate signal for review.",
    workspace: "architecture",
    action: "Explore detection",
  },
  {
    id: "evidence",
    label: "Evidence",
    title: "Trace an alert to the original flow",
    description: "Open a minute-window event to inspect its related flows. Compare the model signals, source and destination, and observed time for each record.",
    icon: Layers,
    caption: "Individual records preserve detector signals and flow context.",
    workspace: "forensics",
    action: "Open flow evidence",
  },
  {
    id: "incident",
    label: "Incident",
    title: "Review related signals together",
    description: "Incidents group related evidence for review. Analysts can see why the flows were linked, follow the supporting records, and record a disposition.",
    icon: ClipboardList,
    caption: "Shared flow evidence links the event and the incident.",
    workspace: "incidents",
    action: "Open incidents",
  },
  {
    id: "replay",
    label: "Replay",
    title: "Revisit the recorded minute",
    description: "Select a UTC minute to see which flows, events, and incidents were present at that point in the capture.",
    icon: Clock3,
    workspace: "replay",
    action: "Open replay",
  },
];

function sceneAnchor(viewer, compact, pinned = false) {
  const height = window.innerHeight;
  const bounds = viewer.getBoundingClientRect();
  const pin = pinned ? Number.parseFloat(window.getComputedStyle(viewer).top) : NaN;
  const top = Number.isFinite(pin) ? pin : bounds.top;
  if (compact) {
    const bottom = Math.min(height * 0.75, top + bounds.height);
    return Math.max(height * 0.53, (bottom + height) / 2);
  }
  return Math.max(height * 0.4, Math.min(height * 0.72, top + bounds.height / 2));
}

export default function PipelineStory({ onOpenWorkspace }) {
  const stage = useRef(null);
  const chapters = useRef(null);
  const visual = useRef(null);
  const draw = useRef(null);
  const selectedProgress = useRef(0);
  const replayWindowRef = useRef(1);
  const [activeIndex, setActiveIndex] = useState(0);
  const [replayWindow, setReplayWindow] = useState(1);

  function setScene(progress) {
    selectedProgress.current = progress;
    stage.current.style.setProperty("--story-progress", progress.toFixed(3));
    setActiveIndex(Math.round(progress * (CHAPTERS.length - 1)));
    draw.current?.(progress, replayWindowRef.current);
  }

  function jumpToChapter(index) {
    const progress = index / (CHAPTERS.length - 1);
    setScene(progress);
    if (window.matchMedia(STATIC_STORY).matches) return;

    const bounds = chapters.current.children[index].getBoundingClientRect();
    const compact = window.matchMedia(COMPACT_STORY).matches;
    const top = window.scrollY + bounds.top + bounds.height / 2 - sceneAnchor(visual.current, compact, true);
    window.scrollTo({ top, behavior: "instant" });
  }

  function selectReplayWindow(event) {
    const index = Number(event.target.value);
    replayWindowRef.current = index;
    setReplayWindow(index);
    setScene(1);
  }

  useEffect(() => {
    const story = stage.current;
    const viewer = visual.current;
    const items = Array.from(chapters.current.children);
    const staticMode = window.matchMedia(STATIC_STORY);
    const compact = window.matchMedia(COMPACT_STORY);
    let frame = 0;

    function update() {
      frame = 0;
      if (staticMode.matches) return;
      const bounds = story.getBoundingClientRect();
      if (bounds.bottom < 0 || bounds.top > window.innerHeight) return;

      const anchor = sceneAnchor(viewer, compact.matches);
      const centers = items.map((item) => {
        const rect = item.getBoundingClientRect();
        return rect.top + rect.height / 2;
      });
      const last = centers.length - 1;
      const upper = centers.findIndex((center) => center > anchor);
      let position = last;
      if (upper === 0) {
        position = 0;
      } else if (upper > 0) {
        const start = centers[upper - 1];
        position = upper - 1 + (anchor - start) / (centers[upper] - start);
      }

      const progress = Number((position / last).toFixed(3));
      const chapter = Math.round(progress * last);
      const previousChapter = Math.round(selectedProgress.current * last);
      if (progress !== selectedProgress.current) {
        selectedProgress.current = progress;
        story.style.setProperty("--story-progress", progress);
        draw.current?.(progress, replayWindowRef.current);
      }
      if (chapter !== previousChapter) {
        setActiveIndex(chapter);
      }
    }

    function schedule() {
      if (!staticMode.matches && !frame) frame = window.requestAnimationFrame(update);
    }

    function syncMode() {
      window.cancelAnimationFrame(frame);
      frame = 0;
      if (staticMode.matches) {
        const chapter = Math.round(selectedProgress.current * (CHAPTERS.length - 1));
        selectedProgress.current = chapter / (CHAPTERS.length - 1);
        story.style.setProperty("--story-progress", selectedProgress.current);
        draw.current?.(selectedProgress.current, replayWindowRef.current);
        setActiveIndex(chapter);
      } else {
        schedule();
      }
    }

    const intersection = typeof IntersectionObserver === "undefined" ? null :
      new IntersectionObserver(([entry]) => {
        if (entry.isIntersecting) schedule();
      });
    const resize = typeof ResizeObserver === "undefined" ? null : new ResizeObserver(schedule);
    intersection?.observe(story);
    resize?.observe(story);
    window.addEventListener("scroll", schedule, { passive: true });
    window.addEventListener("resize", schedule);
    staticMode.addEventListener("change", syncMode);
    syncMode();

    return () => {
      intersection?.disconnect();
      resize?.disconnect();
      window.cancelAnimationFrame(frame);
      window.removeEventListener("scroll", schedule);
      window.removeEventListener("resize", schedule);
      staticMode.removeEventListener("change", syncMode);
    };
  }, []);

  const chapter = CHAPTERS[activeIndex];
  const selectedWindow = REPLAY_WINDOWS[replayWindow];

  return (
    <section className="pipeline-story" id="pipeline-story" aria-labelledby="pipeline-story-title" tabIndex={-1}>
      <header className="pipeline-story-intro">
        <div>
          <p className="pipeline-intro-label"><Network size={15} aria-hidden="true" /> Detection pipeline</p>
          <h2 id="pipeline-story-title">How traffic <span>becomes evidence</span></h2>
        </div>
        <p className="pipeline-intro-summary">Follow a capture from packet collection through incident review and replay.</p>
      </header>
      <div ref={stage} className="pipeline-story-stage" data-scene={chapter.id}>
        <div className="pipeline-visual" ref={visual} data-cursor-surface="dark">
          <div className="pipeline-visual-label">
            <span>Illustrated example</span>
            <span className="pipeline-visual-chapter">{chapter.label}</span>
          </div>
          <div className="pipeline-canvas-frame" aria-hidden="true">
            <PipelineCanvas drawRef={draw} />
          </div>
          <p className="pipeline-visual-caption">
            {chapter.id === "replay" ? `${selectedWindow.minute} UTC · ${selectedWindow.context}` : chapter.caption}
          </p>
          <nav className="pipeline-scene-nav" aria-label="Pipeline chapters">
            <div className="pipeline-progress" aria-hidden="true"><span /></div>
            {CHAPTERS.map(({ id, label }, index) => (
              <button key={id} type="button" onClick={() => jumpToChapter(index)}
                aria-current={activeIndex === index ? "step" : undefined}
                aria-controls={`pipeline-${id}`} data-cursor="inspect">
                <span className="pipeline-scene-node" aria-hidden="true" />
                {label}
              </button>
            ))}
          </nav>
        </div>
        <ol className="pipeline-chapters" ref={chapters}>
          {CHAPTERS.map(({ id, label, title, description, icon: Icon, workspace, action }, index) => (
            <li className="pipeline-chapter" id={`pipeline-${id}`} key={id} data-active={index === activeIndex}>
              <article aria-labelledby={`pipeline-${id}-title`}>
                <span className="pipeline-chapter-label"><Icon size={17} aria-hidden="true" /> {label}</span>
                <h3 id={`pipeline-${id}-title`}>{title}</h3>
                <p>{description}</p>
                {id === "replay" && (
                  <div className="pipeline-replay-slider">
                    <label htmlFor="pipeline-replay-minute">Example minute</label>
                    <output htmlFor="pipeline-replay-minute" aria-hidden="true">{selectedWindow.minute} UTC</output>
                    <input type="range" id="pipeline-replay-minute" min="0" max={REPLAY_WINDOWS.length - 1} step="1"
                      value={replayWindow} aria-valuetext={`${selectedWindow.minute} UTC`} onChange={selectReplayWindow} />
                    <p role="status">{selectedWindow.context}</p>
                  </div>
                )}
                {workspace && (
                  <button className="pipeline-story-action export-csv-btn" type="button" data-cursor="inspect"
                    onClick={() => onOpenWorkspace(workspace)}>
                    {action} <ArrowUpRight size={15} aria-hidden="true" />
                  </button>
                )}
              </article>
            </li>
          ))}
        </ol>
      </div>
    </section>
  );
}
