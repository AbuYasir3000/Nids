# Phase 22 frontend motion

Open **Captures → Follow the detection pipeline**. Scroll through Capture, Detection, Evidence, Incident, and Replay. The canvas follows the scroll position and brings packet grouping, model signals, incident links, and recorded time into focus. The chapter controls let you jump directly to any stage. **Example minute** in Replay changes the illustration and its caption. The workspace buttons open the corresponding analyst view and move keyboard focus to its main content.

The radar sweeps on entry and during analysis while it is visible. As the hero scrolls up, the beam aligns with the packet handoff into the story. A completed analysis adds a brief focus cue when the radar is in view. The radar and story stop painting when out of view.

On a completed capture, seek in **Replay** to move the playhead. The arrival cue appears when the evidence for the requested UTC minute is ready. In **Incidents** and **Flow evidence**, the selected incident and the original flow row stay highlighted as you inspect them. Keyboard and touch controls work throughout. With system reduced motion enabled, you can choose story chapters without scrolling and see the same selection and timing information in static states.

## Browser verification

The Chrome smoke test covers desktop and a 390 px touch viewport, short-view layout, standard and reduced motion, keyboard focus and navigation, file upload, incident grouping, evidence inspection, and replay. It checks the story actions, live motion preference changes, and radar activity and pause behavior. [Chrome checks](../scripts/browser_smoke.mjs)

The timing workload uses a deterministic synthetic capture with 10,000 flows across 100 occupied UTC minutes. Generate it with `python scripts/deployment_smoke.py fixture <directory> --browser-benchmark`. Use the fixture's models and an isolated app as described in the deployment checks. Run `node scripts/browser_smoke.mjs --url <app-url> --capture <directory>/capture-performance.csv --measure` for timing, and use `--phase22` with `<directory>/capture.csv` to run the Phase 22 interaction checks. [Fixture generator](../scripts/deployment_smoke.py) · [Deployment checks](../README.md#verify-a-clean-deployment)

## Measured before and after

The comparison on November 30, 2026 used headless Chrome `158.0.8127.38` on an Apple M4, a 1440 × 900 viewport, device pixel ratio 1, and normal motion. The browser ran one warmup and four 2.4-second scroll sweeps, then measured 20 native arrow-key seeks from keydown through synchronized replay evidence and two animation frames. The capture SHA-256 was `74a08801c42c09a02628a3c87048802b99dbe47799d2ee6da62862f43c7956fa`. The Phase 21 baseline used `index-DjAJ5x_U.js` and the final Phase 22 build used `index-BMnLHDOi.js`.

| Measurement | Phase 21 baseline | Phase 22 final |
| --- | ---: | ---: |
| Chapters visited per sweep | 3 | 5 |
| Scroll distance per sweep | 1,440 px | 2,196 px |
| Frame interval, p95 | 16.7 ms | 16.7 ms |
| Frames above 25.05 ms | 0 of 577 | 0 of 579 |
| Renderer task time across four sweeps | 1,246.14 ms | 1,248.28 ms |
| Replay seek to synchronized evidence, p95 | 50.1 ms | 50.0 ms |

The final build passed the Chrome interaction checks in two fresh profiles. These timings describe one machine and workload. The longer story used 2.14 ms more renderer task time across the four sweeps, with no frames above the measured delay threshold in either build.
