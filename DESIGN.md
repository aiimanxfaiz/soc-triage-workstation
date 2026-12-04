# DESIGN.md: SOC Alert Triage Workstation (Obsidian & Ember Direction)

## Design Read

Reading this as: Cyber security threat analysis and SOC alert triage console for Tier-2 analysts, in a deep obsidian (`#050505`) and molten-orange (`#f97316`) glass-surface style matching the owner's supplied HTML reference, dial `ENERGY 2 / RHYTHM 2 / MOTION 3`.

## Owner-Supplied Direction (R-37)

The owner supplied an explicit HTML/Tailwind reference defining:
- Deep `#050505` canvas with a subtle top warm orange ambient gradient (`bg-orange-900/10 blur-[100px]`, dose-capped to 1 element).
- Persistent `256px` left navigation sidebar (`w-64`, collapsible sheet on mobile) with brand mark (`SOC • TRIAGE`), molten-orange gradient primary action button (`from-orange-500 to-orange-600`), grouped workspace views, and live operator/engine status footer.
- Breadcrumb top bar (`h-16`) with clickable path navigation (`Home / Incident Queue / INC-0005`) and real **Export Report** action.
- Full-page **Threat Analysis** view with a rounded-xl surface header card, inline metadata strip, status/severity pills, pill-active tab strip (`Overview`, `AI Incident Brief`, `MITRE ATT&CK`, `Logs`), and a 12-column analytical grid featuring **Threat Metadata**, interactive **Attack Surface Map** (6-axis SVG radar), interactive **Alert Severity Mix** (SVG polar sunburst), and **Affected Entities & Detections** table.

All antislop Hard Gates remain enforced on top of this direction: zero fabricated numbers or fake analyst profiles (R-17, R-18, R-38), zero dead links or non-functional buttons (R-24, R-26), zero em dashes (R-02), WCAG AA text contrast (R-25), mobile reflow with zero horizontal overflow (R-03), keyboard accessibility (R-32), and explicit loading/error/empty states (R-27).

## Motion (`MOTION 3`: Choreographed & Localized Physics)

- **Universal Click & Press Physics:** Every clickable control (buttons, sidebar links, filter pills, tabs, table rows, cards, citation chips, and custom dropdown triggers/items) uses `200ms` ease-out hover transitions, `active:scale-[0.96]` press compression (`.press-physics`), and a localized click ripple burst (`.ui-ripple`).
- **Localized Circular Loading Spinners:** Loading feedback stays localized to the user's cursor and active container. Clicked controls crossfade or expand a `16px` circular spinner (track + arc) directly inside the element while dimming slightly (`opacity-70`), and view/tab/table transitions crossfade through a centered `32px` circular `PanelSpinner` inside the active container before sliding in the new content. No top-of-screen progress bar and no skeleton shimmer.
- **Enter + Exit Transitions (`framer-motion`):** Views, tabs, status banners, mobile drawers, raw JSON log accordions, and portal-mounted `AnimatedSelect` dropdowns animate both entry and exit (`opacity`, `y`, `scale: 0.95 -> 1`, or `height: 0 -> auto`) using `[0.16, 1, 0.3, 1]` ease-out curves and shared `layoutId` spring pills.
- **Staggered Entrances:** KPI cards, queue rows, detection rows, MITRE tactic cards, and evidence rows stagger in (`25ms–45ms` per item, capped) alongside smooth numeric counter tweens (`AnimatedNumber`) and smooth progress bar fills.
- **Reduced Motion Compliance:** Root `<MotionConfig reducedMotion="user">` and `@media (prefers-reduced-motion: reduce)` disable motion automatically for users who prefer reduced motion.

## Color System

- **Canvas & Surfaces:**
  - Deep ground: `#050505`
  - Sidebar & main shell: `#09090b`
  - Surface cards (`.glass-panel`): `rgba(24, 24, 27, 0.72)` with `1px solid rgba(255, 255, 255, 0.08)` border
  - Primary text: `#f4f4f5` (`zinc-100`)
  - Secondary text: `#d4d4d8` (`zinc-300`)
  - Muted metadata text: `#a1a1aa` (`zinc-400`, `>= 6.9:1` AA on `#18181b` and `#050505`)
- **Brand & Semantic Palette:**
  - **Molten Orange (Primary Accent):** `#f97316` / `#ea580c` for primary Replay CTA, active nav indicator, radar impact polygon, and localized loading spinners.
  - **Crimson (Critical Threat):** `#ef4444` / `#fca5a5` on `rgba(239, 68, 68, 0.15)` for Critical severity, high-risk dashed radar outline, and active kill-chain tactics.
  - **Amber (Medium & Guardrail Citations):** `#fbbf24` / `#fcd34d` for StateFence warnings and clickable `[Alert_ID]` forensic chips.
  - **Emerald (Live Stream):** `#22c55e` / `#6ee7b7` for active WebSocket connection and active incident indicator.

## Typography (R-06)

- **UI Sans (`Inter` weights 400, 500, 600, 700 with `cv02`/`cv03`/`cv04`/`cv11`):** Used for all UI prose, status labels, headings (`tracking-tight`), and `tabular-nums` KPI counters.
- **Telemetry Mono (`IBM Plex Mono` weights 400, 500):** Reserved strictly for machine identifiers (`INC-0005`, IP addresses, Wazuh Alert IDs, Rule IDs, timestamps, RBA numeric scores, and raw JSON payloads).

## Decision Log (R-31)

- **Localized Spinners Over Global Bars:** Placing crisp track-and-arc circular spinners inside clicked controls and active containers keeps analyst eyes anchored on the element they interacted with instead of scanning up to the top viewport edge.
- **Custom `AnimatedSelect` Portal Dropdown:** Replaces native OS `<select>` popups so every dropdown opens/closes with smooth `scale-95 -> scale-100` fade motion and never clips inside overflow containers.
- **Framer Motion `AnimatePresence` + `layoutId`:** Guarantees zero abrupt mount/unmount snaps across views, tabs, drawers, banners, and accordions.
- **Typography Split:** Separating `Inter` for human UI labels from `IBM Plex Mono` for machine identifiers ensures sharp legibility across all screen densities.
- **Zero Full-Screen Blur Over Scroll:** Surface panels use crisp translucent dark zinc (`rgba(24,24,27,0.72)`) without per-frame blur recompositing over scrolling tables, maintaining 60fps scroll.
- **Cosmetic Demo Logout (`ProfileMenu` + `DemoToast`):** Clicking the Tier-2 SOC Analyst sidebar row opens a `200ms` fade/scale confirmation popover; confirming Log out renders a `16px` inline circular spinner for `600ms` before showing a non-blocking demo-mode toast (`4s` auto-dismiss) while keeping all session, cache, and WebSocket state intact.
- **Stream Source Selector (`StreamSourceMenu`):** The sidebar Stream card opens a `200ms` scale-95 to scale-100 popover backed by `/api/source` (`MOCK`, `WAZUH-INDEXER` on port `9200` + `wazuh-apid` port `55000` JWT metadata, and `WAZUH-FILE` `alerts.json` replay plus custom URL/path); switching shows a `14px` in-card spinner, pulses the status dot, then runs the centered queue spinner and fade.
- **Runtime Operational Settings (`SettingsView` + `/api/config`):** Provides live tuning of the Delta-t sliding window (`5` to `30` minutes), accessible `dst_ip` correlation pivoting switch (`role="switch"` with trade-off guidance), RBA weights with live equation preview, LLM provider selection, and write-only API key updates; footer action buttons stay left-aligned (`pb-20`) so bottom-right confirmation toasts never occlude Reset or Save targets.
- **Analyst Priority Override & Audit Trail (`PriorityOverrideControl`):** Analysts can override effective priority (`Critical`, `High`, `Medium`, `Low`, or clear back to computed RBA) alongside status changes (`New`, `Under Review`, `Escalated`, `Closed`); computed RBA scores stay immutable while every decision streams to `Analyst Activity` in Overview and `Analyst Decisions` in AI & StateFence.
- **Role-Calibrated Analyst Workspaces (`T1` / `T2`):** Synchronized with `ProfileMenu` and top header controls, **Tier-1 (`T1`)** streamlines the console to the prioritized queue, plain-language `Brief`, and `Logs`, while **Tier-2 (`T2`)** exposes full `Overview` (`RuleTelemetryTable`), `MITRE Execution Path`, `MITRE Coverage`, `AI & StateFence` prompt firewall inspector, and `Settings`.
- **Cross-Line StateFence Stitching Guard & Strict Schema Retries:** Normalizes zero-width/NFKC obfuscation inside logs, detects and redacts multi-line split injection directives across `k=2..4` sliding `(src_ip, agent_name)` windows with `[REDACTED_STITCHED]`, and hardens live LLM calls via exponential backoff retries and OpenAI strict JSON Schema mode (with automatic `json_object` fallback).
- **Static Browser Demo Mode (`VITE_DEMO_MODE=true`):** Exports an offline snapshot (`frontend/public/demo/snapshot.json`) from FastAPI and serves an in-memory `demoBackend` inside `apiFetch` and `useTriageWebSocket` so GitHub Pages visitors can replay all 134 recorded telemetry frames, run mock AI triage, override priorities, and tune RBA weights without a running Python backend, paired with a dismissible top notice below TopBar.
