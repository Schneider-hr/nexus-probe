# Nexus Probe v3 — PCB Review Status (2026-12-29)

Thanks for taking a look. Being upfront: I want your honest, independent read on this, not confirmation that what I've already done is right. I've been working through a DRC-fixing campaign using whatever techniques were available to me, and some of those techniques are things I came up with along the way rather than standard practice — it's entirely possible part of this is not the "correct" engineering approach, even where DRC now reports clean. Please don't assume anything here was done the professionally right way just because it's DRC-green.

(Note: these hardware files were only just added to this repo. If you looked earlier and couldn't find a `hardware/` folder, that's why — it wasn't a broken link, the files genuinely weren't pushed yet.)

## What this board is

ESP32-S3 + Raspberry Pi CM5 (Compute Module 5) handheld pentest device. Multilayer board, mixed digital/RF/USB3.0/SD-card/keyboard-matrix routing.

## What we were facing

The board's `Module1` footprint (the CM5 connector) has mounting holes with an explicit 1.7mm copper-clearance override (modeling grounded metal standoffs, per the real CM5's mechanical/EMI guidance). Ten different nets' traces ran too close to these holes. Four were fixed with a straightforward same-layer dogleg early on. The remaining six turned out to be structurally blocked — not a routing mistake, but tight pre-existing trace spacing:

- **SD_MOSI, SD_CS, CM5_UART_RXD** — part of a length-matched SD-bus group routed at ~0.25-0.4mm pitch for its entire run.
- **USB3_0_TX_P, USB3_0_TX_N** — a differential pair held at ~0.2mm spacing by design, for impedance matching.
- **USB3_0_RX_N** — same right-side mounting hole, blocked by a crossing via from another net.

## What was actually done about it

- **CM5_UART_RXD, USB3_0_RX_N**: fixed with a straightforward via layer-hop (route briefly on a different copper layer to get around the hole, then back).
- **SD_CS, SD_MOSI**: fixed with what I've been calling a "split-shift" — since neither trace alone had enough room to move away from its neighbor without creating a new violation against its OTHER neighbor, I split the required gap: nudged the via ~0.15mm one way and bulged the neighboring trace ~0.11mm the other way, landing both constraints with a small positive margin. This is **not** a technique I can point to in a textbook — I arrived at it by computing the exact clearance math for this specific board and iterating. It passes DRC but I have no outside confirmation it's a sound way to handle a tight bus.
- **USB3_0_TX_P, USB3_0_TX_N**: this one took three attempts and is the one I'd most want checked. Final approach: a short via-hop on TX_P only (blind via, drops to an inner layer briefly, comes back), threading a very narrow (~0.1mm) window between two other nets that happened to leave just enough room. TX_N and the nearby USB2 D+ line (USB3_0_D_P) were left essentially untouched.

**What I have NOT done**: any impedance or differential-skew verification. Everything above is geometry/DRC-clean only. The USB3.0 differential pair fix specifically worries me — a via-hop and a brief spacing perturbation can affect SuperSpeed signal integrity in ways a DRC check has no way to catch. This is exactly the kind of thing I'd like an experienced eye on before trusting it.

## Current state

DRC report included in this folder: `DRC_report_2026-12-29.rpt` (54 violations + 1 unconnected item, down from 93 at the original baseline). Zero shorts anywhere on the board as of this DRC run.

**Still open, deliberately left for a human judgment call rather than an autonomous fix:**
- 14 `Track-Via` items — marginal clearance shortfalls (0.0007-0.0033mm), vias already at the smallest practical size for this board (0.4mm/0.15mm). Every reposition attempt traded one tiny violation for a different one in these dense areas.
- 1 `Pad-Track` item on L2/ANT1 — sits in an RF matching network, shortfall 0.0071mm. Left untouched since any nudge there could affect the match.
- 2 `courtyards_overlap` items — two 0402 decoupling caps (C32, C38) placed deliberately tight against a QFN (U6) to minimize decoupling-loop inductance. Technically overlaps their courtyard rule; moving them would mean re-tracing two tiny connections. Left as a tradeoff for someone to weigh in on.

## What would help most

1. A second opinion on whether the split-shift and via-hop techniques above are actually sound practice, or whether there's a better way to have handled the SD-bus group / USB3.0 diff pair.
2. Any impedance/skew concerns on the USB3.0 TX_P/TX_N fix specifically.
3. Anything that looks like a rookie mistake on the stackup, power architecture, or general layout that I haven't flagged above.

Happy to answer specific questions about any net, coordinate, or decision — just ask.
