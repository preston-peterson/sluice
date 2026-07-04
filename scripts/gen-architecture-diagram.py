#!/usr/bin/env python3
# Regenerate the "big picture" ASCII diagram in ARCHITECTURE.md on a fixed character grid,
# so every box border/rail lines up (hand-editing box-drawing art is what drifts). Run:
#   python3 scripts/gen-architecture-diagram.py   # rewrites the diagram block in ARCHITECTURE.md
import sys
W, H = 96, 31
g = [[" "] * W for _ in range(H)]

def put(r, c, s):
    for i, ch in enumerate(s):
        g[r][c + i] = ch

def hline(r, c0, c1):            # horizontal run of ─ over [c0, c1)
    for c in range(c0, c1):
        g[r][c] = "─"

def box(r0, c0, r1, c1, label=None):
    hline(r0, c0 + 1, c1); hline(r1, c0 + 1, c1)
    for r in range(r0 + 1, r1):
        g[r][c0] = "│"; g[r][c1] = "│"
    g[r0][c0] = "┌"; g[r0][c1] = "┐"; g[r1][c0] = "└"; g[r1][c1] = "┘"
    if label:
        lab = f" {label} "
        put(r0, c0 + ((c1 - c0) - len(lab)) // 2, lab)

# Outer "your machine" frame; right rail lands on col 94 for every row.
box(0, 26, 30, 94, "your machine")
box(2, 30, 7, 66, "kernel")      # three stacked inner boxes share cols 30 and 66
box(10, 30, 18, 66)
box(22, 30, 28, 66)
box(22, 72, 25, 90)              # desktop surface

# Box contents.
put(3, 32, "eBPF cgroup/connect4 + connect6")
put(4, 32, "• check BLOCKLIST / BLOCKLIST6")
put(5, 32, "  (in-kernel deny, ~1µs)")
put(6, 32, "• emit event to ring buffer")
put(11, 32, "sluice-engine  (ROOT daemon)")
put(12, 32, "• loads/attaches eBPF")
put(13, 32, "• rule store → BLOCKLIST maps")
put(14, 32, "• /var/lib/sluice/rules.json")
put(15, 32, "• DNS snoop (AF_PACKET)")
put(16, 32, "• /proc + Docker enrichment")
put(17, 32, "• gRPC SERVER on a UDS")
put(23, 32, "sluice-ui  (UNPRIVILEGED app)")
put(24, 32, "• gRPC CLIENT of the engine")
put(25, 32, "• live feed + views")
put(26, 32, "• writes rules (engine acts)")
put(27, 32, "• SQLite history (~/.local)")
put(23, 74, "desktop / tray")
put(24, 74, "+ notifications")

# Left inputs: label ─…─ ┼ ──▶ into the box at col 30 (┼ = crossing the outer left rail).
def arrow_in(r, label):
    put(r, 2, label); hline(r, 2 + len(label), 26); g[r][26] = "┼"; put(r, 27, "──▶")

arrow_in(3, "calls connect(2) ")
arrow_in(10, "inbound conntrack ")
arrow_in(16, "AF_PACKET DNS ")
put(2, 2, "any process")
put(11, 2, "NEW events")
put(14, 2, "(inbound enforcement)")
# nftables flows OUT of the engine (arrowhead points left at the label).
put(13, 2, "nftables inet sluice "); g[13][23] = "◀"; hline(13, 24, 26); g[13][26] = "┼"; hline(13, 27, 30)

# Verdict branch off the kernel's right edge.
put(4, 67, "── verdict ──▶ allow")
put(5, 82, "/ deny")

# kernel ▼ engine, engine ▼ ui connectors (┬ = stem drops down out of the box's bottom edge).
g[7][48] = "┬"; g[8][48] = "│"; put(8, 50, "ring buffer (async drain)"); g[9][48] = "▼"
g[18][48] = "┬"; g[19][48] = "│"; put(19, 50, "gRPC over /run/sluice/engine.sock")
g[20][48] = "│"; put(20, 50, "(0700 dir / 0600 sock, SO_PEERCRED)"); g[21][48] = "▼"
# ui ▶ desktop.
hline(24, 67, 71); g[24][71] = "▶"

lines = ["".join(row).rstrip() for row in g]
print("\n".join(lines))
rail = {i: line.rfind("│") for i, line in enumerate(lines) if 0 < i < 30 and "│" in line}
bad = [f"{r}:{c}" for r, c in rail.items() if c != 94]
print("rail check:", "ALL @94 ✓" if not bad else f"MISALIGNED {bad}", file=sys.stderr)

# Splice into ARCHITECTURE.md between the ``` fences under "## The big picture".
import pathlib
p = pathlib.Path(__file__).resolve().parent.parent / "ARCHITECTURE.md"
src = p.read_text().split("\n")
i = next(k for k, l in enumerate(src) if l.strip() == "## The big picture")
o = next(k for k in range(i, len(src)) if src[k].strip() == "```")
c = next(k for k in range(o + 1, len(src)) if src[k].strip() == "```")
p.write_text("\n".join(src[: o + 1] + lines + src[c:]))
print("spliced into ARCHITECTURE.md (replaced", c - o - 1, "old diagram lines)", file=sys.stderr)
