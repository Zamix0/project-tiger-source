#!/usr/bin/env python3
"""Collect active ability rows (from subclass), character sandbox perks (0x798..0x7D8, 32 x u16),
and per-weapon sandbox perks:
  - Primary weapon perks: 0x7D8..0x7F8 (16 x u16)
  - Special weapon perks: 0x7F8..0x818 (16 x u16)
  - Heavy weapon perks:   0x818..0x838 (16 x u16)

Usage:
    rebuild_perks.py [--subclass <grid>:<n0,...>] [--primary <grid>:<n0,...>]
                     [--special <grid>:<n0,...>] [--heavy <grid>:<n0,...>]
                     [--item <grid>:<n0,...>]...
"""
import argparse
import importlib.util
import json
import os
import struct
import sys
from pathlib import Path

if "D1_PKGDIR" in os.environ and "D1_PKG_DIR" not in os.environ:
    os.environ["D1_PKG_DIR"] = os.environ["D1_PKGDIR"]

ROOT = Path(__file__).resolve().parents[2]
SETUP = ROOT / "tools" / "ps4_setup"
STAT_CURVES_PATH = ROOT / "ps4" / "fixtures" / "56578" / "items" / "stat-curves.json"

# Slot stat-budget fraction of the 56578 Intellect/Discipline/Strength curve (516 at level 60).
# Matches items.tsv rolled_stats ranges to the exact integer:
#   Helm 38..65, Gauntlets 34..58, Chest 51..86, Legs 47..79, Mark/Ghost 21..35, Artifact 30..116.
SLOT_STAT_SCALE = {
    1: 76.0 / 516.0,   # Helmet
    2: 68.0 / 516.0,   # Gauntlets
    3: 101.0 / 516.0,  # Chest
    4: 93.0 / 516.0,   # Legs
    5: 41.0 / 516.0,   # Class Item
    11: 41.0 / 516.0,  # Ghost
    16: 86.0 / 516.0,  # Artifact
}

TAG_STEP_LIST = 0x808016DE
TAG_STAT_LIST = 0x80801787


def load_stat_curves() -> dict[int, list[list[float]]]:
    try:
        data = json.loads(STAT_CURVES_PATH.read_text(encoding="utf-8"))
        return {int(row["index"]): row["points"] for row in data.get("data", []) if row.get("points")}
    except Exception:
        return {}


def interp_curve(points: list[list[float]], x: float) -> float:
    if not points:
        return 0.0
    if x <= points[0][0]:
        return float(points[0][1])
    for i in range(1, len(points)):
        x0, y0 = points[i - 1]
        x1, y1 = points[i]
        if x <= x1:
            if x1 == x0:
                return float(y1)
            t = (x - x0) / (x1 - x0)
            return float(y0 + t * (y1 - y0))
    return float(points[-1][1])


def derive_item_stats(tg, curves: dict[int, list[list[float]]], spec: str) -> dict[int, int]:
    """Compute real Defense (1), Intellect (5), Discipline (6), Strength (7) for one equipped armor/ghost/artifact.
    Format: <eq_idx>:<grid>:<active_csv>:<roll8_hex>:<level>:<curve_offset>
    """
    parts = spec.split(":")
    if len(parts) < 6:
        return {}
    eq_idx = int(parts[0], 0)
    grid = int(parts[1], 0)
    active = {int(x) for x in parts[2].split(",") if x.strip()}
    roll_bytes = bytes.fromhex(parts[3]) if parts[3] else bytes(8)
    if len(roll_bytes) < 8:
        roll_bytes = roll_bytes.ljust(8, b"\x00")
    level = int(parts[4], 0)
    curve_off = int(parts[5], 0)
    eff_level = float(level) + max(-10.0, min(25.0, curve_off / 10.0))

    totals: dict[int, int] = {}
    if eq_idx in SLOT_STAT_SCALE and 1 in curves:
        totals[1] = int(round(interp_curve(curves[1], eff_level)))

    if grid == 0xFFFF or not active or eq_idx not in SLOT_STAT_SCALE:
        return totals

    scale = SLOT_STAT_SCALE[eq_idx]
    try:
        _, d, nodes = tg.read_grid(grid)
    except Exception:
        return totals

    random_idx = 0
    for n in nodes:
        s0, s1 = n["steps"], n["end"]
        steps_cnt = 1
        stat_lists: list[list[tuple[int, int, float, float]]] = []
        for p in range(s0, s1 - 8, 4):
            t = struct.unpack_from("<I", d, p)[0]
            if t == TAG_STEP_LIST and p >= 8:
                steps_cnt = int(struct.unpack_from("<Q", d, p - 8)[0])
            elif t == TAG_STAT_LIST and p >= 8:
                cnt = int(struct.unpack_from("<Q", d, p - 8)[0])
                entries = []
                for k in range(cnt):
                    _, fmin, fmax, packed = struct.unpack_from("<IffI", d, p + 8 + k * 16)
                    entries.append((packed & 0xFF, (packed >> 8) & 0xFF, fmin, fmax))
                stat_lists.append(entries)

        is_random_multi = steps_cnt > 1
        step_idx = (roll_bytes[random_idx % 8] % steps_cnt) if is_random_multi else 0
        if is_random_multi:
            random_idx += 1

        if n["index"] not in active or not stat_lists:
            continue
        chosen = stat_lists[step_idx] if step_idx < len(stat_lists) else stat_lists[0]
        for stat_idx, roll_slot, fmin, fmax in chosen:
            if stat_idx not in (5, 6, 7):
                continue
            weight = (fmin + (fmax - fmin) * (roll_bytes[roll_slot] / 255.0)) if roll_slot < 8 else fmin
            budget = interp_curve(curves.get(stat_idx, []), eff_level) * scale
            val = int(round(budget * weight))
            totals[stat_idx] = totals.get(stat_idx, 0) + val

    return totals


def load_talent_grid():
    path = SETUP / "d1-talent-grid.py"
    spec = importlib.util.spec_from_file_location("d1_talent_grid", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def parse_spec(spec: str):
    if ":" not in spec:
        return int(spec, 0), []
    g_str, nodes_str = spec.split(":", 1)
    grid = int(g_str, 0)
    nodes = [int(x) for x in nodes_str.split(",") if x.strip()]
    return grid, nodes


def dedup_perks(plist, limit: int) -> list[int]:
    out: list[int] = []
    seen: set[int] = set()
    for p in plist:
        if p != 256 and p not in seen and len(out) < limit:
            seen.add(p)
            out.append(p)
    return out


def perks_for_spec(tg, spec: str | None, limit: int) -> list[int]:
    if not spec:
        return []
    g, active = parse_spec(spec)
    if g == 0xFFFF or not active:
        return []
    try:
        return dedup_perks(tg.abilities(g, active)["perks"], limit)
    except Exception:
        return []


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--subclass", default=None)
    ap.add_argument("--primary", default=None)
    ap.add_argument("--special", default=None)
    ap.add_argument("--heavy", default=None)
    ap.add_argument("--item", action="append", default=[])
    ap.add_argument("--stat-item", action="append", default=[])
    args = ap.parse_args()

    tg = load_talent_grid()
    curves = load_stat_curves()
    slots = None
    char_perks_raw: list[int] = []

    if args.subclass:
        g, active = parse_spec(args.subclass)
        if g != 0xFFFF:
            res = tg.abilities(g, active)
            slots = res["slots"]
            char_perks_raw.extend(res["perks"])

    for spec in args.item:
        char_perks_raw.extend(perks_for_spec(tg, spec, 32))

    char_stats: dict[str, int] = {}
    if args.stat_item:
        agg: dict[int, int] = {1: 0, 5: 0, 6: 0, 7: 0}
        for spec in args.stat_item:
            for k, v in derive_item_stats(tg, curves, spec).items():
                agg[k] = agg.get(k, 0) + v
        char_stats = {str(k): int(v) for k, v in agg.items()}

    out = {
        "ok": True,
        "slots": slots,
        "char_perks": dedup_perks(char_perks_raw, 32),
        "primary_perks": perks_for_spec(tg, args.primary, 16),
        "special_perks": perks_for_spec(tg, args.special, 16),
        "heavy_perks": perks_for_spec(tg, args.heavy, 16),
        "char_stats": char_stats,
    }
    print(json.dumps(out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
