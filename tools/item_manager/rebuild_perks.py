#!/usr/bin/env python3
"""Collect active subclass ability rows, step-selected sandbox perks (0x798..0x838), and
derived armor character stats (Defense=1, Intellect=5, Discipline=6, Strength=7) from
owned 56578 talent grids and ps4/fixtures/56578/items/stat-curves.json.

Spec formats:
  --subclass / --primary / --special / --heavy / --item:
      <grid>:<active_csv>[:<roll8_hex>]
  --stat-item:
      <eq_idx>:<grid>:<active_csv>:<roll8_hex>:<level>:<curve_offset>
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

TAG_STEP_LIST = 0x808016DE
TAG_STAT_LIST = 0x80801787
TAG_PERK_LIST = 0x80804628


def load_stat_curves() -> tuple[dict[int, list[list[float]]], dict[int, dict[int, float]]]:
    """Load stat curves and per-slot stat weight fractions directly from stat-curves.json.
    In stat-curves.json, each slot_weights entry is [slot_key, weight] where equipment index
    is (slot_key >> 8) (e.g. 257>>8=1 Helm, 513>>8=2 Gauntlets, 768>>8=3 Chest, 1024>>8=4 Legs,
    1280>>8=5 Class Item, 2816>>8=11 Ghost, 4096>>8=16 Artifact).
    """
    curves: dict[int, list[list[float]]] = {}
    slot_scales: dict[int, dict[int, float]] = {}
    try:
        data = json.loads(STAT_CURVES_PATH.read_text(encoding="utf-8"))
        for row in data.get("data", []):
            idx = int(row["index"])
            if row.get("points"):
                curves[idx] = row["points"]
            sw = row.get("slot_weights") or []
            if sw:
                total = float(sum(int(w) for _, w in sw))
                if total > 0.0:
                    slot_scales[idx] = {int(k) >> 8: float(w) / total for k, w in sw}
    except Exception:
        pass
    return curves, slot_scales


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


def load_talent_grid():
    path = SETUP / "d1-talent-grid.py"
    spec = importlib.util.spec_from_file_location("d1_talent_grid", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def parse_roll_hex(roll_hex: str) -> bytes:
    raw = bytes.fromhex(roll_hex) if roll_hex else bytes(8)
    return raw.ljust(8, b"\x00")[:8]


def parse_spec(spec: str) -> tuple[int, list[int], bytes]:
    parts = spec.split(":")
    grid = int(parts[0], 0)
    nodes = [int(x) for x in parts[1].split(",") if x.strip()] if len(parts) > 1 else []
    roll = parse_roll_hex(parts[2]) if len(parts) > 2 else bytes(8)
    return grid, nodes, roll


def dedup_perks(plist: list[int], limit: int) -> list[int]:
    out: list[int] = []
    seen: set[int] = set()
    for p in plist:
        if p != 256 and p not in seen and len(out) < limit:
            seen.add(p)
            out.append(p)
    return out


def perks_for_spec(tg, spec: str | None, limit: int) -> list[int]:
    """Collect sandbox perk indices from active nodes, selecting only the active step's
    0x80804628 perk list when a random multi-step node has per-step perk lists.
    """
    if not spec:
        return []
    g, active_list, roll_bytes = parse_spec(spec)
    if g == 0xFFFF or not active_list:
        return []
    active = set(active_list)
    _, d, nodes = tg.read_grid(g)

    collected: list[int] = []
    random_idx = 0
    for n in nodes:
        s0, s1 = n["steps"], n["end"]
        steps_cnt = 1
        perk_lists: list[list[int]] = []
        for p in range(s0, s1 - 8, 4):
            t = struct.unpack_from("<I", d, p)[0]
            if t == TAG_STEP_LIST and p >= 8:
                steps_cnt = int(struct.unpack_from("<Q", d, p - 8)[0])
            elif t == TAG_PERK_LIST and p >= 8:
                cnt = int(struct.unpack_from("<Q", d, p - 8)[0])
                if 0 < cnt < 64 and p + 8 + cnt * 2 <= s1:
                    perks = list(struct.unpack_from(f"<{cnt}H", d, p + 8))
                    perk_lists.append(perks)

        is_random_multi = steps_cnt > 1
        step_idx = (roll_bytes[random_idx % 8] % steps_cnt) if is_random_multi else 0
        if is_random_multi:
            random_idx += 1

        if n["index"] not in active or not perk_lists:
            continue
        if is_random_multi and len(perk_lists) == steps_cnt:
            collected.extend(perk_lists[step_idx])
        elif len(perk_lists) == 1:
            collected.extend(perk_lists[0])
        elif step_idx < len(perk_lists):
            collected.extend(perk_lists[step_idx])
        else:
            collected.extend(perk_lists[0])

    return dedup_perks(collected, limit)


def derive_item_stats(
    tg,
    curves: dict[int, list[list[float]]],
    slot_scales: dict[int, dict[int, float]],
    spec: str,
) -> dict[int, int]:
    """Compute Defense (1), Intellect (5), Discipline (6), Strength (7) for one equipped
    armor/ghost/artifact using stat-curves.json slot_weights and 0x80801787 grid stat records.
    Format: <eq_idx>:<grid>:<active_csv>:<roll8_hex>:<level>:<curve_offset>
    """
    parts = spec.split(":")
    if len(parts) < 6:
        return {}
    eq_idx = int(parts[0], 0)
    grid = int(parts[1], 0)
    active = {int(x) for x in parts[2].split(",") if x.strip()}
    roll_bytes = parse_roll_hex(parts[3])
    level = int(parts[4], 0)
    curve_off = int(parts[5], 0)
    eff_level = float(level) + max(-10.0, min(25.0, curve_off / 10.0))

    armor_slots = slot_scales.get(5, {})
    totals: dict[int, int] = {}
    if eq_idx in armor_slots and 1 in curves:
        totals[1] = int(round(interp_curve(curves[1], eff_level)))

    if grid == 0xFFFF or not active or eq_idx not in armor_slots:
        return totals

    _, d, nodes = tg.read_grid(grid)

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
            scale = slot_scales.get(stat_idx, {}).get(eq_idx, 0.0)
            if scale <= 0.0:
                continue
            weight = (fmin + (fmax - fmin) * (roll_bytes[roll_slot] / 255.0)) if roll_slot < 8 else fmin
            budget = interp_curve(curves.get(stat_idx, []), eff_level) * scale
            val = int(round(budget * weight))
            totals[stat_idx] = totals.get(stat_idx, 0) + val

    return totals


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
    curves, slot_scales = load_stat_curves()
    slots = None
    char_perks_raw: list[int] = []

    if args.subclass:
        g, active, _ = parse_spec(args.subclass)
        if g != 0xFFFF:
            res = tg.abilities(g, active)
            slots = res["slots"]
            char_perks_raw.extend(perks_for_spec(tg, args.subclass, 32))

    for spec in args.item:
        char_perks_raw.extend(perks_for_spec(tg, spec, 32))

    char_stats: dict[str, int] = {}
    if args.stat_item:
        agg: dict[int, int] = {1: 0, 5: 0, 6: 0, 7: 0}
        for spec in args.stat_item:
            for k, v in derive_item_stats(tg, curves, slot_scales, spec).items():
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
    try:
        sys.exit(main())
    except Exception as exc:
        print(f"rebuild_perks: {exc}", file=sys.stderr)
        sys.exit(1)
