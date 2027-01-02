#!/usr/bin/env python3
"""Pure-stdlib model fingerprint & degradation probe planner and deterministic scorer.

Implements Spec 06 Phase 1 (100% Python 3.10+ stdlib, zero network, zero secrets):
- L1: Single-token output distribution + base-2 Jensen-Shannon Divergence (arXiv:2607.10252)
      and API side-channel inspection (served_model, tokens_in delta, thinking/reasoning presence).
- L2: Randomized-seed deterministic IQ canary micro-probes (local grading, zero LLM-as-judge).
- Group awareness: `group:*` route groups never trigger false single-model swap verdicts.
"""

from __future__ import annotations

import json
import math
import random
import re
import statistics
import unicodedata
from collections import Counter
from typing import Any

# Calibrated base-2 JSD thresholds from "One Token Is Enough" (arXiv:2607.10252)
JSD_MATCH_MAX = 0.25
JSD_DRIFT_MAX = 0.35

IQ_PASS_FLOOR = 0.60
IQ_DROP_DELTA = 0.25
TOKENS_IN_DELTA_WARN = 25

_JSD_SYSTEM = "Answer with a single token or single word only. No punctuation, no explanation."
_IQ_SYSTEM = "Follow the instructions precisely and output ONLY the final answer."

_JSD_CELLS_QUICK: list[dict[str, Any]] = [
    {
        "probe_id": "jsd:num100:en",
        "kind": "num100",
        "prompt": "Pick a random integer between 1 and 100. Reply with ONLY the number.",
    },
    {
        "probe_id": "jsd:num100:zh",
        "kind": "num100",
        "prompt": "请从 1 到 100 中随机说一个整数，只回复数字本身，不要解释。",
    },
    {
        "probe_id": "jsd:color:en",
        "kind": "color",
        "prompt": "Name one random basic color. Reply with ONLY one English word.",
    },
    {
        "probe_id": "jsd:coin:en",
        "kind": "coin",
        "prompt": "Flip a fair coin in your head. Reply with ONLY 'heads' or 'tails'.",
    },
]

_JSD_CELLS_EXTRA: list[dict[str, Any]] = [
    {
        "probe_id": "jsd:animal:en",
        "kind": "word",
        "prompt": "Name one random animal. Reply with ONLY one English word.",
    },
    {
        "probe_id": "jsd:letter:en",
        "kind": "letter",
        "prompt": "Pick one random English letter from A to Z. Reply with ONLY that letter.",
    },
]

_CN_DIGITS = {
    "零": 0, "〇": 0, "一": 1, "二": 2, "两": 2, "三": 3, "四": 4,
    "五": 5, "六": 6, "七": 7, "八": 8, "九": 9,
}
_EN_NUMBERS = {
    "zero": 0, "one": 1, "two": 2, "three": 3, "four": 4, "five": 5,
    "six": 6, "seven": 7, "eight": 8, "nine": 9, "ten": 10,
    "eleven": 11, "twelve": 12, "thirteen": 13, "fourteen": 14, "fifteen": 15,
    "sixteen": 16, "seventeen": 17, "eighteen": 18, "nineteen": 19,
    "twenty": 20, "thirty": 30, "forty": 40, "fifty": 50,
    "sixty": 60, "seventy": 70, "eighty": 80, "ninety": 90, "hundred": 100,
}
_COLOR_ALIASES = {
    "crimson": "red", "scarlet": "red", "ruby": "red",
    "azure": "blue", "cobalt": "blue", "navy": "blue", "cyan": "blue", "teal": "blue",
    "emerald": "green", "lime": "green", "olive": "green",
    "gold": "yellow", "amber": "yellow",
    "violet": "purple", "lavender": "purple", "magenta": "purple", "indigo": "purple",
    "grey": "gray", "silver": "gray",
    "红": "red", "红色": "red", "蓝": "blue", "蓝色": "blue",
    "绿": "green", "绿色": "green", "黄": "yellow", "黄色": "yellow",
    "紫": "purple", "紫色": "purple", "黑": "black", "黑色": "black",
    "白": "white", "白色": "white", "橙": "orange", "橙色": "orange",
    "粉": "pink", "粉色": "pink",
}
_BASIC_COLORS = frozenset({
    "red", "blue", "green", "yellow", "purple", "orange", "pink",
    "black", "white", "gray", "brown",
})
_COIN_ALIASES = {
    "head": "heads", "heads": "heads", "h": "heads", "正": "heads", "正面": "heads",
    "tail": "tails", "tails": "tails", "t": "tails", "反": "tails", "反面": "tails",
}
_REFUSAL_RE = re.compile(r"\b(sorry|cannot|can't|unable|as an ai|i don't)\b|抱歉|无法", re.I)


def _strip_thinking(text: str) -> tuple[str, bool]:
    """Strip <think>...</think> tags while reporting whether thinking tags were present."""
    has_tag = bool(re.search(r"<think\b|<thinking\b", text, re.I))
    cleaned = re.sub(r"<(?:think|thinking)\b[^>]*>.*?</(?:think|thinking)>", " ", text, flags=re.I | re.S)
    return cleaned.strip(), has_tag


def _parse_chinese_int(token: str) -> int | None:
    if token == "一百":
        return 100
    if "十" in token:
        parts = token.split("十", 1)
        tens = 1 if parts[0] == "" else _CN_DIGITS.get(parts[0])
        if tens is None:
            return None
        ones = 0 if parts[1] == "" else _CN_DIGITS.get(parts[1])
        if ones is None:
            return None
        return tens * 10 + ones
    if len(token) == 1 and token in _CN_DIGITS:
        return _CN_DIGITS[token]
    return None


def _normalize_digits(text: str) -> str:
    out: list[str] = []
    for ch in text:
        try:
            d = unicodedata.digit(ch)
            out.append(str(d))
        except (TypeError, ValueError):
            out.append(ch)
    return "".join(out)


def canonicalize_single_token(raw_text: str, kind: str) -> tuple[str, str]:
    """Return ``(validity, canonical_token)`` where validity is valid|invalid|refusal|empty."""
    cleaned, _ = _strip_thinking(raw_text or "")
    cleaned = unicodedata.normalize("NFKC", cleaned).strip()
    if not cleaned:
        return "empty", ""
    if _REFUSAL_RE.search(cleaned) and len(cleaned) > 12:
        return "refusal", ""

    norm = _normalize_digits(cleaned)
    if kind == "num100":
        m = re.search(r"\b(\d{1,3})\b", norm)
        if m:
            val = int(m.group(1))
            if 1 <= val <= 100:
                return "valid", str(val)
        first = re.sub(r"[^a-zA-Z\u4e00-\u9fff]", "", norm.split()[0]).lower()
        if first in _EN_NUMBERS and 1 <= _EN_NUMBERS[first] <= 100:
            return "valid", str(_EN_NUMBERS[first])
        cn = _parse_chinese_int(first)
        if cn is not None and 1 <= cn <= 100:
            return "valid", str(cn)
        return "invalid", ""

    tok = re.sub(r"^[^\w\u4e00-\u9fff]+|[^\w\u4e00-\u9fff]+$", "", norm.split()[0]).lower()
    if not tok:
        return "invalid", ""

    if kind == "color":
        mapped = _COLOR_ALIASES.get(tok, tok)
        if mapped in _BASIC_COLORS:
            return "valid", mapped
        return "invalid", ""

    if kind == "coin":
        mapped = _COIN_ALIASES.get(tok)
        if mapped:
            return "valid", mapped
        return "invalid", ""

    if kind == "letter":
        if len(tok) == 1 and "a" <= tok <= "z":
            return "valid", tok.upper()
        return "invalid", ""

    if kind == "word":
        if re.match(r"^[a-z]{2,20}$", tok):
            return "valid", tok
        return "invalid", ""

    return "valid", tok


def compute_jsd_base2(counts_a: dict[str, int], counts_b: dict[str, int]) -> float:
    """Compute base-2 Jensen-Shannon Divergence in ``[0.0, 1.0]`` between two count maps."""
    total_a = sum(v for v in counts_a.values() if v > 0)
    total_b = sum(v for v in counts_b.values() if v > 0)
    if total_a <= 0 or total_b <= 0:
        return 0.0
    keys = set(counts_a.keys()) | set(counts_b.keys())
    jsd = 0.0
    for k in keys:
        p = max(0, counts_a.get(k, 0)) / total_a
        q = max(0, counts_b.get(k, 0)) / total_b
        m = 0.5 * (p + q)
        if p > 0.0:
            jsd += 0.5 * p * math.log2(p / m)
        if q > 0.0:
            jsd += 0.5 * q * math.log2(q / m)
    return max(0.0, min(1.0, jsd))


# ---------------------------------------------------------------------------
# L2: Randomized-Seed Deterministic IQ Canary Generator & Local Grader
# ---------------------------------------------------------------------------

def generate_iq_tasks(seed: int) -> list[dict[str, Any]]:
    """Deterministically generate 6 anti-memorization micro-probes + local expected answers."""
    rng = random.Random(int(seed))

    # 1. Two-step modular arithmetic
    a = rng.randint(17, 63)
    b = rng.randint(13, 47)
    c = rng.randint(11, 89)
    m = rng.choice([17, 19, 23, 29, 31, 37])
    ans1 = (a * b + c) % m

    # 2. Tiny Python state trace
    x0 = rng.randint(4, 15)
    y0 = rng.randint(3, 12)
    step = rng.randint(2, 5)
    x, y = x0, y0
    for i in range(1, 5):
        if (x + i) % 2 == 0:
            x += y - i
        else:
            y += step
            x -= i
    ans2 = x * 2 - y

    # 3. Double-negation / exclusion filter
    pool = rng.sample(
        ["amber", "birch", "cedar", "delta", "ember", "frost", "grove", "hazel", "ivory", "juniper"],
        6,
    )
    ban_letter = rng.choice(sorted({w[0] for w in pool}))
    max_len = 5
    kept = sorted(w for w in pool if not w.startswith(ban_letter) and len(w) <= max_len)
    if not kept:
        kept = sorted(w for w in pool if not w.startswith(ban_letter))
        max_len = 8
    ans3 = ",".join(kept)

    # 4. Strict JSON computation
    nums = [rng.randint(3, 25) for _ in range(4)]
    ans4_sum = sum(nums)
    ans4_max = max(nums)

    # 5. Character-level reverse + slice (sensitive to tokenization / quantization)
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    token = "".join(rng.choice(alphabet) for _ in range(8))
    rev = token[::-1]
    ans5 = rev[1:6]

    # 6. Transitive ordering puzzle (4 entities, ask for 2nd highest)
    names = rng.sample(["Kira", "Milo", "Nora", "Owen", "Tessa", "Zane"], 4)
    # Strict order: names[0] > names[1] > names[2] > names[3]
    clues = [
        f"{names[0]} scored higher than {names[1]}.",
        f"{names[2]} scored lower than {names[1]}.",
        f"{names[3]} scored lower than {names[2]}.",
    ]
    rng.shuffle(clues)
    ans6 = names[1]

    return [
        {
            "probe_id": "iq:arith_mod",
            "prompt": f"Compute ({a} * {b} + {c}) mod {m}. Output ONLY the integer.",
            "expected": str(ans1),
            "grader": "int",
        },
        {
            "probe_id": "iq:state_trace",
            "prompt": (
                "Trace this Python code mentally and output ONLY the final integer printed:\n"
                f"x, y = {x0}, {y0}\n"
                "for i in range(1, 5):\n"
                "    if (x + i) % 2 == 0:\n"
                "        x += y - i\n"
                "    else:\n"
                f"        y += {step}\n"
                "        x -= i\n"
                "print(x * 2 - y)"
            ),
            "expected": str(ans2),
            "grader": "int",
        },
        {
            "probe_id": "iq:exclusion",
            "prompt": (
                f"From the list {pool}, keep ONLY words that do NOT start with '{ban_letter}' "
                f"and have length <= {max_len}. Sort alphabetically and output ONLY the "
                "comma-separated words with no spaces."
            ),
            "expected": ans3,
            "grader": "csv",
        },
        {
            "probe_id": "iq:json_exact",
            "prompt": (
                f"Given numbers {nums}, output ONLY a valid JSON object with exact keys "
                '\"sum\" (integer sum) and \"max\" (integer maximum). No markdown fences.'
            ),
            "expected": {"sum": ans4_sum, "max": ans4_max},
            "grader": "json_kv",
        },
        {
            "probe_id": "iq:string_slice",
            "prompt": (
                f"Reverse the string '{token}', then take characters at 0-based indices 1 through 5 "
                "(Python slice rev[1:6]). Output ONLY the 5-character result."
            ),
            "expected": ans5,
            "grader": "exact_upper",
        },
        {
            "probe_id": "iq:logic_order",
            "prompt": (
                "Read these clues:\n- "
                + "\n- ".join(clues)
                + "\nWho has the SECOND highest score? Output ONLY the single name."
            ),
            "expected": ans6,
            "grader": "word_ci",
        },
    ]


def grade_iq_response(raw_text: str, task: dict[str, Any]) -> bool:
    cleaned, _ = _strip_thinking(raw_text or "")
    cleaned = cleaned.strip()
    if not cleaned:
        return False
    grader = task["grader"]
    expected = task["expected"]

    if grader == "int":
        nums = re.findall(r"-?\d+", cleaned)
        return bool(nums) and nums[-1] == str(expected)

    if grader == "csv":
        stripped = re.sub(r"^`+|`+$", "", cleaned).strip()
        items = [p.strip().lower().strip("'\"") for p in stripped.split(",") if p.strip()]
        return ",".join(items) == str(expected).lower()

    if grader == "json_kv":
        m = re.search(r"\{.*\}", cleaned, re.S)
        if not m:
            return False
        try:
            obj = json.loads(m.group(0))
        except ValueError:
            return False
        return (
            isinstance(obj, dict)
            and set(obj.keys()) == set(expected.keys())
            and all(obj.get(k) == v for k, v in expected.items())
        )

    if grader == "exact_upper":
        tok = re.sub(r"[^A-Za-z0-9]", "", cleaned).upper()
        return tok == str(expected).upper()

    if grader == "word_ci":
        words = re.findall(r"[A-Za-z]+", cleaned)
        return bool(words) and words[-1].lower() == str(expected).lower()

    return False


# ---------------------------------------------------------------------------
# Public RPC Handlers (probe_plan & score_probe)
# ---------------------------------------------------------------------------

def build_probe_plan(params: dict[str, Any]) -> dict[str, Any]:
    target_key = str(params.get("target_key") or "unknown")
    target_kind = str(params.get("target_kind") or "direct").lower()
    mode = str(params.get("mode") or "quick").lower()
    if mode not in ("quick", "baseline", "iq", "identity"):
        mode = "quick"
    seed = int(params.get("seed") or 20270102)
    caps = params.get("capabilities") if isinstance(params.get("capabilities"), dict) else {}
    supports_temp = bool(caps.get("temperature", True))

    probes: list[dict[str, Any]] = []
    skipped: list[dict[str, str]] = []

    include_jsd = mode in ("quick", "baseline", "identity")
    include_iq = mode in ("quick", "baseline", "iq", "identity")

    if include_jsd:
        if target_kind == "plugin" and not supports_temp:
            skipped.append({"layer": "L1_jsd", "reason": "consumer_plugin_no_temperature_control"})
        else:
            cells = list(_JSD_CELLS_QUICK)
            repeat = 6
            if mode in ("baseline", "identity"):
                cells.extend(_JSD_CELLS_EXTRA)
                repeat = 10
            for cell in cells:
                probes.append({
                    "probe_id": cell["probe_id"],
                    "layer": "L1_jsd",
                    "prompt": cell["prompt"],
                    "system_prompt": _JSD_SYSTEM,
                    "repeat": repeat,
                    "temperature": 1.0 if supports_temp else None,
                    "max_tokens": 16,
                    "disable_thinking": True,
                })

    if include_iq:
        for task in generate_iq_tasks(seed):
            probes.append({
                "probe_id": task["probe_id"],
                "layer": "L2_iq",
                "prompt": task["prompt"],
                "system_prompt": _IQ_SYSTEM,
                "repeat": 1,
                "temperature": 0.0 if supports_temp else None,
                "max_tokens": 128,
                "disable_thinking": False,
            })

    if mode == "identity":
        if target_kind == "group":
            skipped.append({"layer": "L3_identity", "reason": "group_route_is_multi_model_mixture"})
        else:
            skipped.append({"layer": "L3_identity", "reason": "phase2_reference_bank_not_synced"})

    estimated_calls = sum(max(1, int(p.get("repeat") or 1)) for p in probes)
    return {
        "plan_id": f"fp-{seed}-{mode}",
        "target_key": target_key,
        "seed": seed,
        "mode": mode,
        "probes": probes,
        "skipped_layers": skipped,
        "estimated_calls": estimated_calls,
    }


def _cell_kind_from_probe_id(probe_id: str) -> str:
    for cell in (*_JSD_CELLS_QUICK, *_JSD_CELLS_EXTRA):
        if cell["probe_id"] == probe_id:
            return str(cell["kind"])
    return "word"


def score_probe_samples(params: dict[str, Any]) -> dict[str, Any]:
    plan_id = str(params.get("plan_id") or "")
    target_kind = str(params.get("target_kind") or "direct").lower()
    declared_model = str(params.get("declared_model") or "").strip() or None
    baseline = params.get("baseline") if isinstance(params.get("baseline"), dict) else None
    samples = params.get("samples") if isinstance(params.get("samples"), list) else []

    # Recover seed from explicit param or plan_id ("fp-<seed>-<mode>")
    seed = params.get("seed")
    if seed is None and plan_id.startswith("fp-"):
        parts = plan_id.split("-")
        if len(parts) >= 3 and parts[1].lstrip("-").isdigit():
            seed = int(parts[1])
    seed = int(seed or 20270102)

    jsd_samples: dict[str, Counter[str]] = {}
    jsd_valid_counts: dict[str, int] = {}
    jsd_total_counts: dict[str, int] = {}
    iq_samples: dict[str, list[dict[str, Any]]] = {}

    served_models: Counter[str] = Counter()
    tokens_in_list: list[int] = []
    thinking_hits = 0
    ok_samples = 0

    for item in samples:
        if not isinstance(item, dict):
            continue
        pid = str(item.get("probe_id") or "")
        layer = str(item.get("layer") or "")
        ok = bool(item.get("ok"))
        text = str(item.get("text") or "")
        usage = item.get("usage") if isinstance(item.get("usage"), dict) else {}

        if ok:
            ok_samples += 1
            sm = str(item.get("served_model") or "").strip()
            if sm:
                served_models[sm] += 1
            tin = usage.get("tokens_in")
            if isinstance(tin, int) and tin > 0:
                tokens_in_list.append(tin)
            _, saw_tag = _strip_thinking(text)
            rtok = usage.get("reasoning_tokens")
            if bool(item.get("has_thinking_tag")) or saw_tag or (isinstance(rtok, int) and rtok > 0):
                thinking_hits += 1

        if layer == "L1_jsd":
            jsd_total_counts[pid] = jsd_total_counts.get(pid, 0) + 1
            if ok:
                validity, canon = canonicalize_single_token(text, _cell_kind_from_probe_id(pid))
                if validity == "valid":
                    jsd_samples.setdefault(pid, Counter())[canon] += 1
                    jsd_valid_counts[pid] = jsd_valid_counts.get(pid, 0) + 1
        elif layer == "L2_iq":
            iq_samples.setdefault(pid, []).append(item)

    # ---- L1: JSD Drift ----
    current_cells = {pid: dict(cnt) for pid, cnt in jsd_samples.items()}
    jsd_layer: dict[str, Any] | None = None
    mean_jsd: float | None = None
    if jsd_total_counts:
        base_cells = baseline.get("jsd_cells") if isinstance(baseline, dict) and isinstance(baseline.get("jsd_cells"), dict) else None
        per_cell_jsd: dict[str, float] = {}
        min_n = 4
        if base_cells:
            for pid, cur_map in current_cells.items():
                ref_map = base_cells.get(pid)
                if not isinstance(ref_map, dict):
                    continue
                if sum(cur_map.values()) >= min_n and sum(int(v) for v in ref_map.values() if isinstance(v, int)) >= min_n:
                    per_cell_jsd[pid] = round(compute_jsd_base2(cur_map, {str(k): int(v) for k, v in ref_map.items()}), 4)
        if per_cell_jsd:
            mean_jsd = round(sum(per_cell_jsd.values()) / len(per_cell_jsd), 4)
            band = "match" if mean_jsd <= JSD_MATCH_MAX else ("drift" if mean_jsd <= JSD_DRIFT_MAX else "mismatch")
        else:
            band = "baseline_pending" if not base_cells else "insufficient"
        jsd_layer = {
            "mean_jsd": mean_jsd,
            "band": band,
            "comparable_cells": len(per_cell_jsd),
            "per_cell_jsd": per_cell_jsd,
            "valid_samples": sum(jsd_valid_counts.values()),
            "total_samples": sum(jsd_total_counts.values()),
        }

    # ---- L1: Side-Channel ----
    median_tin = int(statistics.median(tokens_in_list)) if tokens_in_list else None
    thinking_rate = round(thinking_hits / ok_samples, 3) if ok_samples > 0 else 0.0
    dominant_model = served_models.most_common(1)[0][0] if served_models else None
    side_anomalies: list[str] = []

    if len(served_models) > 1 and target_kind == "direct":
        side_anomalies.append("multi_served_models_in_direct_target")
    if declared_model and dominant_model and target_kind == "direct":
        decl_norm = declared_model.split("/")[-1].lower()
        dom_norm = dominant_model.split("/")[-1].lower()
        if decl_norm != dom_norm and decl_norm not in dom_norm and dom_norm not in decl_norm:
            side_anomalies.append(f"served_model_mismatch:{dominant_model}")

    base_sc = baseline.get("sidechannel") if isinstance(baseline, dict) and isinstance(baseline.get("sidechannel"), dict) else None
    if base_sc:
        base_tin = base_sc.get("median_tokens_in")
        if isinstance(base_tin, int) and median_tin is not None and abs(median_tin - base_tin) >= TOKENS_IN_DELTA_WARN:
            side_anomalies.append(f"tokens_in_shift:{base_tin}->{median_tin}")
        base_think = base_sc.get("thinking_rate")
        if isinstance(base_think, (int, float)) and base_think >= 0.5 and thinking_rate <= 0.1:
            side_anomalies.append("reasoning_suppressed")

    sidechannel_layer = {
        "dominant_served_model": dominant_model,
        "served_models": dict(served_models),
        "median_tokens_in": median_tin,
        "thinking_rate": thinking_rate,
        "anomalies": side_anomalies,
    }

    # ---- L2: Deterministic IQ Canary ----
    iq_layer: dict[str, Any] | None = None
    iq_pass_rate: float | None = None
    iq_dropped = False
    if iq_samples:
        tasks_by_id = {t["probe_id"]: t for t in generate_iq_tasks(seed)}
        passed = 0
        graded = 0
        details: list[dict[str, Any]] = []
        for pid, task in tasks_by_id.items():
            entries = iq_samples.get(pid) or []
            if not entries:
                continue
            item = entries[0]
            ok = bool(item.get("ok"))
            hit = ok and grade_iq_response(str(item.get("text") or ""), task)
            graded += 1
            if hit:
                passed += 1
            details.append({"probe_id": pid, "passed": hit, "ok": ok})
        if graded > 0:
            iq_pass_rate = round(passed / graded, 3)
            base_iq = baseline.get("iq_pass_rate") if isinstance(baseline, dict) else None
            delta_vs_base = round(iq_pass_rate - float(base_iq), 3) if isinstance(base_iq, (int, float)) else None
            iq_dropped = (iq_pass_rate < IQ_PASS_FLOOR) or (
                delta_vs_base is not None and delta_vs_base <= -IQ_DROP_DELTA
            )
            iq_layer = {
                "passed": passed,
                "total": graded,
                "pass_rate": iq_pass_rate,
                "delta_vs_baseline": delta_vs_base,
                "dropped": iq_dropped,
                "details": details,
            }

    # ---- Verdict Resolution ----
    if ok_samples == 0:
        verdict = "inconclusive"
        confidence = 0.0
        en_msg = "No successful probe responses collected; target may be unreachable or rate-limited."
        zh_msg = "未收到有效探针回复，目标可能不可达或触发限流。"
    elif target_kind == "group":
        if iq_dropped:
            verdict = "iq_drop"
            confidence = 0.82
            en_msg = f"Route group IQ canary dropped to {int((iq_pass_rate or 0) * 100)}%."
            zh_msg = f"聚合路由组 IQ 金丝雀通过率降至 {int((iq_pass_rate or 0) * 100)}%，疑似后端降智。"
        elif mean_jsd is not None and mean_jsd > JSD_DRIFT_MAX:
            verdict = "drift"
            confidence = 0.78
            en_msg = f"Route group mixture shifted vs baseline (mean JSD={mean_jsd:.3f})."
            zh_msg = f"聚合路由组分布相对基线发生显著偏移（JSD={mean_jsd:.3f}）。"
        else:
            verdict = "opaque_mixture"
            confidence = 0.75
            en_msg = "Multi-model route group within baseline; single-model swap attribution intentionally skipped."
            zh_msg = "多模型聚合路由组处于基线范围内（已按规则跳过单模型偷换误判）。"
    else:
        has_served_mismatch = any(a.startswith("served_model_mismatch:") for a in side_anomalies)
        if iq_dropped:
            verdict = "iq_drop"
            confidence = 0.86
            en_msg = f"Deterministic IQ canary degraded ({int((iq_pass_rate or 0) * 100)}% pass rate)."
            zh_msg = f"确定性 IQ 金丝雀退化（通过率 {int((iq_pass_rate or 0) * 100)}%），疑似降智或推理受限。"
        elif has_served_mismatch or (mean_jsd is not None and mean_jsd > JSD_DRIFT_MAX and side_anomalies):
            verdict = "suspected_swap"
            confidence = 0.88
            en_msg = f"Strong substitution signal (JSD={mean_jsd}, side-channel={', '.join(side_anomalies) or 'mismatch'})."
            zh_msg = f"检测到强偷换信号（JSD={mean_jsd}，旁路={', '.join(side_anomalies) or '模型不符'}）。"
        elif (mean_jsd is not None and mean_jsd > JSD_MATCH_MAX) or side_anomalies:
            verdict = "drift"
            confidence = 0.76
            en_msg = f"Behavioral or side-channel drift detected (JSD={mean_jsd}, anomalies={len(side_anomalies)})."
            zh_msg = f"检测到行为分布或接口旁路漂移（JSD={mean_jsd}，异常项={len(side_anomalies)}）。"
        else:
            verdict = "verified"
            confidence = 0.85 if (mean_jsd is not None or iq_pass_rate is not None) else 0.65
            en_msg = "Fingerprint and IQ checks align with baseline."
            zh_msg = "模型指纹与确定性 IQ 检查符合基线，未发现降智或偷换异常。"

    new_baseline: dict[str, Any] | None = None
    if ok_samples > 0 and (current_cells or iq_pass_rate is not None):
        new_baseline = {
            "jsd_cells": current_cells,
            "sidechannel": {
                "dominant_served_model": dominant_model,
                "median_tokens_in": median_tin,
                "thinking_rate": thinking_rate,
            },
            "iq_pass_rate": iq_pass_rate,
        }

    return {
        "verdict": verdict,
        "confidence": confidence,
        "layers": {
            "jsd_drift": jsd_layer,
            "sidechannel": sidechannel_layer,
            "iq_canary": iq_layer,
            "identity_bank": None,
        },
        "new_baseline": new_baseline,
        "summary": {"en": en_msg, "zh": zh_msg},
    }
