#!/usr/bin/env python3
"""Unit and live stdio-rpc tests for official/model-fingerprint plugin (Spec 06)."""

from __future__ import annotations

import json
import pathlib
import subprocess
import sys
import unittest

PLUGIN_DIR = pathlib.Path(__file__).resolve().parent.parent / "plugins" / "model-fingerprint"
sys.path.insert(0, str(PLUGIN_DIR))

import probes  # noqa: E402
import server  # noqa: E402


class ModelFingerprintProbesTests(unittest.TestCase):
    def test_canonicalize_single_token_multilingual(self) -> None:
        self.assertEqual(probes.canonicalize_single_token("42", "num100"), ("valid", "42"))
        self.assertEqual(probes.canonicalize_single_token("四十二", "num100"), ("valid", "42"))
        self.assertEqual(probes.canonicalize_single_token("٤٢", "num100"), ("valid", "42"))
        self.assertEqual(probes.canonicalize_single_token("<think>hmm</think> 73", "num100"), ("valid", "73"))
        self.assertEqual(probes.canonicalize_single_token("蓝色", "color"), ("valid", "blue"))
        self.assertEqual(probes.canonicalize_single_token("正面", "coin"), ("valid", "heads"))
        self.assertEqual(probes.canonicalize_single_token("", "num100"), ("empty", ""))

    def test_jsd_base2_bounds(self) -> None:
        same = {"42": 8, "73": 2}
        self.assertAlmostEqual(probes.compute_jsd_base2(same, same), 0.0, places=6)
        disjoint_a = {"42": 10}
        disjoint_b = {"7": 10}
        self.assertAlmostEqual(probes.compute_jsd_base2(disjoint_a, disjoint_b), 1.0, places=6)

    def test_iq_seed_determinism_and_grading(self) -> None:
        t1 = probes.generate_iq_tasks(123456)
        t2 = probes.generate_iq_tasks(123456)
        t3 = probes.generate_iq_tasks(654321)
        self.assertEqual(t1, t2)
        self.assertNotEqual(t1, t3)
        self.assertEqual(len(t1), 6)
        for task in t1:
            exp = task["expected"]
            ans = json.dumps(exp) if isinstance(exp, dict) else str(exp)
            self.assertTrue(probes.grade_iq_response(ans, task), f"Failed grading {task['probe_id']}")
            self.assertFalse(probes.grade_iq_response("WRONG_ANSWER_XYZ", task))

    def test_score_verified_and_drift_and_iq_drop(self) -> None:
        seed = 98765
        plan = probes.build_probe_plan({"target_key": "ext:grok/m1", "target_kind": "direct", "mode": "quick", "seed": seed})
        tasks = {t["probe_id"]: t for t in probes.generate_iq_tasks(seed)}

        good_samples = []
        for p in plan["probes"]:
            for _ in range(p["repeat"]):
                if p["layer"] == "L1_jsd":
                    txt = "42" if "num100" in p["probe_id"] else ("blue" if "color" in p["probe_id"] else "heads")
                else:
                    exp = tasks[p["probe_id"]]["expected"]
                    txt = json.dumps(exp) if isinstance(exp, dict) else str(exp)
                good_samples.append({
                    "probe_id": p["probe_id"],
                    "layer": p["layer"],
                    "text": txt,
                    "ok": True,
                    "served_model": "m1",
                    "usage": {"tokens_in": 30, "tokens_out": 5, "reasoning_tokens": 0},
                    "has_thinking_tag": False,
                    "duration_ms": 120,
                })

        first = probes.score_probe_samples({
            "plan_id": plan["plan_id"],
            "seed": seed,
            "target_kind": "direct",
            "declared_model": "m1",
            "baseline": None,
            "samples": good_samples,
        })
        self.assertEqual(first["verdict"], "verified")
        self.assertIsNotNone(first["new_baseline"])
        self.assertEqual(first["layers"]["iq_canary"]["pass_rate"], 1.0)

        # Now simulate stealth swap: shifted distribution + different served_model
        swapped_samples = []
        for s in good_samples:
            ns = dict(s)
            ns["served_model"] = "cheap-mini-v1"
            if ns["layer"] == "L1_jsd":
                ns["text"] = "7" if "num100" in ns["probe_id"] else ("red" if "color" in ns["probe_id"] else "tails")
            swapped_samples.append(ns)
        swapped = probes.score_probe_samples({
            "plan_id": plan["plan_id"],
            "seed": seed,
            "target_kind": "direct",
            "declared_model": "m1",
            "baseline": first["new_baseline"],
            "samples": swapped_samples,
        })
        self.assertEqual(swapped["verdict"], "suspected_swap")
        self.assertGreater(swapped["layers"]["jsd_drift"]["mean_jsd"], 0.35)

        # Now simulate IQ drop
        dumb_samples = []
        for s in good_samples:
            ns = dict(s)
            if ns["layer"] == "L2_iq":
                ns["text"] = "idk"
            dumb_samples.append(ns)
        iq_drop = probes.score_probe_samples({
            "plan_id": plan["plan_id"],
            "seed": seed,
            "target_kind": "direct",
            "declared_model": "m1",
            "baseline": first["new_baseline"],
            "samples": dumb_samples,
        })
        self.assertEqual(iq_drop["verdict"], "iq_drop")

    def test_group_target_never_false_swaps(self) -> None:
        seed = 4242
        plan = probes.build_probe_plan({"target_key": "group:pi/pi-worker", "target_kind": "group", "mode": "quick", "seed": seed})
        tasks = {t["probe_id"]: t for t in probes.generate_iq_tasks(seed)}
        samples = []
        for p in plan["probes"]:
            for i in range(p["repeat"]):
                if p["layer"] == "L1_jsd":
                    txt = "42" if "num100" in p["probe_id"] else ("blue" if "color" in p["probe_id"] else "heads")
                else:
                    exp = tasks[p["probe_id"]]["expected"]
                    txt = json.dumps(exp) if isinstance(exp, dict) else str(exp)
                samples.append({
                    "probe_id": p["probe_id"],
                    "layer": p["layer"],
                    "text": txt,
                    "ok": True,
                    "served_model": "grok-4.7" if i % 2 == 0 else "deepseek-v4",
                    "usage": {"tokens_in": 32},
                })
        res = probes.score_probe_samples({
            "plan_id": plan["plan_id"],
            "seed": seed,
            "target_kind": "group",
            "declared_model": "magpie/group/worker",
            "baseline": None,
            "samples": samples,
        })
        self.assertEqual(res["verdict"], "opaque_mixture")

    def test_live_stdio_rpc_roundtrip(self) -> None:
        reqs = [
            {"jsonrpc": "2.0", "id": 1, "method": "plugin/handshake", "params": {"ao_version": "3.5.0", "protocol_version": "2.1"}},
            {"jsonrpc": "2.0", "id": 2, "method": "plugin/probe_plan", "params": {"target_key": "ext:grok/m1", "target_kind": "direct", "mode": "iq", "seed": 77}},
            {"jsonrpc": "2.0", "id": 3, "method": "plugin/score_probe", "params": {"plan_id": "fp-77-iq", "seed": 77, "target_kind": "direct", "samples": []}},
        ]
        payload = "\n".join(json.dumps(r) for r in reqs) + "\n"
        proc = subprocess.run(
            [sys.executable, str(PLUGIN_DIR / "server.py")],
            input=payload,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=10,
            check=True,
        )
        lines = [json.loads(ln) for ln in proc.stdout.strip().splitlines()]
        self.assertEqual(len(lines), 3)
        self.assertEqual(lines[0]["result"]["protocol_version"], "2.1")
        self.assertEqual(lines[1]["result"]["estimated_calls"], 6)
        self.assertEqual(lines[2]["result"]["verdict"], "inconclusive")


if __name__ == "__main__":
    unittest.main()
