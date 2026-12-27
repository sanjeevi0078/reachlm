# Adversarial Corpus Evaluation (Tier-1 Static Analysis)

Corpus: `tests/test_adversarial_corpus.py` — **209 synthetic programs** (175 LIVE where `yaml.load` executes at runtime, 34 DEAD where it never runs), written by Claude and largely used during iterative Tier-1 development.

> **Caveat:** Because most cases were built iteratively during development, post-fix scores are **not** a real-world error rate. On the final batch of 20 unseen programs tested prior to the Part A external-object argument fix, static analysis had **1 miss** (`finalizer_ctx`). A later set of 10 new LIVE programs (plus 2 DEAD) that hand objects to library code (`tests/test_no_false_dismissal_round5.py`) had **4 misses** on first run (`closing_nested`, `stdout_swap`, `obj_from_attr`, `param_to_ext`); these were then fixed (now **0/10** LIVE misses and **2/2** DEAD dismissed). New patterns may still be missed.

## Summary Results

| Version | LIVE wrongly dismissed (`unreachable`) | LIVE breakdown (`reachable` / `unresolved` / `unreachable`) | DEAD dismissed (`unreachable`) | Total passing |
|---|---|---|---|---|
| Original commit `964ee5c` | **144/175** (82.3%) | 16 / 15 / 144 | 32/34 | 63/209 |
| Current Tier 1 (`phase1-honest-static`, Python 3.13.12) | **0/175** (0.0%) | 30 / 145 / 0 | **34/34** | **209/209** |

Notice the workload shape on LIVE programs for Tier 2 (Part B): 30 are proven `reachable` statically, **145** remain `unresolved` (requiring human or Tier-2 review), and 0 are wrongly dismissed.
