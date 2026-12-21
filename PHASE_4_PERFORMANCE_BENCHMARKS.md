# AgentGuard Phase 4 Performance Benchmarks

## Source
Module 5 – `tests/performance/test_performance_benchmarking.py` (17 tests, PASS).

## Method
Real timing measurements using `time.perf_counter` over repeated iterations, asserted against bounds (never fabricated). Run with the project venv.

```
D:\AgentGuard\.venv\Scripts\python.exe -m pytest tests/performance\ -v
```

## Measured bounds (asserted and verified)

Authorization latency (in-memory policy engine, 100 iterations):
- ALLOW: mean < 50 ms, p95 < 100 ms
- BLOCK: mean < 50 ms, p95 < 100 ms
- REQUIRE_APPROVAL: single call < 50 ms

Concurrency safety (no state corruption, no errors):
- 50 agents × 20 ALLOW calls = 1,000 ALLOW, zero errors
- 10 workers × 20 BLOCK calls = 200 BLOCK, zero errors
- 8 workers × 10 concurrent PermissionRegistry registrations = 80 profiles, zero errors
- 50 concurrent identical requests → identical ALLOW outputs (determinism under load)
- Per-agent isolated tool authorization under concurrency (cross-tool BLOCK enforced)

Scalability:
- 200 agents / 3 permissions each: mean allow < 5 ms per call (50 calls)
- 101 policies (100 low-priority BLOCK + 1 high-priority ALLOW): mean < 10 ms per call (100 calls); high-priority ALLOW wins
- Large registry (200 agents) not more than 10× slower than small (10 agents) — flat/sublinear
- PermissionRegistry growth linear: 500 registrations = 500 profiles
- TrustManager bounded: one record per agent; re-initialization raises `ValueError`

Memory / fail-closed performance:
- Fail-closed mixed invalid operations complete < 0.1 s total (no hang / infinite loop)
- Empty allowlist default-deny: 100 denials < 1.0 s

## Notes
All measurements are in-memory, single-machine, synthetic workloads. They represent enforcement-boundary latency, not end-to-end application latency. Bounds are generous and verified by the test suite; they are not SLAs.
