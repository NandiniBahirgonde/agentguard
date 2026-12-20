from agentguard import bench


def test_core_benchmark_passes():
    results = bench.run()
    failures = [r for r in results if not r.passed]
    assert not failures, failures


def test_hard_set_runs_and_is_reported():
    s = bench.summarise(bench.run(hard=True))
    assert s["attacks_total"] >= 8  # misses are expected and documented, not asserted
