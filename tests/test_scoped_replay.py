"""Exercise partial-cache, import and query boundaries using small synthetic plans."""

import copy
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import check_scoped_replay as scoped  # noqa: E402


def small():
    plan = {
        "projectImports": {"A": [], "B": ["A"], "C": [], "D": ["B"]},
        "serialOrder": ["A", "B", "C", "D"],
        "declarations": {"T.x": "B", "T.y": "D", "T.z": "C"},
    }
    rows = {1: {"names": ["T.x", "T.y"]}, 66: {"names": ["T.z", "T.x"]}}
    return plan, rows


def test_import_order_and_multiple_uses():
    plan, rows = small()
    assert scoped.ordered_modules(plan, rows) == ["A", "B", "C", "D"]
    assert scoped.query_batches(plan, rows, limit=2) == [
        (["B", "D"], ["T.x", "T.y"]),
        (["C"], ["T.z"]),
    ]
    plan["serialOrder"] = ["B", "C", "A", "D"]
    with pytest.raises(ValueError, match="Bad import order"):
        scoped.ordered_modules(plan, rows)


def test_partial_cache_invalidates_every_dependent(tmp_path, monkeypatch):
    plan, rows = small()
    order = scoped.ordered_modules(plan, rows)
    for m in "BCD":
        scoped.object_path(tmp_path, m).touch()
    graph = plan["projectImports"]
    assert scoped.partition(graph, order, tmp_path) == (["A", "B", "D"], ["C"])
    with pytest.raises(ValueError, match="depends on rebuilt"):
        scoped.check_partition(graph, order, ["A", "B"])
    scoped.object_path(tmp_path, "A").touch()
    monkeypatch.setattr(scoped, "REBUILD", {"B"})
    assert scoped.partition(graph, order, tmp_path) == (["B", "D"], ["A", "C"])
    with pytest.raises(ValueError, match="Missing square-free"):
        scoped.check_partition(graph, order, [])


def test_resume_requires_identical_inputs_and_assembled_objects(tmp_path):
    rebuilt = ["A", "B"]
    scoped.object_path(tmp_path, "A").write_bytes(b"compiled A")
    obj = tmp_path / "A.olean.private"
    obj.write_bytes(b"private")
    record = {"objects": scoped.object_hashes(tmp_path, "A")}
    compiled = {"A": record}
    progress = {"key": "id", "compiled": compiled}
    scoped.save(tmp_path / "progress.json", progress)
    assert scoped.restore(tmp_path, rebuilt, "id") == compiled
    with pytest.raises(ValueError, match="Different cached inputs"):
        scoped.restore(tmp_path, rebuilt, "other")
    with pytest.raises(ValueError, match="Incomplete resume prefix"):
        scoped.restore(tmp_path, ["B", "A"], "id")
    obj.write_bytes(b"changed")
    with pytest.raises(ValueError, match="Changed local object"):
        scoped.restore(tmp_path, rebuilt, "id")


def test_extra_olean_cannot_shadow_prebuilt_imports(tmp_path):
    scoped.object_path(tmp_path, "C").touch()
    with pytest.raises(ValueError, match="Unexpected local object"):
        scoped.restore(tmp_path, ["A"], "id")


def measured():
    return {
        "exitCode": 0,
        "peakWorkingSetBytes": 1234,
        "warnings": 0,
        "seconds": 2.5,
        "leanCapMiB": 2048,
    }


def evidence():
    plan, rows = small()
    jobs = scoped.query_batches(plan, rows)
    assert len(jobs) == 1
    roots, names = jobs[0]
    deps = {name: ["propext"] for name in names}
    query = {
        "querySha256Lf": scoped.sha256(
            scoped.query_source(roots, names).encode()
        ).hexdigest(),
        "axioms": copy.deepcopy(deps),
        "runs": [measured()],
    }
    record = {
        "prebuiltObjectsSha256": "1" * 64,
        "compiled": {"D": {"objects": {".olean": "2" * 64}, "runs": [measured()]}},
        "queries": [query],
    }
    return plan, rows, ("id", deps), scoped.ordered_modules(plan, rows), {}, record


def test_replay_does_not_claim_a_clean_project_build():
    report = scoped.validate(*evidence())
    assert report["summary"]["prebuiltModules"] == 3
    assert report["summary"]["rebuiltModules"] == 1
    assert report["summary"]["compilationSeconds"] == 5.0
    assert report["scopedComparison"]["distinctNames"] == 3
    assert not report["allTrackedProjectModules"]
    assert not report["nativeReleaseChecked"]
    assert not report["freshProjectSources"]


@pytest.mark.parametrize(
    "kind", ["changed", "omitted", "different", "extra", "removed"]
)
def test_scoped_replay_rejects_bad_query_results(kind):
    data = evidence()
    queries = data[-1]["queries"]
    job = queries[0]
    if kind == "changed":
        job["querySha256Lf"] = "0" * 64
    elif kind == "omitted":
        del job["axioms"]["T.y"]
    elif kind == "different":
        job["axioms"]["T.y"] = ["Quot.sound"]
    elif kind == "extra":
        job["axioms"]["T.extraneous"] = []
    else:
        queries.clear()
    with pytest.raises(ValueError):
        scoped.validate(*data)


def test_retries_require_a_failed_first_attempt_and_a_successful_last_attempt():
    failed = {**measured(), "exitCode": 1}
    retry = {**measured(), "leanCapMiB": 4096}
    scoped.check_runs([failed, retry])
    for series in ([], [failed], [retry], [measured(), retry], [failed, failed]):
        with pytest.raises(ValueError):
            scoped.check_runs(series)


def test_reference_schedule_tracks_the_recorded_numerical_bodies():
    assert scoped.reference_schedule() == (190, 32)


def test_reference_schedule_rejects_an_extra_proof(monkeypatch):
    original = scoped.inventory.lf

    def changed(path):
        source = original(path)
        if path.name == "RC4L1Z16Chunk10.lean":
            return source + b"\ntheorem extra : True := trivial\n"
        return source

    monkeypatch.setattr(scoped.inventory, "lf", changed)
    with pytest.raises(ValueError, match="Different numerical declarations"):
        scoped.reference_schedule()


def test_reference_body_removes_only_import_lines():
    old = b"import A\nimport B\n\ntheorem same : True := trivial\n"
    current = b"import C\n\ntheorem same : True := trivial\n"
    assert scoped.reference_body(old) == scoped.reference_body(current)
    assert scoped.reference_body(old) != scoped.reference_body(
        current.replace(b"same", b"changed")
    )


def test_only_independent_numbered_suffix_proofs_can_overlap():
    tasks = [f"CompressionSuffixAdmission{i:02d}" for i in range(1, 5)]
    graph = {name: ["CompressionConcreteSuffix"] for name in tasks}
    assert scoped.next_group(tasks, graph, 3) == tasks[:3]
    assert scoped.next_group(tasks, graph, 1) == tasks[:1]
    assert scoped.next_group(["Other", *tasks], graph, 3) == ["Other"]
    assert scoped.next_group([tasks[0], "Other", tasks[1]], graph, 3) == tasks[:1]
    compiled = {m: {"runs": [measured()], "group": tasks[:3]} for m in tasks[:3]}
    stats = scoped.parallel_stats(compiled, graph)
    assert stats == {
        "maximumConcurrentCompilers": 3,
        "parallelBatches": 1,
        "maxBatchSumOfProcessPeaksBytes": 3702,
    }
    compiled[tasks[2]].pop("group")
    with pytest.raises(ValueError, match="Inconsistent parallel batch"):
        scoped.parallel_stats(compiled, graph)
    graph[tasks[2]].append(tasks[0])
    with pytest.raises(ValueError, match="no longer independent"):
        scoped.next_group(tasks, graph, 3)
    with pytest.raises(ValueError, match="Unsupported concurrency"):
        scoped.next_group(tasks, graph, 4)


def test_changed_source_requires_all_transitive_importers():
    plan, _ = small()
    assert scoped.changed_dependencies(
        plan["projectImports"], plan["serialOrder"], {"A"}
    ) == ["A", "B", "D"]
    assert scoped.changed_dependencies(
        plan["projectImports"], plan["serialOrder"], {"C"}
    ) == ["C"]


def test_reuse_needs_exact_unchanged_objects_and_rebuilt_closure(monkeypatch):
    prior = {
        "compiled": {"A": {"object": "prior"}, "B": {"object": "another"}},
        "prebuiltObjectsSha256": "pin",
    }
    proof = {"fromCommit": "abc", "recompiled": ["B"]}
    monkeypatch.setattr(
        scoped, "earlier_inputs", lambda commit, plan: ({"evidence": prior}, proof)
    )
    current = copy.deepcopy(prior)
    current["reuse"] = copy.deepcopy(proof)
    current["compiled"]["B"]["object"] = "new"
    scoped.check_reuse({}, current)
    for field in ("pin", "object", "subset"):
        broken = copy.deepcopy(current)
        if field == "pin":
            broken["prebuiltObjectsSha256"] = "other"
        elif field == "object":
            broken["compiled"]["A"]["object"] = "different"
        else:
            broken["reuse"]["recompiled"] = []
        with pytest.raises(ValueError):
            scoped.check_reuse({}, broken)


def test_reference_must_be_a_commit():
    with pytest.raises(ValueError, match="full Git commit"):
        scoped.earlier_inputs("HEAD", {})


@pytest.mark.parametrize(
    "stem",
    [
        "squarefree-yun-execution-work63-proofs",
        "polynomial-checked-ddf-edf-execution-trace63-proofs",
    ],
)
def test_all_checked_polynomial_names_have_recorded_axioms(stem):
    entry = scoped.inventory.ordered.load(stem)
    pins = entry["sourceSha256Lf"]
    sources = {}
    for path, digest in pins.items():
        raw = scoped.inventory.lf(scoped.build.ROOT / path)
        assert scoped.sha256(raw).hexdigest() == digest
        if Path(path).stem.startswith("Audit"):
            sources[path] = raw.decode()
    assert len(sources) == 1
    code = next(iter(sources.values()))
    types = {
        line.split()[1] for line in code.splitlines() if line.startswith("#check ")
    }
    printed = {
        line.split()[2]
        for line in code.splitlines()
        if line.startswith("#print axioms ")
    }
    assert set(entry["supplementaryQueries"]) == types - printed
    assert entry["axiomDependencies"].keys() == types | printed
    assert set(entry["theoremNames"]) <= types | printed
    used = {ax for deps in entry["axiomDependencies"].values() for ax in deps}
    assert used == set(entry["axiomDependencyUnion"]) <= scoped.replay.ALLOWED_AXIOMS
