"""Small source replays with an instrumented compiler and no Lake dependencies."""

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import replay_clean_lean as clean  # noqa: E402


@pytest.fixture
def project(tmp_path, monkeypatch):
    root, src = tmp_path / "build", tmp_path / "lean"
    src.mkdir()
    ext = src / ".lake/packages/dep/.lake/build/lib/lean"
    ext.mkdir(parents=True)
    (ext / "Outside.olean").write_bytes(b"dependency")
    monkeypatch.setattr(clean, "BASE", root)
    monkeypatch.setattr(clean.build, "LEAN", src)
    monkeypatch.setattr(clean.build, "ROOT", tmp_path)
    monkeypatch.setattr(clean.replay, "LEAN", src)
    monkeypatch.setattr(clean.build, "module_file", lambda n: f"lean/{n}.lean")
    monkeypatch.setattr(clean.replay, "check_pins", lambda *_: None)
    monkeypatch.setattr(clean.state, "packages", lambda: {"dep": {}})
    monkeypatch.setattr(clean.build, "toolchain_path", lambda *_: Path(sys.executable))
    graph = {"A": [], "B": ["A"], "C": [], "D": ["A"], "Other": ["C"]}
    (src / "lakefile.toml").write_text(
        'weakLeanArgs = ["-M", "4096"]\n'
        + "".join(f'[[lean_lib]]\nname = "{n}"\n' for n in graph),
        encoding="utf-8",
    )
    for n in graph:
        (src / f"{n}.lean").write_text(f"-- {n}", encoding="utf-8")
    (src / "lean-toolchain").write_text("test", encoding="utf-8")
    (src / "lake-manifest.json").write_text("{}", encoding="utf-8")
    pins = {
        f"lean/{p.name}": {
            "sha256Lf": clean.sha256(
                clean.build.normalize_lf(p.read_bytes())
            ).hexdigest()
        }
        for p in src.iterdir()
        if p.is_file()
    }
    jobs = {
        "static": {"B": ["one", "one"], "C": ["two"], "D": ["three"]},
        "generated": [{"imports": ["Other"], "names": ["other"]}],
        "outsideRootDeclarations": {"one": ["B", "B"]},
    }
    plan = {
        "allPrerequisites": graph,
        "projectImports": graph,
        "serialOrder": ["C", "Other", "A", "B", "D"],
        "toolchain": "test",
        "sourcePins": pins,
        "queries": jobs,
    }
    ref = {
        "configurationSha256Lf": {
            f: pins[f]["sha256Lf"] for f in clean.build.CONFIG_FILES
        },
        "scanner": {"queryNamesRoundTripped": 4},
    }
    rows = {1: {"names": ["one"]}, 9: {"names": ["two"]}, 66: {"names": ["three"]}}
    reg = ("inventory", {"one": ["propext"], "two": [], "three": []})
    data = plan, ref, reg, rows, {"packages": {"dep": {}}}
    monkeypatch.setattr(clean, "inputs", lambda: data)
    monkeypatch.setattr(clean.replay, "current_support", lambda: {"prior": {"two": []}})
    tracked = {m: f"lean/{m}.lean" for m in sorted(graph, reverse=True)}
    monkeypatch.setattr(clean.build, "sources", lambda: (None, tracked))

    def inventory(paths, imports):
        assert list(paths) == sorted(graph, reverse=True)
        return None, jobs, ref["scanner"]

    monkeypatch.setattr(clean.build, "proof_inventory", inventory)
    calls = []

    def compile_one(exe, work, env, name, caps, generated, *, source_root):
        calls.append(name)
        assert work.is_relative_to(root) and source_root != src
        assert env["LEAN_PATH"].split(clean.replay.os.pathsep) == [
            str(work.resolve()),
            str(ext.resolve()),
        ]
        if generated:
            assert (work / f"{name}.lean").read_bytes() == (
                b"import Other\n#print axioms other\n"
            )
            assert (work / "Other.olean").is_file()
            names = ["other"]
        else:
            assert (source_root / f"{name}.lean").read_bytes() == (
                src / f"{name}.lean"
            ).read_bytes()
            assert all((work / f"{m}.olean").is_file() for m in graph[name])
            (work / f"{name}.olean").write_bytes(name.encode())
            names = jobs["static"].get(name, [])
        out = "".join(
            f"'{n}' depends on axioms: [propext]\n"
            if n == "one"
            else f"'{n}' does not depend on any axioms\n"
            for n in names
        )
        return out, [
            {
                "seconds": 0.1,
                "leanCapMiB": caps[0],
                "peakWorkingSetBytes": 90,
                "exitCode": 0,
                "warnings": 0,
            }
        ]

    monkeypatch.setattr(clean.replay, "compile_one", compile_one)
    return data, calls, ext


def test_partial_resume_and_full_schedule(project):
    (plan, _, _, _, _), calls, _ = project
    with pytest.raises(ValueError, match="Unbuilt module"):
        clean.run(1, True)
    first = clean.run(1)
    assert first["registeredRows"] == [1]
    assert first["summary"]["queries"] == 2 and first["summary"]["distinctNames"] == 1
    assert calls == ["A", "B"]
    assert clean.run(1, True) == first
    through = clean.run(8)
    assert calls == ["A", "B", "C", "D"]
    assert through["registeredRows"] == [1, 9, 66]
    assert through["scopedComparison"]["distinctNames"] == 3
    assert "supportingComparison" not in first
    assert through["supportingComparison"]["distinctNames"] == 1
    assert through["supportingComparison"]["alsoRegistered"] == 1
    assert not through["allTrackedProjectModules"]
    assert {47, 48} <= set(through["openChallenges"])
    full = clean.run()
    assert full["allTrackedProjectModules"]
    assert full["queryScheduleSha256"] == clean.fingerprint(plan["queries"])
    assert full["summary"] == {
        "compilerJobs": 6,
        "modules": 5,
        "distinctNames": 4,
        "queries": 5,
        "warnings": 0,
        "retries": 0,
        "serialSeconds": 0.6,
        "peakWorkingSetBytes": 90,
    }
    assert calls == ["A", "B", "C", "D", "Other", "GeneratedClosureQuery0000"]
    assert clean.run(None, True) == full
    clean.audit(first, 1)
    clean.audit(through, 8)
    clean.audit(full, None)
    assert len(calls) == 6


def test_failure_resumes_at_failed_job(project, monkeypatch):
    _, calls, _ = project
    ok = clean.replay.compile_one

    def stop_after_first(*args, **kwargs):
        if calls:
            raise RuntimeError("interrupted")
        return ok(*args, **kwargs)

    monkeypatch.setattr(clean.replay, "compile_one", stop_after_first)
    with pytest.raises(RuntimeError, match="interrupted"):
        clean.run(1)
    assert not (clean.BASE / "through-1.json").exists()
    assert len(list((clean.BASE / "objects").rglob("result.json"))) == 1
    monkeypatch.setattr(clean.replay, "compile_one", ok)
    clean.run(1)
    assert calls == ["A", "B"]


def test_source_change_invalidates_transitive_children_only(project):
    (plan, *_), calls, _ = project
    clean.run(8)
    calls.clear()
    path = clean.build.LEAN / "A.lean"
    path.write_bytes(b"-- new")
    with pytest.raises(ValueError, match="Changed input"):
        clean.run(8)
    plan["sourcePins"]["lean/A.lean"]["sha256Lf"] = clean.sha(path)
    clean.run(8)
    assert calls == ["A", "B", "D"]


def test_package_change_invalidates_all_and_shadow_is_rejected(project):
    _, calls, ext = project
    clean.run(1)
    (ext / "Outside.olean").write_bytes(b"replacement")
    clean.run(1)
    assert calls == ["A", "B", "A", "B"]
    (ext / "b.olean").write_bytes(b"shadow")
    with pytest.raises(ValueError, match="External copy of b"):
        clean.run(1)


def test_missing_audit_and_wrong_order_are_rejected(project):
    (plan, _, _, rows, _), _, _ = project
    plan["serialOrder"] = ["B", "A", "C", "D", "Other"]
    groups = clean.plan_groups(plan, rows)
    with pytest.raises(ValueError, match="Invalid prerequisite order"):
        clean.prioritized(plan, groups, 1)
    del plan["queries"]["static"]["C"]
    with pytest.raises(ValueError, match="No static audit in set 2"):
        clean.plan_groups(plan, rows)


def test_verify_rejects_damaged_artifacts_and_receipt_still_reconciles(project):
    receipt = clean.run(1)
    obj = next((clean.BASE / "objects").rglob("module.olean"))
    obj.write_bytes(b"damaged")
    with pytest.raises(ValueError, match="Changed output"):
        clean.run(1, True)
    clean.audit(receipt, 1)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("openChallenges", []),
        ("registeredRows", [1, 47]),
        ("prebuiltProjectImports", 1),
        ("allTrackedProjectModules", True),
        ("summary", {}),
        ("queryScheduleSha256", ""),
        ("sourcePins", {}),
        ("axioms", {"one": []}),
        ("axioms", {"one": ["sorryAx"]}),
        ("serialOrder", ["B", "A"]),
    ],
)
def test_published_receipt_scope_is_checked(project, field, value):
    receipt = clean.run(1)
    receipt[field] = value
    with pytest.raises(ValueError):
        clean.audit(receipt, 1)


def test_job_and_parent_digest_checks(project):
    receipt = clean.run(1)
    receipt["jobs"]["A"]["objects"][".olean"] = "0" * 64
    with pytest.raises(ValueError, match="different inputs"):
        clean.audit(receipt, 1)
    receipt = clean.run(1)
    receipt["jobs"]["B"]["runs"][0]["exitCode"] = 1
    with pytest.raises(ValueError, match="Failed or inconsistent"):
        clean.audit(receipt, 1)


def test_stale_registration_and_bad_run_are_rejected(project):
    (_, _, registration, *_), _, _ = project
    registration[1]["one"] = []
    with pytest.raises(ValueError, match="Exact axiom list changed for one"):
        clean.run(1)
    assert len(list((clean.BASE / "objects").rglob("result.json"))) == 1
    registration[1]["one"] = ["propext"]
    clean.run(1)
    meta = next((clean.BASE / "objects").rglob("result.json"))
    record = json.loads(meta.read_bytes())
    record["runs"][0]["warnings"] = 1
    meta.write_text(json.dumps(record), encoding="utf-8")
    with pytest.raises(ValueError, match="Invalid warning"):
        clean.run(1, True)


@pytest.mark.parametrize("channel", ["stdout", "stderr"])
def test_kernel_oom_uses_next_permitted_limit(monkeypatch, tmp_path, channel):
    seen = []

    class Child:
        def __init__(self, args, **_):
            seen.append(args[2])
            self.returncode = 1 if len(seen) == 1 else 0
            assert args[-1] == str(tmp_path / "source" / "A.lean")

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def communicate(self):
            if self.returncode == 0:
                return "", ""
            msg = "(kernel) excessive memory consumption detected"
            return (msg, "") if channel == "stdout" else ("", msg)

    monkeypatch.setattr(clean.replay.subprocess, "Popen", Child)
    monkeypatch.setattr(clean.replay, "peak_working_set", lambda _: 10)
    _, runs = clean.replay.compile_one(
        "lean", tmp_path, {}, "A", [2048, 4096], source_root=tmp_path / "source"
    )
    assert seen == ["2048", "4096"]
    assert [r["exitCode"] for r in runs] == [1, 0]


def test_separate_series_cannot_borrow_objects(project):
    _, calls, _ = project
    clean.run(1)
    with pytest.raises(ValueError, match="Unbuilt module"):
        clean.run(1, True, series="independent")
    clean.run(1, series="independent")
    clean.run(1, True, series="independent")
    assert calls == ["A", "B", "A", "B"]
    with pytest.raises(ValueError, match="Invalid series name"):
        clean.run(1, series="../elsewhere")


def pinned_result():
    check = clean.replay.ledger
    live = json.loads(check.LEDGER.read_bytes())
    registry = json.loads((check.ROOT / live["scopedInventory"]).read_bytes())
    return check, live, registry


def test_published_source_checkpoint():
    check, live, registry = pinned_result()
    check.check_source_checkpoint(live, registry)


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ("open", "challenge scope"),
        ("status", "challenge scope"),
        ("borrowed", "challenge scope"),
        ("unrelated", "challenge scope"),
        ("failed", "compilation totals"),
        ("warning", "compilation totals"),
        ("wrongAllowed", "dependencies differ"),
        ("badHash", "Changed proof evidence"),
    ],
)
def test_pinned_source_checkpoint_edits(tmp_path, change, message):
    check, live, registry = pinned_result()
    entry = live["cleanSourceCheckpoint"]
    result = json.loads((check.ROOT / entry["receipt"]).read_bytes())
    if change == "open":
        result["registeredRows"].extend([47, 48])
    elif change == "status":
        result["allTrackedProjectModules"] = True
    elif change == "borrowed":
        result["prebuiltProjectImports"] = 1
    elif change == "unrelated":
        result["scopedComparison"]["inventorySha256Lf"] = "0" * 64
    elif change == "failed":
        next(iter(result["jobs"].values()))["runs"][-1]["exitCode"] = 1
    elif change == "warning":
        result["summary"]["warnings"] += 1
    elif change == "wrongAllowed":
        registered = {n for group in registry["axiomGroups"] for n in group["names"]}
        name = next(iter(registered & result["axioms"].keys()))
        result["axioms"][name] = [] if result["axioms"][name] else ["propext"]
    raw = json.dumps(result).encode("utf-8")
    target = tmp_path / "receipt.json"
    target.write_bytes(raw)
    entry["receipt"] = str(target)
    if change != "badHash":
        entry["sha256Lf"] = clean.sha(target)
    with pytest.raises(ValueError, match=message):
        check.check_source_checkpoint(live, registry)


def test_supporting_names_add_source_work_without_changing_acceptance(
    project, monkeypatch
):
    (plan, ref, _, _, _), calls, _ = project
    plan["queries"]["static"]["Other"] = ["support"]
    ref["scanner"]["queryNamesRoundTripped"] = 5
    support = {"bounds": {"support": [], "two": []}, "other": {"support": []}}
    monkeypatch.setattr(clean.replay, "current_support", lambda: support)
    earlier = clean.run(7)
    assert "Other" not in calls
    assert "supportingComparison" not in earlier
    last = clean.run(8)
    assert calls.count("Other") == 1
    assert last["registeredRows"] == [1, 9, 66]
    assert last["scopedComparison"]["distinctNames"] == 3
    assert last["supportingComparison"]["distinctNames"] == 2
    assert last["supportingComparison"]["alsoRegistered"] == 1
    assert last["supportingComparison"] == clean.run()["supportingComparison"]
    clean.audit(last, 8)
    support["bounds"]["support"] = ["propext"]
    with pytest.raises(ValueError, match="Conflicting supporting"):
        clean.audit(last, 8)


def test_supporting_names_require_exact_dependencies(project, monkeypatch):
    monkeypatch.setattr(
        clean.replay, "current_support", lambda: {"prior": {"two": ["propext"]}}
    )
    with pytest.raises(ValueError, match="Conflicting supporting list for two"):
        clean.run(8)
    assert not (clean.BASE / "through-8.json").exists()


def test_supporting_names_require_a_scheduled_query(project, monkeypatch):
    monkeypatch.setattr(
        clean.replay, "current_support", lambda: {"prior": {"unknown": []}}
    )
    with pytest.raises(ValueError, match="No static audit in set 8"):
        clean.run(8)


@pytest.mark.parametrize(
    "change", ["order", "compiler", "source", "object", "earlierAnswer", "version"]
)
def test_resumed_checkpoint_preserves_original_evidence(tmp_path, change):
    check, live, registry = pinned_result()
    entry = live["cleanSourceCheckpoint"]
    result = json.loads((check.ROOT / entry["receipt"]).read_bytes())
    original = json.loads((check.ROOT / entry["previous"]["receipt"]).read_bytes())
    if change == "order":
        result["serialOrder"][:2] = result["serialOrder"][:2][::-1]
    elif change == "compiler":
        result["externalInputs"]["compilerSha256"] = "0" * 64
    elif change == "source":
        result["sourcePins"][next(iter(original["sourcePins"]))]["sha256Lf"] = "0" * 64
    elif change == "object":
        m = original["serialOrder"][0]
        result["jobs"][m]["objects"][".olean"] = "0" * 64
    elif change == "earlierAnswer":
        registered = {n for group in registry["axiomGroups"] for n in group["names"]}
        n = next(
            n for n, deps in original["axioms"].items() if deps and n not in registered
        )
        result["axioms"][n] = []
    elif change == "version":
        entry["previous"]["throughSet"] = entry["throughSet"]
    target = tmp_path / "receipt.json"
    target.write_bytes(json.dumps(result).encode())
    entry["receipt"] = str(target)
    entry["sha256Lf"] = clean.sha(target)
    with pytest.raises(ValueError, match="resumed prefix"):
        check.check_source_checkpoint(live, registry)


def test_priority_groups_preserve_the_prefix_and_selected_modules(project):
    (plan, *_), _, _ = project
    graph = plan["allPrerequisites"]
    groups = [([], [], {"A"})] * 7 + [([], [], set(graph))]
    order = clean.prioritized(plan, groups, 8, [["three"], ["one"]])
    assert order == ["A", "D", "B", "C", "Other"]
    assert order[:1] == clean.prioritized(plan, groups, 7)
    assert set(order) == set(clean.prioritized(plan, groups, 8))
    groups[-1] = ([], [], {"A", "C"})
    with pytest.raises(ValueError, match="Incomplete priority group"):
        clean.prioritized(plan, groups, 8, [["three"]])


def test_restored_answers_are_checked_before_later_compilations(project):
    (_, _, registration, *_), calls, _ = project
    clean.run(1)
    registration[1]["one"] = []
    with pytest.raises(ValueError, match="Exact axiom list changed for one"):
        clean.run(8)
    assert calls == ["A", "B"]
