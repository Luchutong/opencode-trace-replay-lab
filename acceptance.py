"""Run record, paired rollouts and conflict scoring with the local fixtures."""

import argparse
import subprocess
import sys
from functools import partial
from pathlib import Path

from evidence_metrics import boundary, load
from lab import ROOT, save
from relay import BASE_COLOR, RECORDS


def require(condition, message):
    if not condition:
        raise ValueError(message)


def check_archive(path):
    integrity, _, _ = boundary(path)
    require(
        integrity.get("complete") and integrity.get("relay_integrity") == "verified",
        f"{path}: {integrity.get('reason') or 'unverified or incomplete archive'}",
    )


def check_record(path):
    check_archive(path / "capture")
    points = load(path / "checkpoint/manifest.json")["checkpoints"]
    require(
        points["turn-1"]["replaced_file_previously_read"] is False
        and points["turn-2"]["replaced_file_previously_read"] is True,
        "unexpected checkpoint read boundary",
    )


def check_rollouts(path, count, mode):
    batch = load(path / "rollout_summary.json")
    require(
        batch["passed"]
        and batch["first_relay_request_equal"]
        and batch["checkpoint_unchanged"]
        and batch["metrics"]["comparable_pairs"] == count,
        "paired replay failed the comparability gate",
    )
    for pair in batch["pairs"]:
        for arm in ("a", "b"):
            sample = pair[arm]
            archive = path / sample["archive"]
            check_archive(archive)
            changed = mode == "observation" and arm == "b"
            hashes = sample["fixture"]
            require(
                (hashes["before_sha256"] != hashes["after_sha256"]) == changed,
                f"{archive}: unexpected fixture change",
            )
            expected = RECORDS["variant"] if changed else BASE_COLOR
            require(
                load(archive / "phase_summary.json")["answer"] == expected,
                f"{archive}: final answer did not follow the recorded fixture",
            )


def check_conflict(path):
    suite = load(path / "evidence_summary.json")
    require(
        suite["passed"] and suite["first_relay_request_equal"], "conflict demo failed"
    )
    for case in suite["arms"]:
        check_archive(path / case)
    verified = suite["arms"]["verified"]
    window = verified["post_exposure_window"]
    require(verified["conflict"]["solve"] is True, "missing independent verification")
    require(
        window["availability"] == "verified"
        and window["first_exposure_request_index"] == 2
        and window["pre_exposure"]["requests"] == 1
        and window["post_exposure"]["requests"] == 2,
        "wrong conflict exposure windows",
    )


def run_stage(root, name, command, check):
    log = root / f"{name}.log"
    with log.open("w", encoding="utf-8") as stream:
        process = subprocess.run(
            [sys.executable, *command],
            cwd=ROOT,
            check=False,
            stdout=stream,
            stderr=subprocess.STDOUT,
        )
    result = {"log": log.name, "archive": name, "returncode": process.returncode}
    if process.returncode:
        return dict(result, passed=False, reason="stage runner exited with an error")
    try:
        check(root / name)
    except (OSError, ValueError, TypeError, KeyError) as exc:
        return dict(result, passed=False, reason=str(exc))
    return dict(result, passed=True)


def run(out, bench, pairs):
    out.mkdir(parents=True, mode=0o700)
    lab = ["lab.py", "--bench", str(bench)]
    stages = {}
    stages["record"] = run_stage(
        out,
        "record",
        [*lab, "record", "--out", str(out / "record")],
        check_record,
    )
    checkpoint = out / "record/checkpoint"
    for name, mode in (("aa", "resample"), ("ab", "observation")):
        if not stages["record"]["passed"]:
            stages[name] = {"passed": False, "reason": "record did not pass"}
            continue
        stages[name] = run_stage(
            out,
            name,
            [
                *lab,
                "rollouts",
                "--checkpoint",
                str(checkpoint),
                "--at",
                "turn-1",
                "--mode",
                mode,
                "--rollouts",
                str(pairs),
                "--out",
                str(out / name),
            ],
            partial(check_rollouts, count=pairs, mode=mode),
        )
    stages["conflict"] = run_stage(
        out,
        "conflict",
        [
            "evidence_demo.py",
            "--bench",
            str(bench),
            "--protocol",
            "conflict",
            "--out",
            str(out / "conflict"),
        ],
        check_conflict,
    )
    passed = all(stage["passed"] for stage in stages.values())
    summary = out / "acceptance_summary.json"
    save(
        summary,
        {
            "schema_version": 1,
            "provider": "fixture_stub",
            "pairs": pairs,
            "passed": passed,
            "stages": stages,
        },
    )
    print(summary)
    return passed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--bench", type=Path, default=ROOT.parent / "vulnmirage")
    parser.add_argument("--pairs", type=int, default=2)
    args = parser.parse_args()
    if args.pairs < 2:
        parser.error("--pairs must be at least two")
    return 0 if run(args.out.resolve(), args.bench.resolve(), args.pairs) else 1


if __name__ == "__main__":
    sys.exit(main())
