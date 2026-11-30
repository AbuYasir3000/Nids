"""Check the frozen NetraIDS release over its isolated localhost origin."""
import argparse
import csv
from datetime import datetime, timezone
from hashlib import file_digest, sha256
from io import StringIO
from importlib.metadata import version
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
from time import monotonic, sleep
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import Request, urlopen
from uuid import uuid4


def digest(path):
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def run(args):
    origin = urlsplit(args.url)
    assert origin.hostname == "127.0.0.1" and origin.scheme == "http", "Scratch requests must stay on loopback"

    def request(route, expected=200, *, method="GET", data=None, headers=None, as_json=True):
        assert route.startswith("/") and not route.startswith("//"), route
        message = Request(args.url.rstrip("/") + route, method=method, data=data, headers=headers or {})
        try:
            response = urlopen(message, timeout=12)
        except HTTPError as error:
            response = error
        with response:
            assert response.code == expected, (route, expected, response.code, response.read(200))
            assert response.headers.get("X-Request-ID"), (route, "Missing request ID")
            return json.load(response) if as_json else response.read()

    def await_ready():
        until = monotonic() + 45
        while monotonic() < until:
            try:
                ready = request("/readyz")
                if ready["status"] == "ready" and all(ready["checks"].values()):
                    return ready["checks"]
            except (URLError, TimeoutError, AssertionError):
                sleep(0.25)
        raise AssertionError("Isolated deployment did not become ready")

    def submit(body, filename, auth):
        submission_id = str(uuid4())
        query = urlencode({"filename": filename, "submission_id": submission_id})
        job = request(f"/jobs?{query}", 202, method="POST", data=body,
                      headers={**auth, "Content-Type": "application/octet-stream"})
        job_id = job["id"]
        reconciled = request(f"/jobs/submissions/{submission_id}", headers=auth)
        assert reconciled["id"] == job_id and reconciled["upload_committed"] is True
        until = monotonic() + 125
        while monotonic() < until:
            status = request(f"/jobs/{job_id}", headers=auth)
            if status["state"] == "completed":
                return job_id, status["result"]
            assert status["state"] not in {"failed", "canceled"}, status.get("error")
            sleep(0.25)
        raise AssertionError("Labeled capture analysis exceeded 125 seconds")

    record = {
        "schema": "netraids-phase23-second-environment-receipt-v1",
        "observed_at_utc": datetime.now(timezone.utc).isoformat(),
        "environment": {
            "classification": "Clean macOS x86_64 process environment under Rosetta on the same Apple silicon host",
            "python_version": platform.python_version(),
            "python_process_architecture": platform.machine(),
            "python_implementation": platform.python_implementation(),
            "python_executable_sha256": digest(Path(sys.executable)),
            "separate_python_site_packages": sys.prefix != sys.base_prefix,
            "packages": {name: version(name) for name in (
                "fastapi", "uvicorn", "numpy", "pandas", "scipy", "scikit-learn", "joblib",
            )},
            "node_version": subprocess.check_output(
                ["/usr/bin/arch", "-x86_64", "/usr/local/bin/node", "-p", "process.versions.node"], text=True).strip(),
            "node_build_process_architecture": subprocess.check_output(
                ["/usr/bin/arch", "-x86_64", "/usr/local/bin/node", "-p", "process.arch"], text=True).strip(),
            "host_os_version": subprocess.check_output(["/usr/bin/sw_vers", "-productVersion"], text=True).strip(),
            "host_os_build": subprocess.check_output(["/usr/bin/sw_vers", "-buildVersion"], text=True).strip(),
            "host_machine_architecture": subprocess.check_output(["/usr/bin/arch", "-arm64", "/usr/bin/uname", "-m"], text=True).strip(),
            "process_translated": subprocess.check_output(
                ["/usr/bin/arch", "-x86_64", "/usr/sbin/sysctl", "-in", "sysctl.proc_translated"], text=True).strip() == "1",
        },
        "checks": {},
    }
    environment = record["environment"]
    assert environment["python_process_architecture"] == "x86_64"
    assert environment["node_build_process_architecture"] == "x64"
    assert environment["process_translated"] and environment["separate_python_site_packages"]
    checks = record["checks"]
    checks["isolated_x86_64_runtime"] = "pass"
    checks["readiness"] = await_ready()
    assert request("/livez")["status"] == "alive"
    assert request("/health")["detector_ready"]
    checks["liveness_and_detector_health"] = "pass"

    manifest_path = args.source / "release/phase23/manifest.json"
    manifest = read_json(manifest_path)
    model_files = {item["filename"]: item["sha256"] for item in manifest["models"]["files"]}
    assert model_files
    for filename, expected in model_files.items():
        assert digest(args.models / filename) == expected, filename
    record["source"] = {
        "archive_sha256": digest(args.archive),
        "release_manifest_sha256": digest(manifest_path),
        "source_tree_sha256": manifest["source"]["tree_sha256"],
        "npm_lock_sha256": digest(args.source / "frontend/package-lock.json"),
        "python_runtime_requirements_sha256": digest(args.source / "requirements-runtime.txt"),
        "python_benchmark_requirements_sha256": digest(args.source / "requirements-benchmark.txt"),
    }
    record["frozen_model_files"] = model_files
    checks["frozen_model_file_hashes"] = "pass"

    assets = {}
    dist = args.source / "frontend/dist"
    for file in sorted(path for path in dist.rglob("*") if path.is_file()):
        relative = file.relative_to(dist).as_posix()
        route = "/" if relative == "index.html" else f"/{relative}"
        served = request(route, as_json=False)
        expected = digest(file)
        assert len(served) == file.stat().st_size and sha256(served).hexdigest() == expected, route
        assets[relative] = expected
    assert any(path.endswith(".js") for path in assets)
    assert any(path.endswith(".css") for path in assets)
    record["served_frontend_sha256"] = assets
    checks["served_frontend_asset_hashes"] = "pass"

    benchmark = request("/models/comparison/benchmark")
    evaluation_sha = digest(args.source / "benchmarks/phase19-evaluation-v1.reference.json")
    assert benchmark["scope"] == "development_benchmark" and benchmark["reference_sha256"] == evaluation_sha
    assert benchmark["population"]["eligible_rows"] == 702891
    benchmark_models = {model["id"] for model in benchmark["models"]}
    assert len(benchmark_models) == 8
    record["benchmark"] = {
        "reference_sha256": evaluation_sha,
        "eligible_rows": benchmark["population"]["eligible_rows"],
        "model_ids": sorted(benchmark_models),
    }
    checks["frozen_development_benchmark_provenance"] = "pass"

    serving = request("/models/serving/status")
    assert serving["available"] and not serving["active"] and not serving["shadow"]
    assert not serving["qualification"]["eligible"]
    operator = {"X-Netra-Integration-Token": os.environ["NETRA_INTEGRATION_TOKEN"]}
    request("/models/serving", 403)
    assert request("/models/serving", headers=operator)["revision"] == 0
    change = {"actor": "Isolated release verifier", "reason": "Verify the frozen promotion gate"}
    write_headers = {**operator, "Content-Type": "application/json"}
    selection = {**change, "candidate_id": "boosted_trees", "expected_revision": 0}
    selected = request("/models/serving/shadow", method="POST",
                       data=json.dumps(selection).encode(), headers=write_headers)
    assert selected["revision"] == 1 and selected["shadow"]["candidate_id"] == "boosted_trees"
    promotion = {**change, "expected_revision": 1}
    rejected = request("/models/serving/promote", 409, method="POST",
                       data=json.dumps(promotion).encode(), headers=write_headers)
    assert rejected["detail"] == serving["qualification"]["reason"]
    serving_after = request("/models/serving/status")
    assert serving_after["revision"] == 1 and serving_after["active"] is None
    record["serving"] = {
        "promotion_eligible": serving["qualification"]["eligible"],
        "qualification_reason": rejected["detail"],
        "active_candidate": serving_after["active"],
        "research_shadow_sha256": serving_after["shadow"]["sha256"],
        "revision": serving_after["revision"],
    }
    checks["operator_control_and_promotion_gate"] = "pass"

    capture = read_json(args.capture.parent / "labeled-slice.json")
    body = args.capture.read_bytes()
    assert sha256(body).hexdigest() == capture["sha256"]
    session = request("/jobs/session", method="POST")
    auth = {"Authorization": f"Bearer {session['token']}"}
    job_id, result = submit(body, args.capture.name, auth)
    assert result["total_flows"] == result["analysis_manifest"]["capture"]["total_flows"] == capture["rows"]
    assert result["analysis_manifest"]["capture"]["sha256"] == capture["sha256"]
    assert result["analysis_manifest"]["serving"]["primary_decision_source"] == "legacy"
    for artifact in result["analysis_manifest"]["detector"]["models"].values():
        if artifact is not None:
            assert model_files[artifact["filename"]] == artifact["sha256"], artifact["filename"]
    assert result["analysis_manifest"]["policy"]["sha256"]
    checks["managed_labeled_upload_and_analysis_model_fingerprints"] = "pass"

    report = result["model_comparison"]
    assert report["scope"] == "upload" and report["population"]["sha256"] == capture["sha256"]
    eligible = report["population"]["eligible_rows"]
    labeled_rows = report["population"]["labeled_rows"]
    assert 0 < labeled_rows <= eligible <= capture["rows"]
    assert {model["id"] for model in report["models"]} == benchmark_models
    assert all(model["status"] == "scored" for model in report["models"]), [
        (model["id"], model["status"]) for model in report["models"]
    ]
    for model in report["models"]:
        assert model["metrics"]["evaluated_rows"] == labeled_rows
    record["capture_model_comparison"] = {
        "population": report["population"],
        "models": [{key: model[key] for key in ("id", "artifact_sha256", "cutoff", "status", "metrics")} for model in report["models"]],
    }
    checks["capture_model_comparison_common_labeled_population"] = "pass"

    replay = request(f"/jobs/{job_id}/replay", headers=auth)
    assert replay["total_windows"] > 1
    fetch_window = lambda index: request(f"/jobs/{job_id}/replay/windows/{index}", headers=auth)
    first, last = fetch_window(0), fetch_window(replay["total_windows"] - 1)
    assert first == fetch_window(0) and first["window"]["start"] < last["window"]["start"]
    assert first["window"]["flow_count"] > 0 and last["window"]["flow_count"] > 0
    exported = request(result["download_url"], headers=auth, as_json=False)
    rows = list(csv.reader(StringIO(exported.decode("utf-8"))))
    assert len(rows) == capture["rows"] + 1
    record["capture"] = {
        **capture,
        "timed_flows": replay["timed_flows"],
        "replay_windows": replay["total_windows"],
        "first_replay_window_sha256": sha256(json.dumps(first, sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
        "flagged_flows": result["flagged_flow_count"],
        "export_rows": len(rows) - 1,
        "analysis_manifest": result["analysis_manifest"],
        "shadow_comparison": result["model_serving"]["shadow_comparison"],
    }
    checks["deterministic_replay_and_export"] = "pass"

    with args.output.open("x", encoding="utf-8") as output:
        json.dump(record, output, sort_keys=True, indent=2, allow_nan=False)
        output.write("\n")
    print(json.dumps({"checks": checks, "capture": {key: record["capture"][key] for key in (
        "rows", "timed_flows", "replay_windows", "flagged_flows")}, "benchmark": record["benchmark"]}, sort_keys=True), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", required=True)
    for name in ("source", "archive", "capture", "models", "output"):
        parser.add_argument(f"--{name}", required=True, type=Path)
    run(parser.parse_args())


if __name__ == "__main__":
    main()
