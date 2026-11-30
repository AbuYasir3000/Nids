from hashlib import sha256
from pathlib import Path
import tarfile

import pytest

from scripts import freeze_release as release


@pytest.fixture
def checkout(tmp_path):
    project = tmp_path / "checkout"
    for name in release.SOURCE_FILES:
        path = project / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(name.encode())
    (project / "Dockerfile").write_text(
        f"FROM node:22.23.5-trixie-slim@sha256:{'a' * 64} AS frontend\n"
        f"FROM python:3.13.18-slim-trixie@sha256:{'b' * 64}\n",
        encoding="utf-8",
    )
    return project


def write(root: Path, relative: str, content: bytes):
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)
    return path


def test_freeze_is_deterministic_and_covers_current_source_only(checkout):
    new_source = write(checkout, "src/new_feature.py", b"new code")
    write(checkout, "docs/operator-guide.md", b"guide")
    write(checkout, "benchmarks/independent-release-v1.json", b"{}")
    for excluded in (
        "release/manifest.json",
        "benchmarks/generated-report.json",
        "data/raw/user.csv",
        "frontend/dist/assets/index.js",
        "src/.private/settings.py",
        "src/__pycache__/cache.py",
        "scripts/capture.pcap",
        ".env",
    ):
        write(checkout, excluded, b"not shipped")

    manifest = release.build_manifest(checkout)
    assert manifest == release.build_manifest(checkout)
    entries = {entry["path"]: entry for entry in manifest["source"]["files"]}
    assert list(entries) == sorted(entries)
    assert set(entries) == set(release.SOURCE_FILES) | {
        "src/new_feature.py", "docs/operator-guide.md", "benchmarks/independent-release-v1.json",
    }
    assert entries["src/new_feature.py"]["sha256"] == sha256(new_source.read_bytes()).hexdigest()
    assert release.verify_manifest(checkout, manifest) == []

    new_source.write_bytes(b"edited code")
    (checkout / "README.md").unlink()
    write(checkout, "tests/test_new_feature.py", b"new test")
    assert release.verify_manifest(checkout, manifest) == [
        "Missing path: 'README.md'", "Added path: 'tests/test_new_feature.py'",
        "Changed path: 'src/new_feature.py'",
    ]


def test_verify_requires_same_model_inventory_and_checks_pins(checkout, tmp_path):
    models = tmp_path / "models"
    write(models, "random_forest_v2.joblib", b"opaque model data")
    write(models, "operator-records.joblib", b"private data")
    manifest = release.build_manifest(checkout, models_dir=models, deployment_target="test")
    assert manifest["models"] == {
        "default_random_forest": "random_forest_v2.joblib",
        "files": [{
            "filename": "random_forest_v2.joblib",
            "sha256": sha256(b"opaque model data").hexdigest(),
            "size_bytes": 17,
        }],
    }
    assert release.verify_manifest(checkout, manifest, models_dir=models) == []
    with pytest.raises(ValueError, match="Pass --models-dir"):
        release.verify_manifest(checkout, manifest)
    with pytest.raises(ValueError, match="no model inventory"):
        release.verify_manifest(checkout, release.build_manifest(checkout), models_dir=models)

    write(models, "random_forest_v3.joblib", b"new candidate")
    manifest["deployment"]["base_images"].reverse()
    assert release.verify_manifest(checkout, manifest, models_dir=models) == [
        "Docker base image pins changed",
        "Added filename: 'random_forest_v3.joblib'",
        "Default Random Forest selection changed",
    ]


def test_freeze_rejects_symlinks_and_never_overwrites_a_manifest(checkout, tmp_path, monkeypatch):
    private = write(tmp_path, "operator-private.py", b"private")
    link = checkout / "src" / "link.py"
    link.parent.mkdir()
    link.symlink_to(private)
    with pytest.raises(ValueError, match="symbolic links"):
        release.build_manifest(checkout)
    link.unlink()

    monkeypatch.setattr(release, "ROOT", checkout)
    manifest = release.build_manifest(checkout)
    with pytest.raises(ValueError, match="release/"):
        release._write_manifest(checkout / "docs" / "manifest.md", manifest)

    output = checkout / "release" / "manifest.json"
    release._write_manifest(output, manifest)
    before = output.read_bytes()
    with pytest.raises(FileExistsError):
        release._write_manifest(output, {})
    assert output.read_bytes() == before
    assert list(output.parent.iterdir()) == [output]


def test_source_bundle_is_reproducible_and_contains_only_frozen_members(checkout, tmp_path):
    write(checkout, ".env", b"private")
    write(checkout, "models/random_forest.joblib", b"model")
    manifest = release.build_manifest(checkout)
    manifest_bytes = b"example manifest bytes"
    first, second = tmp_path / "source-a.tar.gz", tmp_path / "source-b.tar.gz"
    release.write_source_bundle(first, checkout, manifest_bytes, manifest)
    release.write_source_bundle(second, checkout, manifest_bytes, manifest)
    assert first.read_bytes() == second.read_bytes()
    with tarfile.open(first) as archive:
        assert archive.getnames() == [record["path"] for record in manifest["source"]["files"]] + ["release/manifest.json"]
        assert archive.extractfile("release/manifest.json").read() == manifest_bytes


def test_research_bundle_keeps_the_historical_manifest_and_embeds_a_distinct_new_manifest(checkout, tmp_path):
    for name in (*release.OPTIONAL_SOURCE_FILES, *release.RESEARCH_SOURCE_FILES):
        write(checkout, name, name.encode())
    write(checkout, "research/check_results.py", b"generated exhibit tool")
    write(checkout, "release/phase23/deployment-receipt.json", b"post-build receipt")
    write(checkout, "data/raw/private.csv", b"capture rows")

    manifest = release.build_manifest(checkout, profile=release.RESEARCH_PROFILE)
    assert release.verify_manifest(checkout, manifest) == []
    destination = tmp_path / "research.tar.gz"
    release.write_source_bundle(destination, checkout, b"new manifest", manifest)
    with tarfile.open(destination) as archive:
        assert archive.getnames().count("release/manifest.json") == 1
        assert archive.extractfile("release/manifest.json").read() == b"release/manifest.json"
        assert archive.extractfile(release.RESEARCH_MANIFEST_PATH).read() == b"new manifest"
        assert "research/check_results.py" in archive.getnames()
        assert "data/raw/private.csv" not in archive.getnames()
        assert "release/phase23/deployment-receipt.json" not in archive.getnames()
