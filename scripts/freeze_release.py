"""Fingerprint the release files in an ArgusIDS working tree."""

import argparse
import gzip
import hashlib
from io import BytesIO
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import stat
import subprocess
import tarfile
from tempfile import NamedTemporaryFile


ROOT = Path(__file__).resolve().parents[1]
SCHEMA = "netraids-release-v1"
SOURCE_FILES = (
    ".dockerignore",
    ".github/workflows/ci.yml",
    ".gitignore",
    ".streamlit/config.toml",
    "Dockerfile",
    "README.md",
    "api.py",
    "benchmarks/capture-drift-v1.json",
    "benchmarks/cicids2017-v1.json",
    "benchmarks/cicids2017-v1.reference.json",
    "check_accuracy.py",
    "compose.yaml",
    "frontend/.gitignore",
    "frontend/README.md",
    "frontend/eslint.config.js",
    "frontend/index.html",
    "frontend/package-lock.json",
    "frontend/package.json",
    "frontend/public/benchmarks/cicids2017-model-comparison-v1.reference.json",
    "frontend/public/favicon.svg",
    "frontend/public/icons.svg",
    "frontend/vite.config.js",
    "make_sample.py",
    "pyproject.toml",
    "requirements-benchmark.txt",
    "requirements-ci.txt",
    "requirements-dev.txt",
    "requirements-pcap.txt",
    "requirements-runtime.txt",
    "requirements.txt",
)
OPTIONAL_SOURCE_FILES = (
    "benchmarks/dataset-inventory-v1.json",
    "benchmarks/independent-release-v1.json",
    "benchmarks/model-candidates-v1.reference.json",
    "benchmarks/evaluation-protocol-v1.json",
    "benchmarks/calibration-selection-v1.reference.json",
    "benchmarks/phase19-experiments-v1.json",
    "benchmarks/phase19-locked-arms-v1.reference.json",
    "benchmarks/phase19-external-qualification-v1.json",
    "benchmarks/phase19-evaluation-v1.reference.json",
    "benchmarks/shared-flow-contract-v1.json",
    "benchmarks/shared-flow-contract-v1.reference.json",
    "benchmarks/training-corpus-v1.json",
    "benchmarks/training-corpus-v1.reference.json",
    "release/independent-evaluation.json",
)
SOURCE_DIRECTORIES = {
    "docs": {".md"},
    "frontend/src": {".css", ".js", ".jsx", ".mjs", ".png", ".svg", ".ts", ".tsx", ".webp", ".woff2"},
    "scripts": {".mjs", ".py", ".sh"},
    "src": {".py"},
    "tests": {".py"},
}
RESEARCH_PROFILE = "phase23-v1"
RESEARCH_SOURCE_FILES = (
    "release/README.md", "release/manifest.json", "release/deployment-receipt.json",
    "release/netraids-2.2.0-rc1-source.tar.gz", "release/phase23/README.md", "release/phase23/reproduction-receipt.json",
    "research/manuscript.tex", "research/references.bib", "research/rc1_results.tex",
    "research/phase23_results.tex", "research/phase23_figure.tex", "research/venue-check.md",
)
RESEARCH_MANIFEST_PATH = "release/phase23/manifest.json"
RESEARCH_SOURCE_DIRECTORIES = {**SOURCE_DIRECTORIES, "research": {".md", ".tex", ".bib", ".py"}}
GENERATED_DIRECTORIES = {"__pycache__", "dist", "node_modules", "venv"}
RANDOM_FORESTS = ("random_forest_v3.joblib", "random_forest_v2.joblib", "random_forest.joblib")
MODEL_FILES = (
    *RANDOM_FORESTS,
    "capture_model_comparison_v1.joblib",
    "isolation_forest.joblib",
    "novel_attack_generalizer.joblib",
)
SHA256 = re.compile(r"[0-9a-f]{64}")
BASE_IMAGE = re.compile(r"[^\s@:]+(?:/[^\s@:]+)*:[^\s@]+@sha256:[0-9a-f]{64}")


def _regular_file(root, relative):
    """Return a regular path, reject links in the path, and allow missing inputs."""
    path = root
    for part in PurePosixPath(relative).parts:
        path /= part
        try:
            metadata = path.lstat()
        except FileNotFoundError:
            return None
        if stat.S_ISLNK(metadata.st_mode):
            raise ValueError(f"Release inputs cannot be symbolic links: {relative}")
    if not stat.S_ISREG(metadata.st_mode):
        raise ValueError(f"Release input must be a regular file: {relative}")
    return path


def _fingerprint(path):
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    descriptor = os.open(path, flags | getattr(os, "O_BINARY", 0))
    with os.fdopen(descriptor, "rb") as source:
        original = os.fstat(source.fileno())
        if not stat.S_ISREG(original.st_mode):
            raise ValueError(f"Release input must be a regular file: {path.name}")
        digest = hashlib.file_digest(source, "sha256")
        current = os.fstat(source.fileno())
    if (original.st_size, original.st_mtime_ns) != (current.st_size, current.st_mtime_ns):
        raise ValueError(f"Input changed while it was being fingerprinted: {path.name}")
    return {"size_bytes": current.st_size, "sha256": digest.hexdigest()}


def _is_source_path(relative, profile=None):
    value = relative.as_posix()
    research = profile == RESEARCH_PROFILE
    if value in SOURCE_FILES or value in OPTIONAL_SOURCE_FILES or (research and value in RESEARCH_SOURCE_FILES):
        return True
    directories = RESEARCH_SOURCE_DIRECTORIES if research else SOURCE_DIRECTORIES
    for prefix, extensions in directories.items():
        if relative.is_relative_to(prefix):
            nested = relative.relative_to(prefix)
            return relative.suffix in extensions and all(
                not part.startswith(".") and part not in GENERATED_DIRECTORIES for part in nested.parts
            )
    return False


def _source_files(root, profile=None):
    selected = set(SOURCE_FILES) | set(OPTIONAL_SOURCE_FILES)
    directories = SOURCE_DIRECTORIES
    if profile == RESEARCH_PROFILE:
        selected.update(RESEARCH_SOURCE_FILES)
        directories = RESEARCH_SOURCE_DIRECTORIES
    for prefix in directories:
        directory = root / prefix
        for parent in (directory, *directory.parents):
            if parent == root:
                break
            if parent.is_symlink():
                raise ValueError(f"Release inputs cannot use a symbolic link: {parent.relative_to(root)}")
        for current, directories, filenames in os.walk(directory):
            base = Path(current)
            directories[:] = [
                name for name in directories if not name.startswith(".") and name not in GENERATED_DIRECTORIES
            ]
            for name in directories:
                nested = base / name
                if nested.is_symlink():
                    raise ValueError(f"Release inputs cannot use a symbolic link: {nested.relative_to(root)}")
            for name in filenames:
                relative = (base / name).relative_to(root)
                if _is_source_path(relative, profile):
                    selected.add(relative.as_posix())

    files = []
    for relative in sorted(selected):
        path = _regular_file(root, relative)
        if path is not None:
            files.append({"path": relative, **_fingerprint(path)})
    return files


def _tree_hash(files):
    canonical = json.dumps(files, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _base_images(root):
    dockerfile = _regular_file(root, "Dockerfile")
    if dockerfile is None:
        raise ValueError("Dockerfile is missing")
    images = []
    for line in dockerfile.read_text(encoding="utf-8").splitlines():
        tokens = line.split()
        if tokens and tokens[0].upper() == "FROM":
            ref = next((value for value in tokens[1:] if not value.startswith("--")), "")
            if BASE_IMAGE.fullmatch(ref) is None:
                raise ValueError("Every Dockerfile FROM must use a version tag and SHA-256 digest")
            images.append(ref)
    if not images:
        raise ValueError("Dockerfile contains no pinned base images")
    return images


def _model_inventory(directory):
    records = []
    directory = directory.resolve(strict=True)
    if not directory.is_dir():
        raise ValueError("The model inventory requires a directory")
    for name in sorted(MODEL_FILES):
        path = _regular_file(directory, name)
        if path is not None:
            records.append({"filename": name, **_fingerprint(path)})
    if not records:
        raise ValueError("The supplied directory contains no recognized inference artifacts")
    available = {item["filename"] for item in records}
    return {
        "files": records,
        "default_random_forest": next((name for name in RANDOM_FORESTS if name in available), None),
    }


def _git_state(root):
    def read(*args):
        try:
            result = subprocess.run(
                ["git", "--no-optional-locks", "-c", "core.fsmonitor=false", *args],
                cwd=root, capture_output=True, check=True, timeout=10,
            )
            return result.stdout.strip()
        except (OSError, subprocess.SubprocessError):
            return None

    commit = read("rev-parse", "--verify", "HEAD")
    if commit is None:
        return {"commit": None, "dirty": None}
    status = read("status", "--porcelain", "--untracked-files=normal")
    return {"commit": commit.decode("ascii"), "dirty": None if status is None else bool(status)}


def _required_source(profile):
    if profile == RESEARCH_PROFILE:
        return {*SOURCE_FILES, *RESEARCH_SOURCE_FILES, *OPTIONAL_SOURCE_FILES}
    if profile is not None:
        raise ValueError("Unknown release source profile")
    return set(SOURCE_FILES)


def build_manifest(root, *, models_dir=None, deployment_target="docker-compose", profile=None):
    files = _source_files(root, profile)
    missing = _required_source(profile) - {item["path"] for item in files}
    if missing:
        raise ValueError(f"Required source files are missing: {', '.join(sorted(missing))}")
    return {
        "schema": SCHEMA,
        "source": {
            **({"profile": profile} if profile is not None else {}),
            "git": _git_state(root),
            "tree_sha256": _tree_hash(files),
            "files": files,
        },
        "deployment": {"target": deployment_target, "base_images": _base_images(root)},
        "environment": {
            "python": platform.python_version(),
            "python_implementation": platform.python_implementation(),
            "os": platform.system(),
            "architecture": platform.machine(),
        },
        "models": None if models_dir is None else _model_inventory(models_dir),
    }


def _indexed_files(records, key):
    if not isinstance(records, list):
        raise ValueError("Release manifest file fingerprints must be a list")
    result = {}
    for record in records:
        if not isinstance(record, dict) or set(record) != {key, "sha256", "size_bytes"}:
            raise ValueError("Release manifest contains an invalid file fingerprint")
        name, digest, size = record[key], record["sha256"], record["size_bytes"]
        if (
            not isinstance(name, str)
            or not isinstance(digest, str)
            or SHA256.fullmatch(digest) is None
            or type(size) is not int
            or size < 0
            or name in result
        ):
            raise ValueError("Release manifest contains an invalid or duplicate file fingerprint")
        result[name] = record
    return result


def _file_drift(expected, current, key):
    before = _indexed_files(expected, key)
    after = _indexed_files(current, key)
    issues = [f"Missing {key}: {name!r}" for name in sorted(before.keys() - after.keys())]
    issues.extend(f"Added {key}: {name!r}" for name in sorted(after.keys() - before.keys()))
    issues.extend(
        f"Changed {key}: {name!r}"
        for name in sorted(before.keys() & after.keys()) if before[name] != after[name]
    )
    return issues


def verify_manifest(root, manifest, *, models_dir=None):
    if not isinstance(manifest, dict) or manifest.get("schema") != SCHEMA:
        raise ValueError(f"Expected a {SCHEMA} manifest")
    source, deployment = manifest.get("source"), manifest.get("deployment")
    if not isinstance(source, dict) or not isinstance(deployment, dict):
        raise ValueError("Release manifest is missing source or deployment information")
    files = source.get("files")
    _indexed_files(files, "path")
    if source.get("tree_sha256") != _tree_hash(files):
        raise ValueError("Release manifest source tree hash disagrees with its fingerprints")
    profile = source.get("profile")
    missing = _required_source(profile) - {item["path"] for item in files}
    if missing:
        raise ValueError("Release manifest lacks required source fingerprints")

    problems = _file_drift(files, _source_files(root, profile), "path")
    if deployment.get("base_images") != _base_images(root):
        problems.append("Docker base image pins changed")

    models = manifest.get("models")
    if models is None:
        if models_dir is not None:
            raise ValueError("The manifest contains no model inventory to verify")
    else:
        if models_dir is None:
            raise ValueError("Pass --models-dir to verify the recorded model inventory")
        if not isinstance(models, dict):
            raise ValueError("Release manifest has an invalid model inventory")
        inventory = _model_inventory(models_dir)
        problems.extend(_file_drift(models.get("files"), inventory["files"], "filename"))
        if models.get("default_random_forest") != inventory["default_random_forest"]:
            problems.append("Default Random Forest selection changed")
    return problems


def _write_manifest(path, manifest):
    resolved = path.resolve()
    if resolved.is_relative_to(ROOT) and _is_source_path(resolved.relative_to(ROOT), manifest.get("source", {}).get("profile")):
        raise ValueError("Write the generated manifest under release/ or outside the source tree")
    path.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as output:
        temporary = Path(output.name)
        try:
            json.dump(manifest, output, indent=2, sort_keys=True)
            output.write("\n")
            output.close()
            os.link(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)


def write_source_bundle(path, root, manifest_bytes, manifest):
    """Package the verified source allowlist with reproducible tar metadata."""
    profile = manifest["source"].get("profile")
    resolved = path.resolve()
    if resolved.is_relative_to(root) and _is_source_path(resolved.relative_to(root), profile):
        raise ValueError("Write the source bundle under release/ or outside the source tree")
    member = RESEARCH_MANIFEST_PATH if profile == RESEARCH_PROFILE else "release/manifest.json"
    write_file_bundle(path, root, manifest["source"]["files"], extra=(member, manifest_bytes))


def write_file_bundle(path, root, files, *, extra=None, mode=0o644):
    """Write regular, fingerprinted files with deterministic archive metadata."""
    def add(archive, name, content):
        member = tarfile.TarInfo(name)
        member.size = len(content)
        member.mode = mode
        archive.addfile(member, BytesIO(content))

    path.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(dir=path.parent, delete=False) as output:
        temporary = Path(output.name)
        try:
            with gzip.GzipFile(filename="", mode="wb", fileobj=output, mtime=0) as compressed:
                with tarfile.open(fileobj=compressed, mode="w|") as archive:
                    for record in files:
                        name = record["path"]
                        source = _regular_file(root, name)
                        if source is None:
                            raise ValueError(f"Release file disappeared while building the bundle: {name}")
                        content = source.read_bytes()
                        if len(content) != record["size_bytes"] or hashlib.sha256(content).hexdigest() != record["sha256"]:
                            raise ValueError(f"Release file changed while building the bundle: {name}")
                        add(archive, name, content)
                    if extra is not None:
                        add(archive, *extra)
            output.close()
            os.link(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    freeze = commands.add_parser("freeze", help="write a new release manifest")
    freeze.add_argument("--output", type=Path, required=True)
    freeze.add_argument("--deployment-target", default="docker-compose")
    verify = commands.add_parser("verify", help="compare a release manifest with the current checkout")
    verify.add_argument("--manifest", type=Path, required=True)
    bundle = commands.add_parser("bundle", help="package the verified source and manifest")
    bundle.add_argument("--manifest", type=Path, required=True)
    bundle.add_argument("--output", type=Path, required=True)
    for command in (freeze, verify, bundle):
        command.add_argument("--models-dir", type=Path, help="trusted directory with inference artifacts")
    args = parser.parse_args(argv)
    try:
        if args.command == "freeze":
            manifest = build_manifest(
                ROOT, models_dir=args.models_dir, deployment_target=args.deployment_target,
            )
            _write_manifest(args.output, manifest)
            print(f"Release manifest written to {args.output}")
        else:
            payload = args.manifest.read_bytes()
            manifest = json.loads(payload)
            issues = verify_manifest(ROOT, manifest, models_dir=args.models_dir)
            if issues:
                parser.exit(1, "\n".join(issues) + "\n")
            if args.command == "bundle":
                write_source_bundle(args.output, ROOT, payload, manifest)
                print(f"Verified source bundle written to {args.output}")
            else:
                scope = "source and model fingerprints" if args.models_dir is not None else "source fingerprints"
                print(f"Release {scope} match the manifest.")
    except (OSError, ValueError) as exc:
        parser.exit(1, f"{exc}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
