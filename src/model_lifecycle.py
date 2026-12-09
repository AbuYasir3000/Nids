"""Manage the locally installed Random Forest versions and their audit history."""

from contextlib import suppress
from copy import deepcopy
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
from threading import RLock


MODEL_LIFECYCLE_VERSION = "argus-model-lifecycle-v1"
_ARTIFACTS = (
    "random_forest.joblib",
    "random_forest_v2.joblib",
    "random_forest_v3.joblib",
)
_POINTERS = ("active", "shadow", "previous_active")
_ACTIONS = {"select_shadow", "clear_shadow", "promote", "rollback"}
_SHA256 = re.compile(r"[0-9a-f]{64}")
_MAX_REASON = 500


class LifecycleError(Exception):
    """A model lifecycle error safe to return to an operator."""

    def __init__(self, status_code, detail):
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


@dataclass(frozen=True)
class LifecycleSnapshot:
    """All model references used by a capture at the start of its analysis."""

    active_detector: object
    shadow_detector: object | None
    revision: int


def _valid_reference(reference):
    return (
        isinstance(reference, dict)
        and reference.get("filename") in _ARTIFACTS
        and isinstance(reference.get("sha256"), str)
        and _SHA256.fullmatch(reference["sha256"]) is not None
    )


def _reference(detector):
    fingerprint = getattr(detector, "model_fingerprints", {}).get("random_forest")
    if not _valid_reference(fingerprint):
        raise LifecycleError(409, "The Random Forest does not have a valid local artifact fingerprint.")
    return {
        "filename": fingerprint["filename"],
        "sha256": fingerprint["sha256"],
        "feature_count": len(detector.feature_columns),
        "feature_schema_sha256": fingerprint.get("feature_schema_sha256"),
    }


def _pointers(values):
    return {key: values.get(key) for key in _POINTERS}


def _valid_pointers(pointers):
    return (
        isinstance(pointers, dict)
        and set(pointers) == set(_POINTERS)
        and _valid_reference(pointers["active"])
        and all(pointers[key] is None or _valid_reference(pointers[key]) for key in _POINTERS[1:])
        and all(
            pointers[key] is None or pointers[key]["filename"] != pointers["active"]["filename"]
            for key in _POINTERS[1:]
        )
    )


def _read_state(path):
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as exc:
        raise LifecycleError(503, "The saved model lifecycle state could not be read.") from exc
    invalid = LifecycleError(503, "The saved model lifecycle state is invalid.")
    if (
        not isinstance(state, dict)
        or state.get("schema_version") != 1
        or state.get("version") != MODEL_LIFECYCLE_VERSION
        or not set(_POINTERS).issubset(state)
        or not _valid_pointers(_pointers(state))
        or type(state.get("revision")) is not int
        or not isinstance(state.get("history"), list)
        or state["revision"] != len(state["history"])
    ):
        raise invalid
    prior = None
    for revision, change in enumerate(state["history"], start=1):
        if (
            not isinstance(change, dict)
            or change.get("revision") != revision
            or not isinstance(change.get("action"), str)
            or change["action"] not in _ACTIONS
            or not isinstance(change.get("reason"), str)
            or not change["reason"].strip()
            or not isinstance(change.get("changed_at"), str)
            or not _valid_pointers(change.get("before"))
            or not _valid_pointers(change.get("after"))
            or (prior is not None and change["before"] != prior)
        ):
            raise invalid
        prior = change["after"]
    if prior is not None and prior != _pointers(state):
        raise invalid
    return state


def _installed_file(path):
    return path.is_file() and not path.is_symlink()


def _verified_file(model_dir, filename, *, expected_digest=None):
    if filename not in _ARTIFACTS:
        raise LifecycleError(404, "The requested Random Forest is unavailable in the local model directory.")
    path = model_dir / filename
    if not _installed_file(path):
        raise LifecycleError(404, "The requested Random Forest is unavailable in the local model directory.")
    digest = hashlib.sha256()
    try:
        with path.open("rb") as artifact:
            for chunk in iter(lambda: artifact.read(1024 * 1024), b""):
                digest.update(chunk)
    except OSError as exc:
        raise LifecycleError(409, "The installed Random Forest artifact could not be read.") from exc
    checksum = digest.hexdigest()
    if expected_digest is not None and checksum != expected_digest:
        raise LifecycleError(409, "The installed Random Forest hash differs from the recorded artifact.")
    return path, checksum


def pinned_active_model_path(state_path, model_dir):
    """Resolve the saved startup model before bootstrapping the detector."""
    state = _read_state(Path(state_path))
    if state is None:
        return None
    active = state["active"]
    path, _ = _verified_file(Path(model_dir), active["filename"], expected_digest=active["sha256"])
    return path


class ModelLifecycle:
    """Own the active forest, an optional shadow forest, and persisted model decisions."""

    def __init__(self, state_path, *, model_dir, default_detector, loader):
        self._state_path = Path(state_path)
        self._model_dir = Path(model_dir)
        self._loader = loader
        self._feature_columns = tuple(default_detector.feature_columns)
        self._lock = RLock()
        self._shadow_error = None
        self._state = _read_state(self._state_path)
        if self._state is None:
            self._state = {
                "schema_version": 1,
                "version": MODEL_LIFECYCLE_VERSION,
                "revision": 0,
                "active": _reference(default_detector),
                "shadow": None,
                "previous_active": None,
                "history": [],
            }
            self._snapshot = LifecycleSnapshot(default_detector, None, 0)
        else:
            active = self._state["active"]
            if active == _reference(default_detector):
                _verified_file(self._model_dir, active["filename"], expected_digest=active["sha256"])
                active_detector = default_detector
            else:
                active_detector = self._load(active["filename"], expected_digest=active["sha256"])
            if _reference(active_detector) != active:
                raise LifecycleError(409, "Loaded model metadata differs from the saved lifecycle state.")
            shadow = self._state["shadow"]
            shadow_detector = None
            if shadow is not None:
                try:
                    candidate = self._load(shadow["filename"], expected_digest=shadow["sha256"])
                    if _reference(candidate) != shadow:
                        raise LifecycleError(409, "Loaded shadow metadata differs from the saved lifecycle state.")
                    shadow_detector = candidate
                except LifecycleError as exc:
                    self._shadow_error = exc.detail
            self._snapshot = LifecycleSnapshot(active_detector, shadow_detector, self._state["revision"])

    def snapshot(self):
        with self._lock:
            return self._snapshot

    def describe(self):
        with self._lock:
            available = [
                {"filename": filename} for filename in _ARTIFACTS
                if _installed_file(self._model_dir / filename)
            ]
            return {**deepcopy(self._state), "candidates": available, "shadow_error": self._shadow_error}

    def _load(self, filename, *, expected_digest=None):
        path, checksum = _verified_file(self._model_dir, filename, expected_digest=expected_digest)
        try:
            detector = self._loader(path)
            candidate = _reference(detector)
        except LifecycleError:
            raise
        except Exception as exc:
            raise LifecycleError(409, "The installed Random Forest is unreadable or incompatible with the active detector.") from exc
        if candidate["filename"] != filename or candidate["sha256"] != checksum:
            raise LifecycleError(409, "The Random Forest changed while it was loading.")
        if tuple(detector.feature_columns) != self._feature_columns:
            raise LifecycleError(409, "The candidate feature order differs from the active Random Forest schema.")
        return detector

    def _check_change(self, reason, expected_revision):
        if type(expected_revision) is not int or expected_revision != self._state["revision"]:
            raise LifecycleError(409, "Model lifecycle state changed. Refresh it before applying this decision.")
        if not isinstance(reason, str) or not reason.strip() or len(reason.strip()) > _MAX_REASON:
            raise LifecycleError(422, f"Enter a change reason of 1 to {_MAX_REASON} characters.")
        return reason.strip()

    def _write(self, state):
        staged = None
        try:
            self._state_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(
                mode="w", encoding="utf-8", dir=self._state_path.parent,
                prefix=".argus-lifecycle-", suffix=".tmp", delete=False,
            ) as output:
                staged = Path(output.name)
                json.dump(state, output, indent=2, ensure_ascii=False, allow_nan=False)
                output.write("\n")
                output.flush()
                os.fsync(output.fileno())
            staged.replace(self._state_path)
        except OSError as exc:
            raise LifecycleError(503, "The model change could not be saved.") from exc
        finally:
            if staged is not None:
                with suppress(OSError):
                    staged.unlink(missing_ok=True)

    def _record(self, action, reason, active, shadow, previous_active):
        revision = self._state["revision"] + 1
        after = {
            "active": _reference(active),
            "shadow": _reference(shadow) if shadow is not None else None,
            "previous_active": previous_active,
        }
        change = {
            "revision": revision,
            "action": action,
            "reason": reason,
            "changed_at": datetime.now(timezone.utc).isoformat(),
            "before": _pointers(self._state),
            "after": after,
        }
        state = {
            **self._state,
            **after,
            "revision": revision,
            "history": [*self._state["history"], change],
        }
        snapshot = LifecycleSnapshot(active, shadow, revision)
        self._write(state)
        self._state = state
        self._snapshot = snapshot
        self._shadow_error = None
        return self.describe()

    def select_shadow(self, filename, reason, expected_revision):
        with self._lock:
            reason = self._check_change(reason, expected_revision)
            if filename == self._state["active"]["filename"]:
                raise LifecycleError(409, "Select a different installed model for shadow evaluation.")
            candidate = self._load(filename) if filename is not None else None
            reference = _reference(candidate) if candidate is not None else None
            if reference == self._state["shadow"] and self._shadow_error is None:
                raise LifecycleError(409, "This shadow selection is already in effect.")
            action = "select_shadow" if filename is not None else "clear_shadow"
            return self._record(
                action, reason, self._snapshot.active_detector, candidate, self._state["previous_active"],
            )

    def promote(self, reason, expected_revision):
        with self._lock:
            reason = self._check_change(reason, expected_revision)
            shadow = self._state["shadow"]
            if shadow is None:
                raise LifecycleError(409, "Select a shadow model before promotion.")
            candidate = self._snapshot.shadow_detector
            if candidate is None:
                candidate = self._load(shadow["filename"], expected_digest=shadow["sha256"])
                if _reference(candidate) != shadow:
                    raise LifecycleError(409, "Loaded shadow metadata differs from the saved lifecycle state.")
            else:
                _verified_file(self._model_dir, shadow["filename"], expected_digest=shadow["sha256"])
            return self._record("promote", reason, candidate, None, self._state["active"])

    def rollback(self, reason, expected_revision):
        with self._lock:
            reason = self._check_change(reason, expected_revision)
            previous = self._state["previous_active"]
            if previous is None:
                raise LifecycleError(409, "There is no previous active model to restore.")
            restored = self._load(previous["filename"], expected_digest=previous["sha256"])
            return self._record("rollback", reason, restored, None, self._state["active"])
