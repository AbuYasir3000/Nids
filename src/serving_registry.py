"""Version and persist qualified-primary and research shadow assignments."""

from contextlib import suppress
from copy import deepcopy
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import os
from pathlib import Path
from tempfile import NamedTemporaryFile
from threading import RLock

from .model_lifecycle import LifecycleError
from .serving_bundle import ServingBundle


_POINTERS = ("active", "shadow", "previous_active", "can_rollback")
_ACTIONS = {"select_shadow", "clear_shadow", "promote", "rollback"}


@dataclass(frozen=True)
class ServingSnapshot:
    revision: int
    active: ServingBundle | None
    shadow: ServingBundle | None
    shadow_reference: dict | None
    shadow_error: str | None = None
    active_error: str | None = None


class ServingRegistry:
    def __init__(self, state_path, catalog):
        self.catalog = catalog
        self.state_path = Path(state_path)
        self._lock = RLock()
        self._state = self._read()
        active_error = None
        try:
            active = self._restore(self._state["active"], require_qualified=True)
        except LifecycleError as exc:
            active = None
            active_error = exc.detail
        shadow_error = None
        try:
            shadow = self._restore(self._state["shadow"])
        except LifecycleError as exc:
            shadow = None
            shadow_error = exc.detail
        self._snapshot = ServingSnapshot(
            self._state["revision"], active, shadow, self._state["shadow"], shadow_error, active_error,
        )

    def _read(self):
        try:
            with self.state_path.open(encoding="utf-8") as source:
                state = json.load(source)
        except FileNotFoundError:
            return {"schema_version": 1, "revision": 0, "active": None, "shadow": None,
                    "previous_active": None, "can_rollback": False, "history": []}
        if (state["schema_version"] != 1 or type(state["revision"]) is not int
                or type(state["can_rollback"]) is not bool or not isinstance(state["history"], list)
                or len(state["history"]) != state["revision"]
                or any(not isinstance(state[key], dict) and state[key] is not None for key in _POINTERS[:3])):
            raise ValueError("Qualified detector registry state is invalid.")
        for revision, entry in enumerate(state["history"], 1):
            if entry["revision"] != revision or entry["action"] not in _ACTIONS:
                raise ValueError("Qualified detector registry history is invalid.")
        if state["history"] and state["history"][-1]["after"] != {key: state[key] for key in _POINTERS}:
            raise ValueError("Qualified detector registry pointers disagree with its history.")
        return state

    def _load(self, candidate_id):
        try:
            return self.catalog.load(candidate_id)
        except Exception as exc:
            raise LifecycleError(409, "The research serving bundle is missing, incompatible, or failed verification.") from exc

    def _require_qualified(self, candidate_id):
        qualification = self.catalog.qualification(candidate_id)
        if not qualification["eligible"]:
            raise LifecycleError(409, qualification["reason"])

    def _restore(self, reference, *, require_qualified=False):
        if reference is None:
            return None
        candidate_id = reference.get("candidate_id")
        if candidate_id not in self.catalog.candidate_ids:
            raise LifecycleError(409, "The recorded serving candidate is absent from the trusted catalog.")
        if require_qualified:
            self._require_qualified(candidate_id)
        model = self._load(candidate_id)
        if model.identity != reference:
            raise LifecycleError(409, "The installed serving bundle differs from the recorded detector.")
        return model

    def snapshot(self):
        with self._lock:
            return self._snapshot

    def describe(self, *, include_history=False):
        with self._lock:
            state = deepcopy({key: value for key, value in self._state.items() if include_history or key != "history"})
            if state["shadow"] is not None:
                candidate_id = state["shadow"].get("candidate_id")
                if candidate_id in self.catalog.candidate_ids:
                    state["shadow"]["qualification"] = self.catalog.qualification(candidate_id)
            state["candidates"] = [
                {**self.catalog.identity(candidate_id), "qualification": self.catalog.qualification(candidate_id)}
                for candidate_id in self.catalog.installed()
            ]
            state["qualification"] = self.catalog.qualification(self.catalog.selection["nominee"])
            state["error"] = self._snapshot.active_error or self._snapshot.shadow_error
            return state

    def _write(self, state):
        staged = None
        try:
            self.state_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with NamedTemporaryFile(mode="w", encoding="utf-8", dir=self.state_path.parent,
                                    prefix=".netra-serving-", suffix=".tmp", delete=False) as output:
                staged = Path(output.name)
                json.dump(state, output, indent=2, ensure_ascii=False, allow_nan=False)
                output.write("\n")
                output.flush()
                os.fsync(output.fileno())
            staged.replace(self.state_path)
        except OSError as exc:
            raise LifecycleError(503, "The detector change could not be saved.") from exc
        finally:
            if staged is not None:
                with suppress(OSError):
                    staged.unlink(missing_ok=True)

    def _record(self, action, actor, reason, active, shadow, previous_active, can_rollback):
        revision = self._state["revision"] + 1
        after = {
            "active": active.identity if active is not None else None,
            "shadow": shadow.identity if shadow is not None else None,
            "previous_active": previous_active,
            "can_rollback": can_rollback,
        }
        entry = {
            "revision": revision, "action": action, "actor": actor, "reason": reason,
            "changed_at": datetime.now(timezone.utc).isoformat(),
            "before": {key: self._state[key] for key in _POINTERS}, "after": after,
        }
        state = {**self._state, **after, "revision": revision, "history": [*self._state["history"], entry]}
        self._write(state)
        self._snapshot = ServingSnapshot(revision, active, shadow, after["shadow"])
        self._state = state
        return self.describe(include_history=True)

    def change(self, action, actor, reason, expected_revision, *, candidate_id=None):
        with self._lock:
            if expected_revision != self._state["revision"]:
                raise LifecycleError(409, "Detector serving state changed. Refresh it before applying this decision.")
            actor, reason = actor.strip(), reason.strip()
            if not actor or not reason:
                raise LifecycleError(422, "Enter an operator name and a reason for the change.")
            if self._snapshot.active_error and action != "rollback":
                raise LifecycleError(409, "Restore the active bundle or roll back the primary before applying this change.")

            active = self._snapshot.active
            if action == "shadow":
                if active is not None and candidate_id == active.identity["candidate_id"]:
                    raise LifecycleError(409, "Choose a different research candidate for shadow scoring.")
                shadow = self._load(candidate_id) if candidate_id is not None else None
                shadow_identity = shadow.identity if shadow else None
                if shadow_identity == self._state["shadow"] and self._snapshot.shadow_error is None:
                    raise LifecycleError(409, "This shadow selection is already in effect.")
                return self._record("select_shadow" if shadow else "clear_shadow", actor, reason, active, shadow,
                                    self._state["previous_active"], self._state["can_rollback"])

            if action == "promote":
                if self._state["shadow"] is None:
                    raise LifecycleError(409, "Select a research shadow candidate before promotion.")
                next_active = self._restore(self._state["shadow"], require_qualified=True)
            elif action == "rollback":
                if not self._state["can_rollback"]:
                    raise LifecycleError(409, "There is no prior serving detector to restore.")
                next_active = self._restore(self._state["previous_active"], require_qualified=True)
            else:
                raise ValueError(f"Unknown serving action {action!r}.")
            return self._record(action, actor, reason, next_active, None, self._state["active"], True)
