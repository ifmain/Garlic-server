"""Adopt an accepted unversioned user-unit override under the operator's rollout lock."""
import json
import os
import stat

import guard
from arm import SHA256
from local_trial_promotion import (PERMANENT, SAFE_UNIT, SystemdUser, RolloutError,
                                   _check_order, _normalize_override)


def _owned(path, directory=False):
    info = path.lstat()
    expected = stat.S_ISDIR if directory else stat.S_ISREG
    if not expected(info.st_mode) or info.st_uid != os.geteuid():
        raise RolloutError("unexpected legacy file type or owner")
    return info


def adopt(trial, units, unit, role, binary, sha256, check_traffic):
    """Keep the live process. Retry safely after either file operation or a reload."""
    if not SAFE_UNIT.fullmatch(unit) or role not in ("exit", "entry", "coordinator"):
        raise RolloutError("invalid legacy unit or role")
    if not binary.is_absolute() or binary != binary.resolve(strict=True) or not SHA256.fullmatch(sha256):
        raise RolloutError("expected an absolute binary path and pinned SHA-256")
    # Legacy files can be mode 0664 inside an operator-private directory.
    for folder in (trial, units):
        if folder != folder.resolve(strict=True) or _owned(folder, True).st_mode & 0o077:
            raise RolloutError("operator-private directory required")
    folder = units / (unit + ".d")
    _owned(folder, True)
    old, new = folder / guard.OVERRIDE_NAME, folder / PERMANENT
    backend = SystemdUser()
    with guard.transition_lock(trial):
        for name in ("config.json", "event"):
            _owned(trial / name)
        cfg = json.loads((trial / "config.json").read_bytes())
        if (set(cfg) != {"unit", "previous", "override", "boot", "start"}
                or cfg["unit"] != unit or guard.read_event(trial) != "accepted"):
            raise RolloutError("expected an accepted unversioned trial for this unit")
        wanted = _normalize_override(dict(cfg, candidate=str(binary)), role)
        identity = guard.process_identity(guard.main_pid(unit), binary, sha256)

        def verify():
            if (not backend.effective(unit, binary, role) or not check_traffic()
                    or guard.process_identity(guard.main_pid(unit), binary, sha256) != identity):
                raise RolloutError("legacy process, start command or traffic did not verify")

        for path in (old, new):
            if os.path.lexists(path):
                _owned(path)
                if path.read_bytes() != wanted.encode():
                    raise RolloutError("drop-in differs from the accepted configuration")
        loaded = backend.dropins(unit)
        _check_order(loaded, old, new, True, unit)
        if not (old.exists() or new.exists()) or not ({old, new} & set(loaded)):
            raise RolloutError("accepted configuration is missing")
        verify()
        # Older deployments used a group-writable drop-in directory beneath
        # the private user-unit directory. v2 promotion requires owner writes.
        directory_fd = os.open(folder, os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            mode = stat.S_IMODE(os.fstat(directory_fd).st_mode)
            if mode & 0o022:
                os.fchmod(directory_fd, mode & ~0o022)
                os.fsync(directory_fd)
            if not old.exists() and new in loaded and old not in loaded:
                return False
            if not new.exists():
                guard.atomic_write(new, wanted)
            try:
                old.unlink(missing_ok=True)
                os.fsync(directory_fd)
                backend.reload()
                loaded = backend.dropins(unit)
                _check_order(loaded, old, new, True, unit)
                if new not in loaded or old in loaded:
                    raise RolloutError("permanent configuration did not load")
                verify()
            except Exception:
                guard.atomic_write(old, wanted)
                backend.reload()
                raise
            return True
        finally:
            os.close(directory_fd)
