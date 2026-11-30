# SPDX-License-Identifier: GPL-3.0-or-later
"""Bounded, durable shutdown breadcrumbs; never record network or credential data."""
import datetime
import os
import stat
import sys
from pathlib import Path

EVENTS = frozenset(('requested', 'peer-down-begin', 'peer-down-done',
                    'probe-drain-begin', 'probe-drain-done', 'vpn-stop-begin',
                    'vpn-stop-done', 'apps-close-begin', 'apps-close-done',
                    'complete', 'failed', 'term', 'kill'))
LIMIT = 256 * 1024


def append_event(path, slot, event, pid=None):
    """Append a fixed-format breadcrumb and sync it before the next operation.

    Root callers hold the global mutation lock. Logging failure is reported but
    must not prevent a fail-closed disconnect. Never follow a symlink.
    """
    if event not in EVENTS or slot not in range(1, 9) or (
        pid is not None and (type(pid) is not int or pid <= 1)
    ):
        raise ValueError('Invalid shutdown event')
    path = Path(path)
    parent = path.parent.stat()
    if parent.st_uid != os.geteuid() or parent.st_mode & 0o022:
        raise PermissionError('Unsafe shutdown journal directory')
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1 or info.st_mode & 0o077:
            raise PermissionError('Unsafe shutdown journal file')
        if info.st_size >= LIMIT:
            # Keep one previous bounded journal; replacement stays in trusted dir.
            os.close(fd)
            fd = None
            os.replace(path, path.with_suffix('.previous'))
            fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        stamp = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='milliseconds')
        line = f'{stamp} slot={slot} {event}' + (f' pid={pid}' if pid is not None else '') + '\n'
        data = line.encode('ascii')
        while data:
            data = data[os.write(fd, data):]
        os.fsync(fd)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if fd is not None:
            os.close(fd)


def best_effort(path, slot, event, pid=None):
    try:
        append_event(path, slot, event, pid)
    except (OSError, ValueError) as error:
        print(f'Shutdown journal unavailable: {error}', file=sys.stderr)


if __name__ == '__main__':
    if os.geteuid() != 0 or len(sys.argv) != 4:
        sys.exit('Invalid journal request')
    best_effort(Path(sys.argv[1]), int(sys.argv[2]), sys.argv[3])
