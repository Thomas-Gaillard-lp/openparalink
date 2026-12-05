# SPDX-License-Identifier: GPL-3.0-or-later
"""Private staging API for the future privileged importer.

No CLI or GUI calls this API in package 1. No active registry mutations.
Only administrator-owned private directories are accepted. Use a directory fd
for all file operations and never overwrite an existing profile.
"""
import os
import re
import stat
import uuid
from contextlib import contextmanager
from vpn_apps_wireguard import MAX_PROFILE, parse, render_private_profile

_NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9_-]{0,39}\Z')


def _filename(name):
    if not isinstance(name, str) or not _NAME.fullmatch(name):
        raise ValueError('Invalid WireGuard location name')
    return name.casefold() + '.conf'


@contextmanager
def _directory(path):
    if os.geteuid() != 0:
        raise PermissionError('Administrator required for private profile storage')
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if st.st_uid != 0 or stat.S_IMODE(st.st_mode) != 0o700:
            raise PermissionError('Expected administrator-owned private directory (0700)')
        yield fd
    finally:
        os.close(fd)


def stage_profile(directory, name, raw):
    """Validate then atomically publish a new mode-0600 file; return public metadata.

    Directory must already exist and be securely provisioned by the caller.
    Publication never replaces existing names, including case variants.
    """
    filename = _filename(name)
    profile = parse(raw)
    content = render_private_profile(profile).encode('ascii')
    with _directory(directory) as dfd:
        temporary = '.pending-' + uuid.uuid4().hex
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dfd)
        try:
            with os.fdopen(fd, 'wb') as stream:
                os.fchmod(stream.fileno(), 0o600)
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
            os.link(temporary, filename, src_dir_fd=dfd, dst_dir_fd=dfd, follow_symlinks=False)
        finally:
            os.unlink(temporary, dir_fd=dfd)
        os.fsync(dfd)
    return profile.public_metadata()


def load_profile(directory, name):
    """Load only an owned, single-link, mode-0600 regular file; revalidate content."""
    filename = _filename(name)
    with _directory(directory) as dfd:
        fd = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dfd)
        with os.fdopen(fd, 'rb') as stream:
            st = os.fstat(stream.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_nlink != 1 or stat.S_IMODE(st.st_mode) != 0o600:
                raise PermissionError('Unsafe private WireGuard profile file')
            raw = stream.read(MAX_PROFILE + 1)
    try:
        return parse(raw.decode('ascii'))
    except UnicodeError:
        raise ValueError('Invalid private WireGuard profile encoding') from None
