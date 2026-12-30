"""POSIX capability walk. Pin each directory and never follow a link."""
import hashlib
import os
from pathlib import Path
import stat


def digest(value):
    return hashlib.sha256(value.encode("utf-8", "surrogateescape")).hexdigest()


def files(path, gap, suffixes):
    def visit(parent, name, location, remaining=()):
        ref = digest(location)
        try:
            info = os.stat(name, dir_fd=parent, follow_symlinks=False)
            directory = stat.S_ISDIR(info.st_mode)
            if not directory and (remaining or not stat.S_ISREG(info.st_mode)):
                gap(ref, 0, "link_or_special")
                return
            if not directory and Path(name).suffix.lower() not in suffixes:
                gap(ref, 0, "unsupported_extension")
                return
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
            fd = os.open(name, flags | (os.O_DIRECTORY if directory else 0), dir_fd=parent)
            try:
                if not os.path.samestat(info, os.fstat(fd)):
                    gap(ref, 0, "changed")
                elif remaining:
                    yield from visit(fd, remaining[0], location, remaining[1:])
                elif directory:
                    names = sorted(os.listdir(fd))
                    if not names:
                        gap(ref, 0, "empty_directory")
                    for child in names:
                        target = location + "/" + child
                        if child.startswith("."):
                            gap(digest(target), 0, "hidden_child")
                        else:
                            yield from visit(fd, child, target)
                else:
                    with os.fdopen(fd, "rb", closefd=False) as stream:
                        raw = stream.read()
                    if os.fstat(fd).st_mtime_ns != info.st_mtime_ns:
                        gap(ref, 0, "changed")
                    else:
                        yield location, Path(name).suffix.lower(), raw
            finally:
                os.close(fd)
        except OSError as exc:
            gap(ref, 0, type(exc).__name__)

    parts = path.absolute().parts
    if len(parts) < 2 or ".." in path.parts:
        gap(digest(str(path)), 0, "invalid_root")
        return
    yield from visit(None, parts[0], str(path.absolute()), parts[1:])
