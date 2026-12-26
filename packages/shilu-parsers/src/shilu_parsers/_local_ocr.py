"""Bounded subprocess I/O for explicitly trusted, local OCR installations."""

import hashlib
import io
import os
import signal
import stat
import subprocess
import threading
from pathlib import Path
from time import monotonic

LIMIT = 32 << 20
OUTPUT = 256 << 10


def trusted(path):
    path = Path(path)
    if not path.is_absolute() or not os.access(path, os.X_OK):
        raise ValueError("absolute local executable required")
    path = path.resolve(strict=True)
    info = path.stat()
    if not stat.S_ISREG(info.st_mode) or (os.name == "nt" and path.suffix.lower() != ".exe"):
        raise ValueError("invalid executable")
    if os.name != "nt":
        for item in (path, *path.parents):
            st = item.stat()
            if st.st_uid not in (0, os.getuid()) or (
                st.st_mode & 0o022 and not st.st_mode & stat.S_ISVTX
            ):
                raise ValueError("unsafe executable location")
    return path, (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)


def validate_image(data):
    if not data or len(data) > LIMIT:
        raise ValueError("OCR input size")
    if data.startswith(b"\x89PNG\r\n\x1a\n") and data[12:16] == b"IHDR":
        width, height = int.from_bytes(data[16:20], "big"), int.from_bytes(data[20:24], "big")
        if not 0 < width * height <= 4_000_000:
            raise ValueError("OCR pixel limit")
        return
    from PIL import Image

    with Image.open(io.BytesIO(data)) as image:
        if image.width * image.height > 4_000_000 or getattr(image, "n_frames", 1) != 1:
            raise ValueError("OCR pixel limit")


def execute(command, data, timeout):
    if timeout <= 0:
        raise TimeoutError("OCR deadline")
    environment = {"OMP_THREAD_LIMIT": "1", "LC_ALL": "C"}
    if os.name == "nt":
        environment["SystemRoot"] = os.environ["SystemRoot"]
    kwargs = (
        {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP}
        if os.name == "nt"
        else {"start_new_session": True}
    )
    process = subprocess.Popen(
        command,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        shell=False,
        env=environment,
        cwd=str(Path(command[0]).parent),
        **kwargs,
    )
    output = bytearray()
    failed = threading.Event()

    def send():
        try:
            with process.stdin as pipe:
                pipe.write(data)
        except (ValueError, OSError):
            failed.set()

    def receive():
        try:
            with process.stdout as pipe:
                output.extend(pipe.read(OUTPUT + 1))
        except (ValueError, OSError):
            failed.set()

    deadline = monotonic() + timeout
    writer = threading.Thread(target=send, daemon=True)
    reader = threading.Thread(target=receive, daemon=True)
    try:
        writer.start()
        reader.start()
        reader.join(max(0, deadline - monotonic()))
        if reader.is_alive():
            raise TimeoutError("OCR deadline")
        if len(output) > OUTPUT:
            raise RuntimeError("OCR output limit")
        code = process.wait(timeout=max(0, deadline - monotonic()))
        if code or failed.is_set():
            raise RuntimeError(f"OCR command failed with exit code {code}")
        return output.decode("utf-8", "replace")
    except subprocess.TimeoutExpired:
        raise TimeoutError("OCR deadline") from None
    finally:
        try:
            if os.name == "nt" and process.poll() is None:
                subprocess.run(
                    [
                        str(Path(os.environ["SystemRoot"]) / "System32/taskkill.exe"),
                        "/PID",
                        str(process.pid),
                        "/T",
                        "/F",
                    ],
                    timeout=1,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    shell=False,
                )
            elif os.name != "nt":
                os.killpg(process.pid, signal.SIGKILL)
        except (OSError, subprocess.SubprocessError):
            pass
        if process.poll() is None:
            process.kill()
        process.wait(timeout=1)
        reader.join(0.2)
        writer.join(0.2)


def tesseract():
    from .ocr import CommandOcrBackend

    installs = ["/usr/bin/tesseract", "/usr/local/bin/tesseract", "/opt/homebrew/bin/tesseract"]
    if os.name == "nt":
        installs = [r"C:\Program Files\Tesseract-OCR\tesseract.exe"]
    for name in installs:
        try:
            exe, _ = trusted(name)
            if not (
                exe.parent == Path(name).parent
                or exe.is_relative_to("/opt/homebrew/Cellar/tesseract")
                or exe.is_relative_to("/usr/local/Cellar/tesseract")
            ):
                continue
            probe = execute([str(exe), "--version"], b"", 2)
            if not probe.lower().startswith("tesseract "):
                continue
            languages = execute([str(exe), "--list-langs"], b"", 2).splitlines()
            langs = "+".join(x for x in ("chi_sim", "eng") if x in languages)
            if langs:
                return CommandOcrBackend(
                    [str(exe), "stdin", "stdout", "-l", langs],
                    backend_id="tesseract:" + hashlib.sha256((probe + langs).encode()).hexdigest()[:16],
                )
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
            continue
    return None


class LocalPages:
    """One budget per document, including fallback attempts."""

    def __init__(self, backends, *, pages=32, seconds=30):
        self.backends = tuple(backends)
        self.pages = pages
        self.remaining = pages
        self.seconds = seconds
        self.deadline = None
        self.backend_id = "none"
        self.reason = None

    def document(self):
        return LocalPages(self.backends, pages=self.pages, seconds=self.seconds)

    def extract_text(self, data, **options):
        from .ocr import CommandOcrBackend
        from .streams import Boundary, Corrupt

        self.reason = None
        if self.deadline is None:
            self.deadline = monotonic() + self.seconds
        self.remaining -= 1
        if self.remaining < 0 or monotonic() >= self.deadline:
            self.reason = "ocr_budget"
            return ""
        for backend in self.backends:
            try:
                available = self.deadline - monotonic()
                if available <= 0:
                    self.reason = "ocr_budget"
                    break
                if isinstance(backend, CommandOcrBackend):
                    from copy import copy

                    backend = copy(backend)
                    backend.timeout = min(backend.timeout, available)
                text = backend.extract_text(data, **options)
                if text.strip() and len(text.encode()) <= OUTPUT and monotonic() <= self.deadline:
                    self.reason = None
                    self.backend_id = getattr(backend, "backend_id", type(backend).__name__)
                    return text
            except (Boundary, Corrupt):
                raise
            except Exception:
                self.reason = "ocr_failed"
        self.reason = self.reason or "ocr_empty"
        return ""
