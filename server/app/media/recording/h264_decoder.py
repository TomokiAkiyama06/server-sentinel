"""Full-frame decode of H.264 fMP4 segments in a confined child (Issue #313, D13).

The decoding half of ``ValidatedH264Segments``: after ``StructuralH264Fmp4``
accepted a segment, every one of its pictures is decoded by OpenH264
(``openh264dec``, Owner decision D13 2026-11-08) in a child process started
for that segment only::

    fdsrc fd=0 ! video/x-h264,stream-format=byte-stream,<declared size, rate>
      ! h264parse ! video/x-h264,alignment=au ! openh264dec
      ! video/x-raw,format=I420,<declared size>
      ! videoscale method=nearest-neighbour ! video/x-raw,width=16,height=16
      ! fdsink fd=1

The Main process writes the segment as one Annex B stream (SPS, PPS, then
every sample; ``annexb_stream``) to the child's stdin. Each decoded picture
leaves as a 16x16 I420 thumbnail (384 bytes), so the segment passes only when
the child exits 0 and its output is exactly ``sample_count`` x 384 bytes: a
picture the decoder dropped, an extra picture, or a picture of another size
(the caps after the decoder fix it to the declared size) refuses the segment.
Measured 2026-12-01 in a 2-CPU container with synthetic patterns: a 300-frame
720p segment decodes in 0.1 s (easy) to 1.7 s (noise at 18 Mbit/s), and the
thumbnail costs nothing next to the decode, unlike piping full pictures.

The child follows the Agent encoder child's rules (``agent/media_capture_agent/
h264_encoder.py``): an operator-installed ``gst-launch-1.0`` and plugin files
that must be root-controlled (checked at construction and again at every
start), no plugin directory scan, no registry, no ``gst-plugin-scanner``, only
the four plugin files below loadable, a minimal environment, stderr discarded,
its own process group (killed whatever the outcome), a time limit, and the
``h264_sandbox`` helper (Landlock read-only system paths, no TCP, memory,
core and file-size limits, parent-death signal). Without Landlock the decoder
refuses to be constructed: nothing is ever decoded unconfined.

Every refusal is one fixed ``RecordingError`` code; no child output, path or
exception text reaches a caller.
"""
from __future__ import annotations

import os
from pathlib import Path
import select
import signal
import stat
import subprocess
import sys
import sysconfig
import threading
import time

from . import h264_sandbox
from .fmp4_h264 import SegmentStructure, annexb_stream
from .model import RecordingError


# coreelements: fdsrc/fdsink/capsfilter; videoparsersbad: h264parse;
# openh264: openh264dec; videoconvertscale: videoscale.
DECODER_PLUGINS = ("libgstcoreelements.so", "libgstvideoparsersbad.so", "libgstopenh264.so",
                   "libgstvideoconvertscale.so")
THUMBNAIL = 16
THUMBNAIL_BYTES = THUMBNAIL * THUMBNAIL * 3 // 2  # I420
# Any fixed profile name lets h264parse proceed; it reads the real one from the SPS.
_PROFILE_NAMES = {66: "baseline", 77: "main", 100: "high"}
GSTREAMER_ENVIRONMENT = {
    "PATH": "/usr/bin:/bin", "LC_ALL": "C",
    "GST_PLUGIN_SYSTEM_PATH_1_0": "", "GST_PLUGIN_SYSTEM_PATH": "",
    "GST_PLUGIN_PATH_1_0": "", "GST_PLUGIN_PATH": "",
    "GST_REGISTRY_DISABLE": "yes", "GST_REGISTRY_FORK": "no",
}
HELPER = Path(h264_sandbox.__file__).resolve()
DEFAULT_TIMEOUT_SECONDS = 30.0
DEFAULT_MEMORY_BYTES = 1024 * 1024 * 1024
_READ_BYTES = 65536
_KILL_WAIT_SECONDS = 5.0


def default_plugin_dirs():
    multiarch = sysconfig.get_config_var("MULTIARCH")
    dirs = [f"/usr/lib/{multiarch}/gstreamer-1.0"] if multiarch else []
    return (*dirs, "/usr/lib64/gstreamer-1.0", "/usr/lib/gstreamer-1.0")


def require_root_controlled(path, *, executable=False):
    """The resolved file, if only root can replace it or its directories."""
    path = Path(path)
    if not path.is_absolute() or ".." in path.parts:
        raise RecordingError("SEGMENT_DECODER_UNAVAILABLE")
    try:
        path = path.resolve(strict=True)
        info = os.stat(path)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                or info.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
                or (executable and not info.st_mode & stat.S_IXUSR)):
            raise RecordingError("SEGMENT_DECODER_UNAVAILABLE")
        for parent in path.parents:
            parent_info = os.stat(parent)
            if parent_info.st_uid != 0 or parent_info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
                raise RecordingError("SEGMENT_DECODER_UNAVAILABLE")
    except OSError:
        raise RecordingError("SEGMENT_DECODER_UNAVAILABLE") from None
    return path


def decoder_argv(executable, structure, *, plugins):
    """The fixed decode pipeline for one segment; nothing else can be expressed."""
    if not isinstance(structure, SegmentStructure):
        raise RecordingError("SEGMENT_DECODER_UNAVAILABLE")
    if not plugins or any(not isinstance(item, str) or "," in item for item in plugins):
        raise RecordingError("SEGMENT_DECODER_UNAVAILABLE")
    profile = _PROFILE_NAMES.get(structure.profile_idc)
    if profile is None:
        raise RecordingError("SEGMENT_PROFILE_UNSUPPORTED")
    numerator, denominator = structure.frame_rate
    size = f"width={structure.width},height={structure.height}"
    return [str(executable), "-q", f"--gst-plugin-load={','.join(plugins)}",
            "fdsrc", "fd=0",
            "!", f"video/x-h264,stream-format=byte-stream,{size},"
                 f"framerate={numerator}/{denominator},profile={profile}",
            "!", "h264parse",
            "!", "video/x-h264,stream-format=byte-stream,alignment=au",
            "!", "openh264dec",
            "!", f"video/x-raw,format=I420,{size}",
            "!", "videoscale", "method=nearest-neighbour",
            "!", f"video/x-raw,width={THUMBNAIL},height={THUMBNAIL}",
            "!", "fdsink", "fd=1", "sync=false"]


class OpenH264FrameDecoder:
    """``FrameDecoder``: one confined ``openh264dec`` child per segment.

    Construction refuses (``RecordingError("SEGMENT_DECODER_UNAVAILABLE")``)
    when Landlock is unavailable or the executable, a plugin, the interpreter
    or the sandbox helper is missing or not root-controlled, so a host without
    the decoder packages fails its check instead of storing unchecked video.
    """

    def __init__(self, executable="/usr/bin/gst-launch-1.0", *, plugin_dirs=None,
                 timeout_seconds=DEFAULT_TIMEOUT_SECONDS, memory_bytes=DEFAULT_MEMORY_BYTES,
                 trust=require_root_controlled, sandbox_abi=h264_sandbox.abi_version,
                 python=sys.executable, helper=HELPER, popen=subprocess.Popen):
        if not 0 < timeout_seconds <= 600 or type(memory_bytes) is not int \
                or memory_bytes < h264_sandbox.MINIMUM_MEMORY:
            raise ValueError("invalid decoder limits")
        self._trust = trust
        if sandbox_abi() < 1 or not python:
            raise RecordingError("SEGMENT_DECODER_UNAVAILABLE")
        self.executable = trust(executable, executable=True)
        self.plugins = self._find_plugins(default_plugin_dirs() if plugin_dirs is None
                                          else plugin_dirs)
        self.python, self.helper = python, helper
        self._trusted_sandbox()
        self.timeout, self.memory = float(timeout_seconds), memory_bytes
        self.popen = popen

    def _find_plugins(self, plugin_dirs):
        for directory in plugin_dirs:
            candidates = [Path(directory) / name for name in DECODER_PLUGINS]
            if all(candidate.exists() for candidate in candidates):
                return tuple(self._trust(candidate) for candidate in candidates)
        raise RecordingError("SEGMENT_DECODER_UNAVAILABLE")

    def _trusted_sandbox(self):
        return self._trust(self.python, executable=True), self._trust(self.helper)

    def argv(self, structure):
        # Re-checked at every start: a package change is not trusted blindly.
        python, helper = self._trusted_sandbox()
        executable = self._trust(self.executable, executable=True)
        plugins = [str(self._trust(plugin)) for plugin in self.plugins]
        command = decoder_argv(executable, structure, plugins=plugins)
        reads = []
        for path in (*h264_sandbox.DEFAULT_READ_PATHS, str(executable), *plugins):
            reads += ["--read", path]
        return [str(python), "-I", "-S", "-B", str(helper), "--memory", str(self.memory),
                *reads, "--", *command]

    def decode_all(self, data: bytes, structure: SegmentStructure) -> None:
        if (not isinstance(structure, SegmentStructure) or structure.sample_count < 1
                or len(structure.sample_ranges) != structure.sample_count):
            raise RecordingError("SEGMENT_DECODER_UNAVAILABLE")
        stream = annexb_stream(data, structure)
        expected = structure.sample_count * THUMBNAIL_BYTES
        argv = self.argv(structure)
        if any(not isinstance(item, str) or "\0" in item for item in argv):
            raise RecordingError("SEGMENT_DECODER_UNAVAILABLE")
        try:
            process = self.popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                 stderr=subprocess.DEVNULL, close_fds=True,
                                 start_new_session=True, env=dict(GSTREAMER_ENVIRONMENT),
                                 cwd="/", bufsize=0)
        except (OSError, ValueError, subprocess.SubprocessError):
            raise RecordingError("SEGMENT_DECODER_UNAVAILABLE") from None
        writer = threading.Thread(target=_feed, args=(process.stdin, stream), daemon=True,
                                  name="segment-decoder-input")
        exited = False
        try:
            writer.start()
            received, timed_out = self._exchange(process, expected)
            exited = not timed_out and _await_exit(process.pid, _KILL_WAIT_SECONDS)
        finally:
            status = self._kill(process, writer)
        if not exited or status is None:
            raise RecordingError("SEGMENT_DECODE_TIMEOUT")
        if status == h264_sandbox.EXIT_REFUSED:
            raise RecordingError("SEGMENT_DECODER_UNAVAILABLE")
        if status != 0:
            raise RecordingError("SEGMENT_UNDECODABLE")
        if received != expected:
            raise RecordingError("SEGMENT_DECODED_FRAMES_MISMATCH")

    def _exchange(self, process, expected):
        """Count the child's output until it ends; ``(bytes, timed out)``."""
        deadline = time.monotonic() + self.timeout
        received = 0
        descriptor = process.stdout.fileno()
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return received, True
            readable, _, _ = select.select([descriptor], [], [], remaining)
            if not readable:
                continue
            chunk = os.read(descriptor, _READ_BYTES)
            if not chunk:
                return received, False
            # Counted, never kept; more than expected is already a refusal.
            received = min(received + len(chunk), expected + 1)

    @staticmethod
    def _kill(process, writer):
        """Kill the child's whole process group, then reap; the exit status or None.

        The group is signalled before the leader is reaped, so its ID cannot
        have been reused by another process group yet. The input pipe is
        closed only by the writer thread (a write to a killed child fails).
        """
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
        writer.join(_KILL_WAIT_SECONDS)
        try:
            process.stdout.close()
        except OSError:
            pass
        try:
            return process.wait(timeout=_KILL_WAIT_SECONDS)
        except subprocess.TimeoutExpired:
            return None


def _await_exit(pid, timeout):
    """Whether the child exited within ``timeout``; it stays unreaped."""
    deadline = time.monotonic() + timeout
    while True:
        try:
            if os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None:
                return True
        except ChildProcessError:
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.01)


def _feed(pipe, stream):
    try:
        pipe.write(stream)
    except (OSError, ValueError):
        pass  # The child exited or was killed; its status decides.
    try:
        pipe.close()
    except OSError:
        pass
