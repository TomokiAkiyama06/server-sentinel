"""Full-frame decode of H.264 fMP4 segments in a confined child (Issue #313, D13).

Stand-in children (the test interpreter, never GStreamer) exercise the
counting, exit and time-limit rules; the sandbox helper is run for real where
the kernel has Landlock. One test decodes a synthetic test pattern encoded by
the real OpenH264 (``videotestsrc``, never a camera or a person) through the
real sandboxed ``openh264dec`` child; ``SERVER_OPENH264_REQUIRED=1`` makes it
fail instead of skip.
"""
from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

from app.media.recording import h264_sandbox
from app.media.recording.fmp4_h264 import StructuralH264Fmp4, annexb_stream
from app.media.recording.h264_decoder import (DECODER_PLUGINS, THUMBNAIL_BYTES,
                                              OpenH264FrameDecoder, decoder_argv,
                                              default_plugin_dirs)
from app.media.recording.model import RecordingError
from tests import test_recording_fmp4_h264 as fixtures


REQUIRED = os.environ.get("SERVER_OPENH264_REQUIRED") == "1"


def setUpModule():
    fixtures.setUpModule()


def trust(path, executable=False):
    return Path(path)


def landlock():
    return 1


def structure(**options):
    data = fixtures.segment_bytes(**options)
    frames = options.get("count", 30)
    start = 1_000_000
    return data, fixtures.check().inspect(
        fixtures.segment(data, start_ms=start, end_ms=start + frames * 1000 // 30))


def plugin_dir(temporary):
    for name in DECODER_PLUGINS:
        Path(temporary, name).touch()
    return temporary


class AnnexBTests(unittest.TestCase):
    def test_the_stream_is_the_parameter_sets_then_every_sample(self):
        data, facts = structure()
        stream = annexb_stream(data, facts)
        code = b"\x00\x00\x00\x01"
        self.assertTrue(stream.startswith(code + facts.sps + code + facts.pps + code))
        # 30 samples of one slice each, plus SPS and PPS.
        self.assertEqual(stream.count(code), 2 + 30)
        self.assertEqual(len(facts.sample_ranges), facts.sample_count)
        self.assertEqual(facts.frame_rate, (30, 1))


class ArgvTests(unittest.TestCase):
    def test_the_pipeline_is_fixed_and_sized_from_the_structure(self):
        _data, facts = structure()
        argv = decoder_argv("/usr/bin/gst-launch-1.0", facts, plugins=["/p/a.so", "/p/b.so"])
        self.assertEqual(argv[:3], ["/usr/bin/gst-launch-1.0", "-q",
                                    "--gst-plugin-load=/p/a.so,/p/b.so"])
        self.assertIn("video/x-h264,stream-format=byte-stream,width=1280,height=720,"
                      "framerate=30/1,profile=baseline", argv)
        self.assertIn("video/x-raw,format=I420,width=1280,height=720", argv)
        self.assertEqual(argv[-3:], ["fdsink", "fd=1", "sync=false"])
        for word in ("filesink", "location", "tcp", "udp", "souphttp", "pulse", "alsa"):
            self.assertFalse(any(word in item for item in argv), word)

    def test_a_profile_outside_the_names_is_refused(self):
        _data, facts = structure(parameter_set=fixtures.sps(profile=77))
        self.assertTrue(any(item.endswith(",profile=main")
                            for item in decoder_argv("/g", facts, plugins=["/p.so"])))
        object.__setattr__(facts, "profile_idc", 88)
        with self.assertRaises(RecordingError) as caught:
            decoder_argv("/g", facts, plugins=["/p.so"])
        self.assertEqual(str(caught.exception), "SEGMENT_PROFILE_UNSUPPORTED")


class ConstructionTests(unittest.TestCase):
    def test_no_landlock_or_no_plugins_means_no_decoder(self):
        with tempfile.TemporaryDirectory() as temporary:
            plugins = plugin_dir(temporary)
            with self.assertRaises(RecordingError):
                OpenH264FrameDecoder("/g", trust=trust, plugin_dirs=[plugins],
                                     sandbox_abi=lambda: 0)
        with tempfile.TemporaryDirectory() as temporary:
            with self.assertRaises(RecordingError) as caught:
                OpenH264FrameDecoder("/g", trust=trust, plugin_dirs=[temporary],
                                     sandbox_abi=landlock)
            self.assertEqual(str(caught.exception), "SEGMENT_DECODER_UNAVAILABLE")

    def test_files_writable_by_the_service_are_not_trusted(self):
        from app.media.recording.h264_decoder import require_root_controlled
        with tempfile.NamedTemporaryFile() as handle:
            with self.assertRaises(RecordingError):
                require_root_controlled(handle.name)
        self.assertEqual(require_root_controlled("/bin/sh", executable=True),
                         Path("/bin/sh").resolve())

    def test_every_start_rechecks_trust_and_confines_the_child(self):
        seen = []

        def counting(path, executable=False):
            seen.append(Path(path).name)
            return Path(path)

        with tempfile.TemporaryDirectory() as temporary:
            plugins = plugin_dir(temporary)
            decoder = OpenH264FrameDecoder("/usr/bin/gst-launch-1.0", trust=counting,
                                           plugin_dirs=[plugins], sandbox_abi=landlock,
                                           python="/usr/bin/python3", helper="/opt/helper.py",
                                           memory_bytes=256 << 20)
            seen.clear()
            _data, facts = structure()
            argv = decoder.argv(facts)
        self.assertIn("gst-launch-1.0", seen)
        self.assertIn("python3", seen)
        self.assertIn("helper.py", seen)
        self.assertTrue(set(DECODER_PLUGINS) <= set(seen))
        self.assertEqual(argv[:8], ["/usr/bin/python3", "-I", "-S", "-B", "/opt/helper.py",
                                    "--memory", str(256 << 20), "--read"])
        split = argv.index("--")
        self.assertEqual(argv[split + 1], "/usr/bin/gst-launch-1.0")
        reads = argv[7:split]
        for plugin in DECODER_PLUGINS:
            self.assertIn(str(Path(plugins) / plugin), reads)


CHILD = """
import os, sys, time
mode, frames = sys.argv[1], int(sys.argv[2])
if mode == "ignore-input":
    os.write(1, b"\\x00" * (frames * {size}))
    sys.exit(0)
data = sys.stdin.buffer.read()
if mode == "grandchild":
    if os.fork() == 0:
        time.sleep(60)  # holds stdout open
        os._exit(0)
    sys.exit(0)
if mode == "sleep":
    time.sleep(60)
count = {{"exact": frames, "fewer": frames - 1, "more": frames + 1}}.get(mode, frames)
os.write(1, b"\\x00" * (count * {size}))
sys.exit({{"fail": 1, "refused": 126}}.get(mode, 0))
""".format(size=THUMBNAIL_BYTES)


def running_members(group):
    """Processes of ``group`` that are not zombies (an init that does not reap
    orphans, as in a container, leaves killed ones as zombies)."""
    members = []
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            fields = (entry / "stat").read_text().rsplit(")", 1)[1].split()
        except OSError:
            continue
        if int(fields[2]) == group and fields[0] != "Z":
            members.append(int(entry.name))
    return members


class ChildTests(unittest.TestCase):
    def decoder(self, mode, frames, **options):
        launched = []

        def popen(argv, **kwargs):
            process = subprocess.Popen([sys.executable, "-I", "-c", CHILD, mode, str(frames)],
                                       **kwargs)
            launched.append(process)
            return process

        temporary = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, temporary)
        decoder = OpenH264FrameDecoder("/usr/bin/gst-launch-1.0", trust=trust,
                                       plugin_dirs=[plugin_dir(temporary)], sandbox_abi=landlock,
                                       python=sys.executable, helper="/opt/helper.py",
                                       popen=popen, **options)
        return decoder, launched

    def assertRefused(self, mode, code, frames=30, **options):
        data, facts = structure()
        decoder, launched = self.decoder(mode, frames, **options)
        with self.assertRaises(RecordingError) as caught:
            decoder.decode_all(data, facts)
        self.assertEqual(str(caught.exception), code)
        return launched

    def test_exactly_every_picture_passes(self):
        data, facts = structure()
        decoder, launched = self.decoder("exact", 30)
        decoder.decode_all(data, facts)
        self.assertIsNotNone(launched[0].returncode)

    def test_a_missing_or_extra_picture_is_refused(self):
        self.assertRefused("fewer", "SEGMENT_DECODED_FRAMES_MISMATCH")
        self.assertRefused("more", "SEGMENT_DECODED_FRAMES_MISMATCH")

    def test_a_failed_or_refused_child_is_refused(self):
        self.assertRefused("fail", "SEGMENT_UNDECODABLE")
        self.assertRefused("refused", "SEGMENT_DECODER_UNAVAILABLE")

    def test_a_child_not_reading_its_input_does_not_hang(self):
        # A large stream (more than a pipe buffer) to a child that never reads.
        data, facts = structure(count=300, gop=30)
        decoder, _launched = self.decoder("ignore-input", 300)
        started = time.monotonic()
        decoder.decode_all(data, facts)
        self.assertLess(time.monotonic() - started, 10)

    def test_the_time_limit_kills_the_child_and_its_group(self):
        started = time.monotonic()
        launched = self.assertRefused("sleep", "SEGMENT_DECODE_TIMEOUT", timeout_seconds=0.5)
        self.assertLess(time.monotonic() - started, 10)
        self.assertEqual(launched[0].returncode, -9)

    def test_a_descendant_holding_the_output_is_killed_with_the_group(self):
        launched = self.assertRefused("grandchild", "SEGMENT_DECODE_TIMEOUT",
                                      timeout_seconds=0.5)
        group = launched[0].pid
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if not running_members(group):
                break
            time.sleep(0.05)
        else:
            self.fail("a member of the decoder's process group survived")


class SandboxTests(unittest.TestCase):
    def test_the_command_line_is_strict(self):
        memory, reads, command = h264_sandbox.parse(
            ["--memory", str(256 << 20), "--read", "/usr", "--", "/usr/bin/true"])
        self.assertEqual((memory, reads, command), (256 << 20, ("/usr",), ["/usr/bin/true"]))
        for bad in ([], ["--", "/usr/bin/true"], ["--memory", "1", "--", "/usr/bin/true"],
                    ["--memory", str(256 << 20), "--", "true"],
                    ["--memory", str(256 << 20), "--read", "usr", "--", "/usr/bin/true"],
                    ["--memory", str(256 << 20), "--device-fd", "3", "--", "/usr/bin/true"]):
            with self.subTest(bad=bad), self.assertRaises(h264_sandbox.SandboxError):
                h264_sandbox.parse(bad)

    def run_confined(self, *command, memory=256 << 20):
        helper = Path(h264_sandbox.__file__).resolve()
        return subprocess.run([sys.executable, "-I", "-S", "-B", str(helper), "--memory",
                               str(memory), "--", *command],
                              capture_output=True, text=True, timeout=30, check=False)

    def test_the_child_reads_only_system_paths_under_its_limits(self):
        if h264_sandbox.abi_version() < 1:
            if REQUIRED:
                self.fail("SERVER_OPENH264_REQUIRED=1 but Landlock is unavailable")
            self.skipTest("Landlock is unavailable")
        python = str(Path(sys.executable).resolve())
        if not python.startswith(("/usr/", "/lib")):
            self.skipTest("the interpreter is outside the read-only system paths")
        probe = ("import resource, sys\n"
                 "print(resource.getrlimit(resource.RLIMIT_AS)[0],"
                 " resource.getrlimit(resource.RLIMIT_CORE)[0])\n"
                 "try:\n open(sys.argv[1]).close(); print('readable')\n"
                 "except PermissionError: print('denied')\n")
        with tempfile.NamedTemporaryFile() as outside:
            result = self.run_confined(python, "-I", "-S", "-c", probe, outside.name)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.split(), [str(256 << 20), "0", "denied"])

    def test_an_invalid_command_never_runs(self):
        result = subprocess.run([sys.executable, "-I", "-S", "-B",
                                 str(Path(h264_sandbox.__file__).resolve()), "--",
                                 "/usr/bin/true"], capture_output=True, timeout=30, check=False)
        self.assertEqual(result.returncode, h264_sandbox.EXIT_REFUSED)


def _openh264_available():
    gst = shutil.which("gst-launch-1.0")
    if not gst:
        return None
    for directory in default_plugin_dirs():
        if all((Path(directory) / name).exists() for name in DECODER_PLUGINS) and Path(
                directory, "libgstvideotestsrc.so").exists():
            return gst
    return None


class RealOpenH264Tests(unittest.TestCase):
    """A synthetic test pattern, encoded by OpenH264, through the real child."""

    def setUp(self):
        self.gst = _openh264_available()
        missing = None
        if self.gst is None:
            missing = "the OpenH264 GStreamer plugins are not installed"
        elif h264_sandbox.abi_version() < 1:
            missing = "Landlock is unavailable"
        elif not str(Path(sys.executable).resolve()).startswith(("/usr/", "/lib")):
            missing = "the interpreter is outside the read-only system paths"
        if missing:
            if REQUIRED:
                self.fail(f"SERVER_OPENH264_REQUIRED=1 but {missing}")
            self.skipTest(missing)

    def encoded_segment(self, count, gop):
        fmp4, annexb = fixtures.writer
        raw = subprocess.run(
            [self.gst, "-q", "videotestsrc", f"num-buffers={count}", "pattern=ball",
             "!", "video/x-raw,width=320,height=240,framerate=30/1,format=I420",
             "!", "openh264enc", "bitrate=500000", f"gop-size={gop}", "usage-type=camera",
             "enable-frame-skip=false",
             "!", "video/x-h264,stream-format=byte-stream,alignment=au,"
                  "profile=constrained-baseline",
             "!", "fdsink", "fd=1"], capture_output=True, timeout=120, check=True).stdout
        splitter = annexb.AccessUnitSplitter(max_nal_bytes=1 << 20, max_access_unit_bytes=1 << 20)
        units = splitter.feed(raw) + splitter.flush()
        validated = annexb.validate_segment(units, expected_count=count)
        return fmp4.write_segment(validated, timescale=90000, sample_duration=3000,
                                  sequence_number=1, base_decode_time=0)

    def decoder(self):
        return OpenH264FrameDecoder(self.gst, trust=trust, timeout_seconds=60)

    def test_every_picture_of_a_real_segment_decodes(self):
        data = self.encoded_segment(30, 15)
        facts = StructuralH264Fmp4(maximum_width=1920, maximum_height=1080).inspect(
            fixtures.segment(data))
        self.assertEqual((facts.width, facts.height, facts.sample_count), (320, 240, 30))
        self.decoder().decode_all(data, facts)

    def test_garbage_picture_data_is_refused(self):
        data = bytearray(self.encoded_segment(30, 15))
        facts = StructuralH264Fmp4(maximum_width=1920, maximum_height=1080).inspect(
            fixtures.segment(bytes(data)))
        # Overwrite the body of every IDR slice (sizes and NAL headers stay,
        # so the structure still passes): the pictures cannot be decoded.
        for index in range(0, 30, 15):
            offset, size = facts.sample_ranges[index]
            data[offset + 6:offset + size] = bytes([0xFF]) * (size - 6)
        facts = StructuralH264Fmp4(maximum_width=1920, maximum_height=1080).inspect(
            fixtures.segment(bytes(data)))
        with self.assertRaises(RecordingError) as caught:
            self.decoder().decode_all(bytes(data), facts)
        self.assertIn(str(caught.exception),
                      ("SEGMENT_UNDECODABLE", "SEGMENT_DECODED_FRAMES_MISMATCH"))

if __name__ == "__main__":
    unittest.main()
