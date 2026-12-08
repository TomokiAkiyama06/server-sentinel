"""Issue #301 / #405: the LXD host's USB camera check and guarded re-pass (`infra/lxd/usb_repass.py`).

`"mode": "check"` (default; Owner decision 2026-11-16, Issue #405): the check
never removes or adds a device; it reports a camera that looks not passed.
`"mode": "auto"` (Owner decision 2026-12-07): one guarded re-pass per run,
latched after any failure (AutoTests). Synthetic only: a fake sysfs and /proc
tree in a temporary directory, an in-memory LXD and, for the REST client, a
local unix-socket HTTP server.
No real LXD, camera or host is touched. Serials and ids below are invented.
"""

import contextlib
import http.server
import importlib.util
import io
import json
import os
import shutil
import socketserver
import tempfile
import threading
import time
import unittest
import urllib.parse
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("usb_repass", ROOT / "infra/lxd/usb_repass.py")
repass = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(repass)

VENDOR, PRODUCT = "1d50", "6089"
SERIAL_1, SERIAL_2 = "SYNTH0001", "SYNTH0002"
PID = 4242
ATTENTION = "usb_repass_attention see=infra/lxd/README.md#manual-re-pass"


def camera(serial, **extra):
    return {"type": "usb", "vendorid": VENDOR, "productid": PRODUCT, "serial": serial, **extra}


class FakeLxd:
    """In-memory, read-only LXD: only the two reads the check may make.

    Any other attribute (a write of any kind) raises AttributeError, so a
    code path that tried to change the instance would fail the test.
    """

    def __init__(self, devices):
        self.devices = devices
        self.status = "Running"
        self.reads = []
        self.unreachable = 0  # instance reads that fail with `read_failure`
        self.read_failure = "usb_repass_lxd_unreachable"
        self.pid = PID

    def __call__(self, socket_path):
        return self

    def instance(self, name):
        self.reads.append(("instance", name))
        if self.unreachable:
            self.unreachable -= 1
            raise repass.Failure(self.read_failure)
        return {"status": self.status, "devices": json.loads(json.dumps(self.devices)),
                "config": {}, "profiles": ["default"]}

    def state(self, name):
        self.reads.append(("state", name))
        return {"pid": self.pid, "status": self.status}


class Host:
    """A fake sysfs and /proc for one QEMU process."""

    def __init__(self, base):
        self.sysfs = base / "sys"
        self.proc = base / "proc"
        self.sysfs.mkdir()
        (self.proc / str(PID) / "fd").mkdir(parents=True)
        self.uptime = 100000.0
        (self.proc / "uptime").write_text(f"{self.uptime:.2f} 1.00\n")
        self.set_age(3600)
        self.nodes = {}
        self.fd = 3

    def set_age(self, seconds):
        ticks = os.sysconf("SC_CLK_TCK")
        start = int((self.uptime - seconds) * ticks)
        fields = ["S"] + ["0"] * 18 + [str(start)] + ["0"] * 10
        (self.proc / str(PID) / "stat").write_text(f"{PID} (qemu-system-x86) " + " ".join(fields))

    def boot(self, uptime):
        """The host booted `uptime` seconds ago; QEMU started with it."""
        self.uptime = uptime
        (self.proc / "uptime").write_text(f"{uptime:.2f} 1.00\n")
        self.set_age(uptime)

    def plug(self, serial, bus, dev, entry=None, vendor=VENDOR):
        path = self.sysfs / (entry or f"{bus}-{dev}")
        path.mkdir(exist_ok=True)
        for name, value in (("idVendor", vendor), ("idProduct", PRODUCT), ("serial", serial),
                            ("busnum", str(bus)), ("devnum", str(dev))):
            (path / name).write_text(value + "\n")
        self.nodes[serial] = f"/dev/bus/usb/{bus:03d}/{dev:03d}"

    def link(self, target):
        os.symlink(target, self.proc / str(PID) / "fd" / str(self.fd))
        self.fd += 1

    def hold(self, serial, deleted=False):
        self.link(self.nodes[serial] + (" (deleted)" if deleted else ""))


def snapshot(directory):
    """Every file under `directory` with its bytes and mtime."""
    found = {}
    for path in sorted(Path(directory).rglob("*")):
        if path.is_file():
            found[str(path)] = (path.read_bytes(), path.stat().st_mtime_ns)
    return found


class CheckTests(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.base, True)
        self.host = Host(self.base)
        self.state = self.base / "state"
        self.state.mkdir()
        self.config = self.base / "config.json"
        self.write_config({"instance": "vm", "devices": ["cam1", "cam2"]})
        self.lxd = FakeLxd({"cam1": camera(SERIAL_1), "cam2": camera(SERIAL_2),
                            "eth0": {"type": "nic"}})
        self.clock = [1_000_000.0]
        self.sleeps = []

    def write_config(self, value, mode=0o600):
        self.config.write_text(json.dumps(value))
        os.chmod(self.config, mode)

    def write_state(self, pending, history=None):
        (self.state / "state.json").write_text(json.dumps({"pending": pending, "history": history or {}}))

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.clock[0] += seconds

    def run_once(self, check=False):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = repass.run(str(self.config), str(self.state), check=check, lxd_factory=self.lxd,
                              sleep=self.sleep, monotonic=lambda: self.clock[0],
                              sysfs=str(self.host.sysfs), proc=str(self.host.proc),
                              config_owner=os.getuid())
        return code, output.getvalue().splitlines()

    def looks_unpassed(self):
        """cam1 re-enumerated: QEMU holds only its deleted old node (2026-11-08)."""
        self.host.plug(SERIAL_1, 1, 15)
        self.host.link("/dev/bus/usb/001/003 (deleted)")
        self.write_config({"instance": "vm", "devices": ["cam1"]})

    def test_held_cameras_are_reported_held_without_a_settle(self):
        self.host.plug(SERIAL_1, 1, 15)
        self.host.plug(SERIAL_2, 9, 4)
        self.host.hold(SERIAL_1)
        self.host.hold(SERIAL_2)
        held = ["usb_repass_held device=cam1", "usb_repass_held device=cam2"]
        self.assertEqual((0, held), self.run_once())
        # Issue #402 (9): every camera held in one sample.
        self.assertEqual([], self.sleeps)
        self.assertEqual((0, held), self.run_once(check=True))

    def test_a_camera_not_held_is_reported_after_the_settle_and_two_samples(self):
        self.host.plug(SERIAL_1, 1, 15)
        self.host.plug(SERIAL_2, 9, 4)
        self.host.link("/dev/bus/usb/001/003 (deleted)")
        self.host.hold(SERIAL_2)
        code, lines = self.run_once()
        self.assertEqual([repass.SETTLE_SECONDS, repass.STABLE_GAP_SECONDS], self.sleeps)
        self.assertEqual((1, ["usb_repass_looks_unpassed device=cam1", "usb_repass_held device=cam2",
                              "usb_repass_qemu_usb_fds live=1 deleted=1", ATTENTION]), (code, lines))
        # Only reads, and cam1 is still configured as it was.
        self.assertEqual({"instance", "state"}, {kind for kind, _ in self.lxd.reads})
        self.assertEqual(camera(SERIAL_1), self.lxd.devices["cam1"])

    def test_check_reports_the_same_without_the_settle_and_exits_zero(self):
        self.looks_unpassed()
        self.assertEqual((0, ["usb_repass_looks_unpassed device=cam1",
                              "usb_repass_qemu_usb_fds live=0 deleted=1", ATTENTION]),
                         self.run_once(check=True))
        self.assertEqual([repass.STABLE_GAP_SECONDS], self.sleeps)

    def test_the_judgement_is_repeated_and_never_acts(self):
        # Every run reports again (nothing is remembered or rate limited) and
        # the instance and the state directory never change.
        self.looks_unpassed()
        before = snapshot(self.state)
        for _ in range(3):
            self.assertEqual(1, self.run_once()[0])
        self.assertEqual(camera(SERIAL_1), self.lxd.devices["cam1"])
        self.assertEqual(before, snapshot(self.state))
        self.assertEqual([], os.listdir(self.state))

    def test_logs_hold_no_identifier(self):
        self.looks_unpassed()
        self.write_state({"cam1": camera(SERIAL_1)})
        del self.lxd.devices["cam1"]
        _, lines = self.run_once()
        self.lxd.devices["cam1"] = camera(SERIAL_1)
        _, more = self.run_once()
        text = "\n".join(lines + more)
        for value in (SERIAL_1, VENDOR, PRODUCT, "/dev/bus", "001", "015"):
            self.assertNotIn(value, text)

    def test_absent_ambiguous_unsettled_and_unidentified_ask_for_nothing(self):
        self.write_config({"instance": "vm", "devices": ["cam1", "cam2", "cam3", "cam4"]})
        self.lxd.devices["cam3"] = {"type": "usb", "vendorid": VENDOR, "productid": PRODUCT}
        self.lxd.devices["cam4"] = camera("SYNTH0004")
        # cam1 absent; cam2 twice on the host (duplicate serial); cam3 has no
        # serial and its camera is present; cam4 re-numbers between samples.
        self.host.plug(SERIAL_2, 2, 5, entry="2-1")
        self.host.plug(SERIAL_2, 3, 6, entry="3-1")
        self.host.plug("", 4, 7, entry="4-1")
        self.host.plug("SYNTH0004", 5, 8, entry="5-1")
        original = self.sleep

        def renumber(seconds):
            original(seconds)
            if seconds == repass.STABLE_GAP_SECONDS:
                self.host.plug("SYNTH0004", 5, 9, entry="5-1")
        self.sleep = renumber
        self.assertEqual((0, ["usb_repass_absent device=cam1", "usb_repass_ambiguous device=cam2",
                              "usb_repass_unidentified device=cam3", "usb_repass_unsettled device=cam4",
                              "usb_repass_qemu_usb_fds live=0 deleted=0"]), self.run_once())

    def test_a_configured_device_missing_from_the_instance_asks_for_attention(self):
        # e.g. a manual re-pass whose add did not happen.
        self.write_config({"instance": "vm", "devices": ["eth0", "camX"]})
        self.assertEqual((1, ["usb_repass_unidentified device=eth0", "usb_repass_not_configured device=camX",
                              "usb_repass_qemu_usb_fds live=0 deleted=0", ATTENTION]), self.run_once())

    def test_pinned_or_duplicate_devices_are_not_judged(self):
        self.host.plug(SERIAL_1, 1, 15)
        self.host.plug(SERIAL_2, 9, 4)
        self.host.link("/dev/bus/usb/001/003 (deleted)")
        self.lxd.devices["cam1"] = camera(SERIAL_1, busnum="1")
        self.lxd.devices["cam2"] = camera(SERIAL_2, devnum="2")
        _, lines = self.run_once()
        self.assertEqual(["usb_repass_unidentified device=cam1", "usb_repass_unidentified device=cam2"],
                         lines[:2])
        self.lxd.devices["cam1"] = camera(SERIAL_1)
        self.lxd.devices["cam2"] = camera(SERIAL_1)
        _, lines = self.run_once()
        self.assertEqual(["usb_repass_ambiguous device=cam1", "usb_repass_ambiguous device=cam2"], lines[:2])

    def test_not_running_or_starting_vm_is_not_judged(self):
        self.looks_unpassed()
        self.lxd.status = "Stopped"
        self.assertEqual((0, ["usb_repass_instance_not_running"]), self.run_once())
        self.lxd.status = "Running"
        # Issue #405: the VM start's own USB resets came after 120 s.
        self.assertGreaterEqual(repass.MIN_QEMU_AGE_SECONDS, 300)
        self.host.set_age(repass.MIN_QEMU_AGE_SECONDS - 1)
        self.assertEqual((0, ["usb_repass_instance_starting"]), self.run_once())
        self.host.set_age(repass.MIN_QEMU_AGE_SECONDS + 1)
        self.assertEqual(1, self.run_once()[0])
        # No usable QEMU pid: a fixed failure, never a judgement.
        for pid in (None, 0, "4242"):
            with self.subTest(pid=pid):
                self.lxd.pid = pid
                with self.assertRaisesRegex(repass.Failure, "usb_repass_qemu_unreadable"):
                    self.run_once()

    def test_pending_records_are_reported_and_never_restored(self):
        # 2026-11-08: the old automatic re-pass left records behind.
        self.host.plug(SERIAL_1, 1, 15)
        self.host.plug(SERIAL_2, 9, 4)
        self.host.hold(SERIAL_1)
        self.host.hold(SERIAL_2)
        self.write_state({"cam1": camera(SERIAL_1), "cam2": camera(SERIAL_2, required="false"),
                          "cam9": camera("SYNTH0009")}, {"cam1": [1.0]})
        before = snapshot(self.state)
        code, lines = self.run_once()
        self.assertEqual((1, ["usb_repass_pending_record device=cam1",
                              "usb_repass_pending_record device=cam2",
                              "usb_repass_pending_record device=cam9",
                              "usb_repass_pending_device_present device=cam1",
                              "usb_repass_pending_device_differs device=cam2",
                              "usb_repass_pending_device_missing device=cam9",
                              "usb_repass_held device=cam1", "usb_repass_held device=cam2",
                              ATTENTION]), (code, lines))
        # Not added back, and the record is kept for the manual step.
        self.assertNotIn("cam9", self.lxd.devices)
        self.assertEqual(before, snapshot(self.state))
        # A stale record alone (the device is there as recorded) asks for nothing.
        self.write_state({"cam1": camera(SERIAL_1)})
        self.assertEqual((0, ["usb_repass_pending_record device=cam1",
                              "usb_repass_pending_device_present device=cam1",
                              "usb_repass_held device=cam1", "usb_repass_held device=cam2"]),
                         self.run_once())

    def test_pending_records_are_reported_while_the_vm_is_stopped_and_lxd_is_not_ready(self):
        self.write_state({"cam1": camera(SERIAL_1)})
        del self.lxd.devices["cam1"]
        self.lxd.status = "Stopped"
        self.assertEqual((0, ["usb_repass_pending_record device=cam1",
                              "usb_repass_pending_device_missing device=cam1",
                              "usb_repass_instance_not_running", ATTENTION]), self.run_once(check=True))
        self.assertEqual(1, self.run_once()[0])
        # Shown before anything that needs LXD (PR #419 review).
        self.host.boot(30)
        self.lxd.unreachable = 1000
        self.assertEqual((0, ["usb_repass_pending_record device=cam1", "usb_repass_lxd_not_ready"]),
                         self.run_once(check=True))

    def test_an_unreadable_state_is_reported_kept_and_the_cameras_are_still_judged(self):
        self.host.plug(SERIAL_1, 1, 15)
        self.host.hold(SERIAL_1)
        self.write_config({"instance": "vm", "devices": ["cam1"]})
        for content in (b"{not json", b'{"pending": [], "history": {}}',
                        b'{"pending": {"../x": {}}, "history": {}}', b'[]'):
            with self.subTest(content=content):
                (self.state / "state.json").write_bytes(content)
                self.assertEqual((1, ["usb_repass_state_unreadable", "usb_repass_held device=cam1",
                                      ATTENTION]), self.run_once())
                self.assertEqual(content, (self.state / "state.json").read_bytes())
        # The history the old version wrote is ignored, whatever it holds.
        self.write_state({}, {"cam1": "not a list"})
        self.assertEqual((0, ["usb_repass_held device=cam1"]), self.run_once())

    def test_lxd_not_answering_right_after_boot_is_waited_for(self):
        # Issue #402 (7).
        self.looks_unpassed()
        self.host.boot(30)
        self.lxd.unreachable = 2
        self.assertEqual((0, ["usb_repass_instance_starting"]), self.run_once())
        self.assertEqual([repass.LXD_WAIT_GAP_SECONDS] * 2, self.sleeps)

    def test_lxd_still_not_answering_after_boot_ends_the_run_without_failing(self):
        self.looks_unpassed()
        self.host.boot(30)
        self.lxd.unreachable = 1000
        self.assertEqual((0, ["usb_repass_lxd_not_ready"]), self.run_once())
        self.assertLessEqual(sum(self.sleeps), repass.LXD_WAIT_SECONDS)

    def test_lxd_not_answering_later_than_boot_still_fails(self):
        self.looks_unpassed()
        self.host.boot(repass.BOOT_GRACE_SECONDS + 1)
        self.lxd.unreachable = 1000
        with self.assertRaisesRegex(repass.Failure, "usb_repass_lxd_unreachable"):
            self.run_once()
        self.assertEqual([], self.sleeps)
        self.host.boot(30)
        self.lxd.unreachable = 1
        self.lxd.read_failure = "usb_repass_instance_unreadable"
        with self.assertRaisesRegex(repass.Failure, "usb_repass_instance_unreadable"):
            self.run_once()
        self.assertEqual([], self.sleeps)

    def test_configuration_is_validated(self):
        self.write_config({"instance": "vm", "devices": ["cam1"]}, mode=0o620)
        with self.assertRaisesRegex(repass.Failure, "usb_repass_config_unsafe"):
            self.run_once()
        self.write_config({"instance": "vm", "devices": ["cam1"]})
        with self.assertRaisesRegex(repass.Failure, "usb_repass_config_unsafe"):
            repass.load_config(str(self.config), owner=os.getuid() + 1)
        for value in ({"instance": "vm"}, {"instance": "vm", "devices": []},
                      {"instance": "vm", "devices": ["a", "a"]},
                      {"instance": "vm", "devices": ["c1", "c2", "c3", "c4", "c5"]},
                      {"instance": "vm;rm", "devices": ["cam1"]},
                      {"instance": "vm", "devices": ["../cam"]},
                      {"instance": "vm", "devices": ["cam1"], "socket": "relative"},
                      {"instance": "vm", "devices": ["cam1"], "extra": 1}, ["cam1"]):
            with self.subTest(value=value):
                self.write_config(value)
                with self.assertRaisesRegex(repass.Failure, "usb_repass_config_invalid"):
                    self.run_once()
        os.unlink(self.config)
        os.symlink(self.base / "missing", self.config)
        with self.assertRaisesRegex(repass.Failure, "usb_repass_config_unreadable"):
            self.run_once()

    def test_identity_needs_all_three_values(self):
        self.assertEqual((VENDOR, PRODUCT, SERIAL_1), repass.identity(camera(SERIAL_1)))
        self.assertEqual(("1d50", "abcd", "S"), repass.identity(camera("S", productid="ABCD")))
        for device in ({"type": "usb", "vendorid": VENDOR, "productid": PRODUCT},
                       camera(""), camera(SERIAL_1, vendorid="zz"), {**camera(SERIAL_1), "type": "disk"},
                       "usb"):
            with self.subTest(device=device):
                self.assertIsNone(repass.identity(device))

    def test_deleted_nodes_are_counted_not_held(self):
        self.host.link("/dev/bus/usb/001/003 (deleted)")
        self.host.link("/dev/bus/usb/001/004 (deleted)")
        self.host.link("/dev/kvm")
        self.host.link("/dev/bus/usb/009/004")
        self.host.link("/dev/bus/usb/009/004")
        self.assertEqual(({"/dev/bus/usb/009/004"}, 2), repass.usb_fds(PID, str(self.host.proc)))
        self.assertEqual({"/dev/bus/usb/009/004"}, repass.held_nodes(PID, str(self.host.proc)))

    def test_main_requires_root_and_reports_failures_with_a_fixed_word(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output), mock.patch.object(repass.os, "geteuid", return_value=1000):
            self.assertEqual(2, repass.main(["--config", str(self.config)]))
        self.assertEqual("usb_repass_requires_root\n", output.getvalue())
        output = io.StringIO()
        with contextlib.redirect_stdout(output), mock.patch.object(repass.os, "geteuid", return_value=0):
            self.assertEqual(1, repass.main(["--config", str(self.base / "missing.json"), "--check"]))
        self.assertEqual("usb_repass_config_unreadable\n", output.getvalue())




ROOT_HUB = ("1d6b", "0003", "0000:00:1d.0")


class WritableLxd(FakeLxd):
    """FakeLxd with the auto mode's calls: device updates and the guest check.

    The guest is modelled from the fake host: it lists the cameras whose
    current node QEMU holds live (plus a root hub), unless a test overrides
    it with `guest` or makes the check fail with `guest_failure`.
    """

    def __init__(self, devices, host):
        super().__init__(devices)
        self.host = host
        self.calls = []
        self.guest = None
        self.guest_failure = None
        self.failures = {}
        self.before_put = None
        self.on_add = None

    def put_devices(self, name, devices, require):
        current = json.loads(json.dumps(self.devices))
        if not require(current):
            raise repass.NotSent("usb_repass_changed")
        new = devices(json.loads(json.dumps(current)))
        kind = "remove" if len(new) < len(current) else "add"
        self.calls.append((kind, sorted(set(current) ^ set(new))[0]))
        if self.before_put:
            self.before_put(kind)
        failure = self.failures.get(kind)
        if isinstance(failure, list):
            failure = failure.pop(0) if failure else None
        if failure is not None:
            raise failure
        self.devices = new
        if kind == "add" and self.on_add:
            self.on_add()

    def guest_usb(self, name):
        self.calls.append(("guest",))
        if self.guest_failure:
            raise repass.Failure(self.guest_failure)
        if self.guest is not None:
            return set(self.guest)
        held = repass.held_nodes(PID, str(self.host.proc))
        return {ROOT_HUB} | {(VENDOR, PRODUCT, serial) for serial, node in self.host.nodes.items()
                             if node in held}


class AutoTests(unittest.TestCase):
    """Owner decision 2026-12-07: the guarded automatic re-pass (`"mode": "auto"`)."""

    def setUp(self):
        self.base = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.base, True)
        self.host = Host(self.base)
        self.state = self.base / "state"
        self.state.mkdir(mode=0o700)
        os.chmod(self.state, 0o700)
        self.config = self.base / "config.json"
        self.write_config()
        self.cam1 = camera(SERIAL_1, required="false")
        self.lxd = WritableLxd({"cam1": self.cam1, "cam2": camera(SERIAL_2),
                                "eth0": {"type": "nic"}}, self.host)
        self.lxd.on_add = lambda: self.host.hold(SERIAL_1)
        self.clock = [1_000_000.0]
        self.wall = [1_800_000_000.0]
        self.sleeps = []
        # cam2 passed and held; cam1 re-enumerated: QEMU holds its deleted
        # old node only (the Issue #405 comment of 2026-11-17).
        self.host.plug(SERIAL_2, 9, 4)
        self.host.hold(SERIAL_2)
        self.host.plug(SERIAL_1, 1, 15)
        self.host.link("/dev/bus/usb/001/003 (deleted)")

    def write_config(self, mode="auto", devices=("cam1", "cam2")):
        self.config.write_text(json.dumps({"instance": "vm", "devices": list(devices), "mode": mode}))
        os.chmod(self.config, 0o600)

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.clock[0] += seconds
        self.wall[0] += seconds

    def advance(self, seconds=300):
        self.clock[0] += seconds
        self.wall[0] += seconds

    def run_once(self, check=False):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = repass.run(str(self.config), str(self.state), check=check, lxd_factory=self.lxd,
                              sleep=self.sleep, now=lambda: self.wall[0],
                              monotonic=lambda: self.clock[0], sysfs=str(self.host.sysfs),
                              proc=str(self.host.proc), config_owner=os.getuid())
        return code, output.getvalue().splitlines()

    def writes(self):
        return [call for call in self.lxd.calls if call[0] != "guest"]

    def latch(self):
        path = self.state / "latch.json"
        return json.loads(path.read_text()) if path.exists() else None

    def auto_state(self):
        return json.loads((self.state / "auto.json").read_text())

    def backups(self):
        return sorted(self.state.glob("devices-*.json"))

    def two_runs(self):
        """The first sighting and, 5 minutes later, the run that may act."""
        first = self.run_once()
        self.advance()
        return first, self.run_once()

    def test_two_consecutive_sightings_and_every_guard_lead_to_one_verified_re_pass(self):
        (code, lines), second = self.two_runs()
        self.assertEqual((1, ["usb_repass_looks_unpassed device=cam1", "usb_repass_held device=cam2",
                              "usb_repass_qemu_usb_fds live=1 deleted=1",
                              "usb_repass_auto_waiting device=cam1", ATTENTION]), (code, lines))
        self.assertEqual((0, ["usb_repass_looks_unpassed device=cam1", "usb_repass_held device=cam2",
                              "usb_repass_qemu_usb_fds live=1 deleted=1",
                              "usb_repass_auto_removing device=cam1",
                              "usb_repass_auto_adding device=cam1",
                              "usb_repass_repassed device=cam1"]), second)
        # The guard's guest check, then remove and add, then the verification
        # in the guest.
        self.assertEqual([("guest",), ("remove", "cam1"), ("add", "cam1"), ("guest",)], self.lxd.calls)
        # Re-added with every key it had (README "Manual re-pass").
        self.assertEqual(self.cam1, self.lxd.devices["cam1"])
        self.assertIsNone(self.latch())
        [backup] = self.backups()
        self.assertEqual(0o600, backup.stat().st_mode & 0o777)
        saved = json.loads(backup.read_text())
        self.assertEqual("vm", saved["instance"])
        self.assertEqual(self.cam1, saved["devices"]["cam1"])
        self.assertEqual({"cam1", "cam2", "eth0"}, set(saved["devices"]))
        state = self.auto_state()
        self.assertEqual(["cam1"], [entry[0] for entry in state["history"]])
        self.assertEqual({}, state["observed"])
        self.assertEqual(0o600, (self.state / "auto.json").stat().st_mode & 0o777)
        # The next run finds both held.
        self.advance()
        self.assertEqual((0, ["usb_repass_held device=cam1", "usb_repass_held device=cam2"]),
                         self.run_once())

    def test_the_backup_and_the_latch_exist_before_the_remove_is_sent(self):
        seen = []

        def before_put(kind):
            if kind == "remove":
                seen.append((len(self.backups()), (self.latch() or {}).get("reason"),
                             len(self.auto_state()["history"])))
        self.lxd.before_put = before_put
        self.two_runs()
        self.assertEqual([(1, "in_progress", 1)], seen)

    def test_check_mode_and_the_check_flag_never_act_or_write(self):
        self.write_config(mode="check")
        for _ in range(3):
            self.assertEqual(1, self.run_once()[0])
            self.advance()
        self.write_config(mode="auto")
        for _ in range(3):
            self.assertEqual(0, self.run_once(check=True)[0])
            self.advance()
        self.assertEqual([], self.lxd.calls)
        self.assertEqual([], os.listdir(self.state))

    def test_sightings_that_are_not_consecutive_start_again(self):
        cases = {
            "too_far_apart": lambda: self.advance(repass.CONSECUTIVE_MAX_SECONDS + 1),
            # A run's own settle and second sample advance the clock too.
            "too_close": lambda: self.advance(repass.CONSECUTIVE_MIN_SECONDS - 1
                                              - repass.SETTLE_SECONDS - repass.STABLE_GAP_SECONDS),
            "other_qemu": lambda: self.lxd.__setattr__("pid", PID + 1),
            "other_node": lambda: self.host.plug(SERIAL_1, 1, 16, entry="1-15"),
        }
        for case, change in cases.items():
            with self.subTest(case=case):
                self.setUp()
                if case == "other_qemu":
                    other = self.host.proc / str(PID + 1)
                    shutil.copytree(self.host.proc / str(PID), other, symlinks=True)
                self.run_once()
                if case not in ("too_far_apart", "too_close"):
                    self.advance()
                change()
                code, lines = self.run_once()
                self.assertEqual(1, code)
                self.assertIn("usb_repass_auto_waiting device=cam1", lines)
                self.assertEqual([], self.lxd.calls)

    def test_a_run_that_judges_nothing_in_between_breaks_the_sightings(self):
        self.run_once()
        self.advance(100)
        self.host.set_age(repass.MIN_QEMU_AGE_SECONDS - 1)
        self.assertEqual((0, ["usb_repass_instance_starting"]), self.run_once())
        self.host.set_age(3600)
        self.advance(100)
        self.assertIn("usb_repass_auto_waiting device=cam1", self.run_once()[1])
        self.assertEqual([], self.lxd.calls)
        # A held sighting in between, too.
        self.advance(100)
        self.host.hold(SERIAL_1)
        self.run_once()
        self.assertEqual({}, self.auto_state()["observed"])

    def test_a_guest_that_has_the_camera_or_cannot_answer_stops_everything(self):
        # Issue #405: the host-side signal reported healthy cameras.
        self.lxd.guest = {ROOT_HUB, (VENDOR, PRODUCT, SERIAL_1), (VENDOR, PRODUCT, SERIAL_2)}
        _, (code, lines) = self.two_runs()
        self.assertEqual(1, code)
        self.assertIn("usb_repass_auto_skipped reason=guest_has_camera device=cam1", lines)
        self.lxd.guest = None
        self.lxd.guest_failure = "usb_repass_guest_exec_refused"
        self.advance()
        code, lines = self.run_once()
        self.assertEqual(1, code)
        self.assertIn("usb_repass_guest_exec_refused", lines)
        self.assertIn("usb_repass_auto_skipped reason=guest_unreadable device=cam1", lines)
        self.assertEqual([], self.writes())
        self.assertIsNone(self.latch())
        self.assertEqual([], self.backups())
        self.assertEqual([], self.auto_state()["history"])

    def test_no_fd_on_a_deleted_node_does_nothing(self):
        for entry in os.listdir(self.host.proc / str(PID) / "fd"):
            if os.readlink(self.host.proc / str(PID) / "fd" / entry).endswith("(deleted)"):
                os.unlink(self.host.proc / str(PID) / "fd" / entry)
        _, (code, lines) = self.two_runs()
        self.assertEqual(1, code)
        self.assertIn("usb_repass_auto_skipped reason=no_deleted_fd device=cam1", lines)
        self.assertEqual([], self.lxd.calls)

    def test_a_host_change_after_the_guest_check_does_nothing(self):
        original = self.lxd.guest_usb

        def guest_then_renumber(name):
            found = original(name)
            self.host.plug(SERIAL_1, 1, 17, entry="1-15")
            return found
        self.lxd.guest_usb = guest_then_renumber
        _, (code, lines) = self.two_runs()
        self.assertIn("usb_repass_auto_skipped reason=host_changed device=cam1", lines)
        self.assertEqual([], self.writes())

    def test_a_failed_add_latches_and_nothing_is_ever_retried(self):
        # Issue #405: QEMU refused the add (`/dev/fdset`); retries did not help.
        self.lxd.failures["add"] = repass.Failure("usb_repass_operation_failed")
        _, (code, lines) = self.two_runs()
        self.assertEqual(1, code)
        self.assertEqual(["usb_repass_auto_removing device=cam1", "usb_repass_auto_adding device=cam1",
                          "usb_repass_operation_failed step=add device=cam1",
                          "usb_repass_auto_latch reason=add_failed device=cam1",
                          repass.LATCHED, ATTENTION], lines[3:])
        self.assertEqual("add_failed", self.latch()["reason"])
        self.assertNotIn("cam1", self.lxd.devices)
        calls = list(self.lxd.calls)
        for _ in range(4):
            self.advance()
            code, lines = self.run_once()
            self.assertEqual(1, code)
            self.assertEqual(repass.LATCHED, lines[0])
            self.assertEqual(ATTENTION, lines[-1])
        self.assertEqual(calls, self.lxd.calls)
        # The latch is shown in check mode and under --check too.
        self.assertEqual(0, self.run_once(check=True)[0])
        self.write_config(mode="check")
        self.assertEqual(repass.LATCHED, self.run_once()[1][0])

    def test_a_failed_or_unknown_remove_latches(self):
        self.lxd.failures["remove"] = repass.Failure("usb_repass_lxd_unreachable")
        _, (code, lines) = self.two_runs()
        self.assertEqual(1, code)
        self.assertIn("usb_repass_auto_latch reason=remove_failed device=cam1", lines)
        self.assertEqual("remove_failed", self.latch()["reason"])
        self.assertEqual([("guest",), ("remove", "cam1")], self.lxd.calls)

    def test_a_remove_refused_before_it_was_sent_changes_nothing_and_does_not_latch(self):
        self.lxd.failures["remove"] = repass.NotSent("usb_repass_etag_missing")
        _, (code, lines) = self.two_runs()
        self.assertEqual(1, code)
        self.assertIn("usb_repass_auto_skipped reason=remove_not_sent device=cam1", lines)
        self.assertIsNone(self.latch())
        self.assertEqual(self.cam1, self.lxd.devices["cam1"])

    def test_an_add_that_is_not_verified_latches(self):
        # QEMU does not open the new node.
        self.lxd.on_add = None
        _, (code, lines) = self.two_runs()
        self.assertEqual(1, code)
        self.assertIn("usb_repass_auto_latch reason=verify_failed device=cam1", lines)
        self.assertLessEqual(sum(s for s in self.sleeps if s == repass.VERIFY_GAP_SECONDS),
                             repass.VERIFY_SECONDS + repass.VERIFY_GAP_SECONDS)
        # QEMU holds it but the guest does not list it.
        self.setUp()
        self.lxd.guest = {ROOT_HUB, (VENDOR, PRODUCT, SERIAL_2)}
        _, (code, lines) = self.two_runs()
        self.assertIn("usb_repass_auto_latch reason=verify_failed device=cam1", lines)
        self.assertEqual(1 + repass.VERIFY_GUEST_ATTEMPTS,
                         self.lxd.calls.count(("guest",)))

    def test_a_run_that_dies_after_the_remove_leaves_the_latch(self):
        self.lxd.failures["add"] = KeyboardInterrupt()
        self.run_once()
        self.advance()
        with self.assertRaises(KeyboardInterrupt), contextlib.redirect_stdout(io.StringIO()):
            self.run_once()
        self.assertEqual("in_progress", self.latch()["reason"])
        self.lxd.failures = {}
        self.advance()
        code, lines = self.run_once()
        self.assertEqual((1, repass.LATCHED), (code, lines[0]))
        self.assertEqual([("guest",), ("remove", "cam1"), ("add", "cam1")], self.lxd.calls)

    def test_a_second_re_pass_of_one_camera_within_an_hour_latches(self):
        self.two_runs()
        self.assertIsNone(self.latch())
        # cam1 re-enumerates again.
        self.host.plug(SERIAL_1, 1, 20, entry="1-15")
        self.advance()
        self.run_once()
        self.advance()
        code, lines = self.run_once()
        self.assertEqual(1, code)
        self.assertIn("usb_repass_auto_latch reason=rate_cap device=cam1", lines)
        self.assertEqual(1, self.lxd.calls.count(("remove", "cam1")))

    def test_more_than_six_re_passes_a_day_latches(self):
        moment = self.wall[0] + repass.CONSECUTIVE_MIN_SECONDS
        history = [["cam2", moment - 7200 - 600 * i] for i in range(repass.MAX_PER_DAY)]
        # A stamp older than a day no longer counts.
        history.append(["cam1", moment - repass.DAY_SECONDS - 3600])
        (self.state / "auto.json").write_text(json.dumps({"observed": {}, "history": history}))
        _, (code, lines) = self.two_runs()
        self.assertIn("usb_repass_auto_latch reason=rate_cap device=cam1", lines)
        # Only for the camera every other guard let through (PR #442 review).
        self.assertEqual([("guest",)], self.lxd.calls)
        self.assertEqual(repass.MAX_PER_DAY, len(self.auto_state()["history"]))

    def test_a_clock_stepped_back_counts_against_the_cap(self):
        future = self.wall[0] + 3 * 3600
        (self.state / "auto.json").write_text(json.dumps({"observed": {}, "history": [["cam1", future]]}))
        _, (code, lines) = self.two_runs()
        self.assertIn("usb_repass_auto_latch reason=rate_cap device=cam1", lines)

    def test_at_most_one_camera_per_run(self):
        # Both re-enumerated; QEMU holds neither.
        self.lxd.on_add = lambda: (self.host.hold(SERIAL_1), self.host.hold(SERIAL_2))
        for entry in os.listdir(self.host.proc / str(PID) / "fd"):
            os.unlink(self.host.proc / str(PID) / "fd" / entry)
        self.host.link("/dev/bus/usb/001/003 (deleted)")
        self.host.link("/dev/bus/usb/009/002 (deleted)")
        self.host.plug(SERIAL_2, 9, 5, entry="9-4")
        self.lxd.on_add = lambda: self.host.hold(SERIAL_1)
        first, (code, lines) = self.two_runs()
        self.assertIn("usb_repass_auto_waiting device=cam2", first[1])
        self.assertEqual(1, code)  # cam2 still needs a re-pass
        self.assertIn("usb_repass_repassed device=cam1", lines)
        self.assertEqual([("remove", "cam1"), ("add", "cam1")], self.writes())
        # cam2's sighting was kept: the next run re-passes it.
        self.lxd.on_add = lambda: self.host.hold(SERIAL_2)
        self.advance()
        code, lines = self.run_once()
        self.assertEqual(0, code)
        self.assertIn("usb_repass_repassed device=cam2", lines)
        self.assertEqual(2, len(self.backups()))

    def test_a_guest_rejection_of_one_camera_moves_on_to_the_next(self):
        # PR #442 review: both re-enumerated, the guest keeps a stale cam1, so
        # the guard refuses cam1 every run; cam2 must not starve behind it.
        for entry in os.listdir(self.host.proc / str(PID) / "fd"):
            os.unlink(self.host.proc / str(PID) / "fd" / entry)
        self.host.link("/dev/bus/usb/001/003 (deleted)")
        self.host.link("/dev/bus/usb/009/002 (deleted)")
        self.host.plug(SERIAL_2, 9, 5, entry="9-4")
        self.lxd.on_add = lambda: self.host.hold(SERIAL_2)
        original = self.lxd.guest_usb
        self.lxd.guest_usb = lambda name: original(name) | {(VENDOR, PRODUCT, SERIAL_1)}
        _, (code, lines) = self.two_runs()
        self.assertEqual(1, code)  # cam1 still needs the Owner
        self.assertIn("usb_repass_auto_skipped reason=guest_has_camera device=cam1", lines)
        self.assertIn("usb_repass_repassed device=cam2", lines)
        self.assertEqual([("remove", "cam2"), ("add", "cam2")], self.writes())
        self.assertIsNone(self.latch())

    def test_a_failed_verification_read_latches_as_verify_failed(self):
        # PR #442 review: not the `in_progress` of a run that died.
        self.lxd.on_add = lambda: shutil.rmtree(self.host.proc / str(PID) / "fd")
        _, (code, lines) = self.two_runs()
        self.assertEqual(1, code)
        self.assertIn("usb_repass_qemu_unreadable", lines)
        self.assertEqual("verify_failed", self.latch()["reason"])

    def test_sightings_before_a_latch_never_count_after_it_is_cleared(self):
        # PR #442 review: the Owner clears the latch; two new sightings needed.
        # Both re-enumerated, so cam2's sighting is kept while cam1 is acted on.
        for entry in os.listdir(self.host.proc / str(PID) / "fd"):
            os.unlink(self.host.proc / str(PID) / "fd" / entry)
        self.host.link("/dev/bus/usb/001/003 (deleted)")
        self.host.link("/dev/bus/usb/009/002 (deleted)")
        self.host.plug(SERIAL_2, 9, 5, entry="9-4")
        self.lxd.failures["add"] = repass.Failure("usb_repass_operation_failed")
        self.two_runs()
        self.assertEqual("add_failed", self.latch()["reason"])
        self.assertEqual({}, self.auto_state()["observed"])

    def test_old_pending_records_keep_the_auto_mode_from_acting(self):
        # README: the 2026-11-08 records are cleared first.
        (self.state / "state.json").write_text(json.dumps({"pending": {"cam1": camera(SERIAL_1)}}))
        _, (code, lines) = self.two_runs()
        self.assertEqual(1, code)
        self.assertIn("usb_repass_auto_skipped reason=pending_records", lines)
        self.assertEqual([], self.lxd.calls)

    def test_a_new_qemu_with_the_same_pid_starts_the_count_again(self):
        # PR #442 review: a quick host reboot can give QEMU the same pid.
        self.run_once()
        self.advance()
        self.host.set_age(3000)
        code, lines = self.run_once()
        self.assertIn("usb_repass_auto_waiting device=cam1", lines)
        self.assertEqual([], self.lxd.calls)

    def test_a_skipped_timer_run_starts_the_count_again(self):
        # PR #442 review: a run in between that recorded nothing (check mode,
        # latched, pending records) leaves a gap of two intervals.
        self.run_once()
        self.advance(600)
        code, lines = self.run_once()
        self.assertIn("usb_repass_auto_waiting device=cam1", lines)
        self.assertEqual([], self.lxd.calls)

    def test_a_guest_that_enumerates_late_is_still_verified(self):
        # PR #442 review: the guest checks are spread over the window.
        original = self.lxd.guest_usb
        calls = []

        def late(name):
            calls.append(self.clock[0])
            found = original(name)
            if len(calls) < 4:  # the guard's check, then two misses
                found.discard((VENDOR, PRODUCT, SERIAL_1))
            return found
        self.lxd.guest_usb = late
        _, (code, lines) = self.two_runs()
        self.assertIn("usb_repass_repassed device=cam1", lines)
        gaps = [b - a for a, b in zip(calls[1:], calls[2:])]
        self.assertTrue(all(gap >= repass.VERIFY_GUEST_GAP_SECONDS for gap in gaps), gaps)

    def test_an_add_refused_before_it_was_sent_latches_with_its_own_reason(self):
        # PR #442 review: not the QEMU refusal of 2026-11-08.
        self.lxd.failures["add"] = repass.NotSent("usb_repass_update_precondition_failed")
        _, (code, lines) = self.two_runs()
        # Refused twice (the one retry too).
        self.assertEqual("add_not_sent", self.latch()["reason"])
        self.assertEqual([("remove", "cam1"), ("add", "cam1"), ("add", "cam1")], self.writes())

    def test_a_guest_listing_that_misses_a_held_camera_proves_nothing(self):
        # PR #442 review: the guest must list the camera the host sees passed
        # (cam2) with the same values, or a missing cam1 proves nothing.
        self.lxd.guest = {ROOT_HUB, (VENDOR, PRODUCT, "OTHER-ENCODING")}
        _, (code, lines) = self.two_runs()
        self.assertIn("usb_repass_auto_skipped reason=guest_inconsistent device=cam1", lines)
        self.assertEqual([], self.writes())

    def test_a_capped_camera_the_guest_still_lists_does_not_latch(self):
        # PR #442 review: the cap applies only to the camera every other guard
        # let through.
        moment = self.wall[0] + repass.CONSECUTIVE_MIN_SECONDS
        (self.state / "auto.json").write_text(json.dumps({"observed": {}, "history": [["cam1", moment - 600]]}))
        self.lxd.guest = {ROOT_HUB, (VENDOR, PRODUCT, SERIAL_1), (VENDOR, PRODUCT, SERIAL_2)}
        _, (code, lines) = self.two_runs()
        self.assertIn("usb_repass_auto_skipped reason=guest_has_camera device=cam1", lines)
        self.assertIsNone(self.latch())

    def test_a_412_neither_counts_nor_piles_up_backups_and_a_refusal_latches(self):
        # PR #442 review: a transient 412 must not cap the next attempt, and
        # a 412 that repeats writes no new backup each time.
        self.lxd.failures["remove"] = repass.NotSent("usb_repass_update_precondition_failed")
        self.two_runs()
        self.assertEqual([], self.auto_state()["history"])
        self.assertIsNone(self.latch())
        for _ in range(2):
            self.advance()
            self.run_once()
        self.assertIsNone(self.latch())
        self.assertEqual(1, len(self.backups()))
        # A 4xx refusal latches at once (nothing changed).
        self.setUp()
        self.lxd.failures["remove"] = repass.NotSent("usb_repass_update_refused")
        _, (code, lines) = self.two_runs()
        self.assertEqual("remove_refused", self.latch()["reason"])

    def test_a_guest_serial_of_the_same_model_that_matches_nothing_proves_nothing(self):
        # PR #442 review: no camera held (the 2026-11-08 shape) and the guest
        # reports the cameras with an unreadable serial.
        for entry in os.listdir(self.host.proc / str(PID) / "fd"):
            os.unlink(self.host.proc / str(PID) / "fd" / entry)
        self.host.link("/dev/bus/usb/001/003 (deleted)")
        self.host.link("/dev/bus/usb/009/002 (deleted)")
        self.host.plug(SERIAL_2, 9, 5, entry="9-4")
        self.lxd.guest = {ROOT_HUB, (VENDOR, PRODUCT, "")}
        _, (code, lines) = self.two_runs()
        self.assertIn("usb_repass_auto_skipped reason=guest_inconsistent device=cam1", lines)
        self.assertEqual([], self.writes())

    def test_a_stamp_more_than_a_day_ahead_no_longer_caps(self):
        # PR #442 review: written while the clock was far ahead.
        far = self.wall[0] + 365 * 86400
        (self.state / "auto.json").write_text(json.dumps({"observed": {}, "history": [["cam1", far]]}))
        _, (code, lines) = self.two_runs()
        self.assertIn("usb_repass_repassed device=cam1", lines)

    def test_a_stepped_wall_clock_cannot_join_sightings_that_were_not_consecutive(self):
        # PR #442 review: 10 minutes pass (a skipped run), the wall clock is
        # stepped back 6 minutes; the monotonic clock decides.
        self.run_once()
        self.clock[0] += 600
        self.wall[0] += 240
        _, lines = self.run_once()
        self.assertIn("usb_repass_auto_waiting device=cam1", lines)
        self.assertEqual([], self.lxd.calls)

    def test_a_latch_write_that_fails_leaves_no_rate_cap_stamp(self):
        # PR #442 review: the latch is written before the stamp.
        original = repass.latch

        def failing(directory, reason, name, now):
            if reason == "in_progress":
                raise repass.Failure("usb_repass_state_unwritable")
            return original(directory, reason, name, now)
        repass.latch = failing
        self.addCleanup(setattr, repass, "latch", original)
        self.two_runs()
        self.assertEqual([], self.auto_state()["history"])
        self.assertEqual([], self.writes())

    def test_an_add_refused_before_it_was_sent_is_tried_once_more(self):
        # PR #442 review: nothing reached QEMU, so one retry is safe.
        self.lxd.failures["add"] = [repass.NotSent("usb_repass_update_precondition_failed")]
        _, (code, lines) = self.two_runs()
        self.assertIn("usb_repass_repassed device=cam1", lines)
        self.assertEqual([("remove", "cam1"), ("add", "cam1"), ("add", "cam1")], self.writes())

    def test_a_refused_remove_does_not_count_against_the_cap(self):
        # PR #442 review: nothing changed.
        self.lxd.failures["remove"] = repass.NotSent("usb_repass_update_refused")
        self.two_runs()
        self.assertEqual("remove_refused", self.latch()["reason"])
        self.assertEqual([], self.auto_state()["history"])

    def test_another_cameras_backup_with_a_longer_label_is_not_taken_for_this_one(self):
        # PR #442 review: labels may hold `-`.
        devices = {"cam1": self.cam1}
        name = f"{repass.BACKUP_PREFIX}20260101T000000Z-x-cam1.json"
        (self.state / name).write_text(json.dumps({"instance": "vm", "devices": devices}))
        self.assertIsNone(repass.newest_backup(str(self.state), "cam1"))
        self.assertIsNotNone(repass.newest_backup(str(self.state), "x-cam1"))

    def test_a_device_put_back_before_the_add_latches_as_present(self):
        # PR #442 review: not "missing".
        self.lxd.failures["add"] = repass.NotSent("usb_repass_changed")
        self.two_runs()
        self.assertEqual("add_present", self.latch()["reason"])
        self.assertEqual([("remove", "cam1"), ("add", "cam1")], self.writes())

    def test_an_add_refused_outright_is_not_retried(self):
        # PR #442 review: LXD would refuse the same body again.
        self.lxd.failures["add"] = repass.NotSent("usb_repass_update_refused")
        self.two_runs()
        self.assertEqual("add_not_sent", self.latch()["reason"])
        self.assertEqual([("remove", "cam1"), ("add", "cam1")], self.writes())

    def test_an_unreadable_auto_state_is_kept_and_nothing_is_acted_on(self):
        for content in (b"{not json", b'{"observed": [], "history": []}',
                        b'{"observed": {}, "history": [["cam1"]]}'):
            with self.subTest(content=content):
                (self.state / "auto.json").write_bytes(content)
                _, (code, lines) = self.two_runs()
                self.assertEqual(1, code)
                self.assertIn("usb_repass_auto_state_unreadable", lines)
                self.assertEqual(content, (self.state / "auto.json").read_bytes())
                self.assertEqual([], self.lxd.calls)

    def test_an_unsafe_state_directory_is_refused(self):
        os.chmod(self.state, 0o755)
        _, (code, lines) = self.two_runs()
        self.assertEqual(1, code)
        self.assertIn("usb_repass_state_dir_unsafe", lines)
        self.assertEqual([], self.lxd.calls)
        self.assertEqual([], os.listdir(self.state))

    def test_a_concurrent_run_does_nothing(self):
        fd = os.open(self.state / "lock", os.O_RDWR | os.O_CREAT, 0o600)
        self.addCleanup(os.close, fd)
        import fcntl
        fcntl.flock(fd, fcntl.LOCK_EX)
        _, (code, lines) = self.two_runs()
        self.assertIn("usb_repass_busy", lines)
        self.assertEqual([], self.lxd.calls)

    def test_logs_hold_no_identifier(self):
        self.lxd.failures["add"] = repass.Failure("usb_repass_operation_failed")
        first, second = self.two_runs()
        self.advance()
        third = self.run_once()
        text = "\n".join(first[1] + second[1] + third[1])
        for value in (SERIAL_1, SERIAL_2, VENDOR, PRODUCT, "/dev/bus", "001", "015"):
            self.assertNotIn(value, text)


class GuestOutputTests(unittest.TestCase):
    def test_a_guest_device_that_cannot_be_read_fails_the_whole_check(self):
        # PR #442 review: it could be the camera itself.
        with self.assertRaises(repass.Failure) as raised:
            repass.parse_guest(b"dev\t1d6b\t0003\t\nbad\nend\n")
        self.assertEqual("usb_repass_guest_device_unreadable", raised.exception.args[0])

    def test_the_guest_script_output_is_parsed_strictly(self):
        good = f"dev\t1d6b\t0003\t0000:00:1d.0\ndev\t{VENDOR}\t{PRODUCT.upper()}\t{SERIAL_1}\nend\n"
        self.assertEqual({ROOT_HUB, (VENDOR, PRODUCT, SERIAL_1)}, repass.parse_guest(good.encode()))
        self.assertEqual({("1d6b", "0002", "")}, repass.parse_guest(b"dev\t1d6b\t0002\t\nend\n"))
        for bad in (b"", b"end\n", b"dev\t1d6b\t0003\tx\n", b"dev\t1d6b\t0003\nend\n",
                    b"dev\tzz\t0003\tx\nend\n", b"usb\t1d6b\t0003\tx\nend\n", b"\xff\nend\n"):
            with self.subTest(bad=bad):
                with self.assertRaisesRegex(repass.Failure, "usb_repass_guest_output_invalid"):
                    repass.parse_guest(bad)

class _Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def address_string(self):
        return "local"

    def _reply(self, status, body, raw=False):
        data = body if raw else json.dumps(body).encode()
        self.send_response(status)
        self.send_header("ETag", self.server.etag)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if getattr(self.server, "trickle", False):
            # One byte at a time, each well inside a per-recv timeout.
            for index in range(len(data)):
                try:
                    self.wfile.write(data[index:index + 1])
                    self.wfile.flush()
                except OSError:
                    return
                time.sleep(0.05)
            return
        self.wfile.write(data)

    def _body(self):
        length = int(self.headers.get("Content-Length") or 0)
        return json.loads(self.rfile.read(length)) if length else None

    def do_GET(self):
        server = self.server
        server.seen.append(("GET", self.path))
        if self.path == "/1.0/instances/vm":
            self._reply(200, server.instance_body or {"type": "sync", "metadata": server.instance})
        elif self.path == "/1.0/instances/vm/state":
            self._reply(200, {"type": "sync", "metadata": {"pid": PID, "status": "Running"}})
        elif self.path.startswith("/1.0/operations/") and "/wait?timeout=" in self.path:
            operation = server.operations.get(self.path.split("/")[3])
            if operation is None:
                self._reply(404, {"error": "not found"})
            elif server.wait_errors > 0:
                # LXD 5.21: 200 first, then an error body when the wait's
                # timeout passes or the operation failed.
                server.wait_errors -= 1
                if server.wait_errors == 0 and server.final_status:
                    operation["status"] = server.final_status
                self._reply(200, {"type": "error", "error": "context deadline exceeded",
                                  "error_code": 500, "metadata": None})
            else:
                self._reply(200, {"type": "sync", "metadata": operation})
        elif self.path.startswith("/1.0/operations/") and self.path.split("/")[3] in server.operations:
            self._reply(200, {"type": "sync", "metadata": server.operations[self.path.split("/")[3]]})
        elif self.path.startswith("/1.0/instances/vm/files?path="):
            self._file(urllib.parse.unquote(self.path.split("=", 1)[1]))
        else:
            self._reply(404, {"error": "not found"})

    def _file(self, path):
        # LXD's file API through lxd-agent: a directory is a JSON listing, a
        # file (also through a symlinked directory) its bytes, else 404.
        server = self.server
        if server.file_status is not None:
            self._reply(server.file_status, {"error": "refused"})
            return
        if not path.startswith(repass.GUEST_SYSFS):
            self._reply(404, {"error": "not found"})
            return
        local = Path(str(server.guest_sysfs) + path[len(repass.GUEST_SYSFS):])
        if local.is_dir():
            self._reply(200, {"type": "sync", "metadata": sorted(os.listdir(local))})
        elif local.is_file():
            self._reply(200, local.read_bytes(), raw=True)
        else:
            self._reply(404, {"error": "not found"})

    def _operation(self, metadata):
        server = self.server
        uuid = f"00000000-0000-0000-0000-{len(server.operations):012d}"
        server.operations[uuid] = {"id": uuid, "status": server.operation_status,
                                   "metadata": metadata}
        self._reply(202, {"type": "async", "operation": f"/1.0/operations/{uuid}"})

    def do_PUT(self):
        server = self.server
        body = self._body()
        server.seen.append(("PUT", self.path, self.headers.get("If-Match"), body))
        if self.path != "/1.0/instances/vm" or self.headers.get("If-Match") != server.etag:
            self._reply(412, {"error": "precondition failed"})
            return
        server.instance = {**server.instance, **body}
        server.etag = f"etag-{len(server.seen)}"
        self._operation(None)

    def do_POST(self):
        self.server.seen.append(("POST", self.path, None, self._body()))
        self._reply(404, {"error": "not found"})

    def do_DELETE(self):
        self.server.seen.append(("DELETE", self.path))
        self._reply(404, {"error": "not found"})

    do_PATCH = do_DELETE


class _Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


class LxdClientTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, directory, True)
        self.path = os.path.join(directory, "unix.socket")
        self.server = _Server(self.path, _Handler)
        self.server.seen = []
        self.server.etag = "etag-1"
        self.server.instance_body = None
        self.server.instance = {"architecture": "x86_64", "config": {}, "devices":
                                {"cam1": camera(SERIAL_1, required="false"), "root": {"type": "disk"}},
                                "status": "Running", "name": "vm", "profiles": ["default"],
                                "ephemeral": False, "stateful": False, "description": "",
                                "expanded_devices": {"x": {}}}
        self.server.operations = {}
        self.server.operation_status = "Success"
        self.server.wait_errors = 0
        self.server.final_status = None
        # The guest's sysfs, served through the file API.
        guest = Path(directory) / "guest"
        guest.mkdir()
        self.guest = Host(guest)
        self.guest.plug(SERIAL_1, 1, 15)
        self.server.guest_sysfs = self.guest.sysfs
        self.server.file_status = None
        thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def test_a_camera_that_looks_unpassed_is_judged_with_get_requests_only(self):
        base = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, base, True)
        host = Host(base)
        host.plug(SERIAL_1, 1, 15)
        host.link("/dev/bus/usb/001/003 (deleted)")
        config = base / "config.json"
        config.write_text(json.dumps({"instance": "vm", "devices": ["cam1"], "socket": self.path}))
        os.chmod(config, 0o600)
        state = base / "state"
        state.mkdir()
        (state / "state.json").write_text(json.dumps({"pending": {"cam1": camera(SERIAL_1)}}))
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = repass.run(str(config), str(state), sleep=lambda s: None, sysfs=str(host.sysfs),
                              proc=str(host.proc), config_owner=os.getuid())
        self.assertEqual(1, code)
        self.assertIn("usb_repass_looks_unpassed device=cam1", output.getvalue())
        self.assertIn("usb_repass_pending_device_differs device=cam1", output.getvalue())
        self.assertEqual({"GET"}, {seen[0] for seen in self.server.seen})
        self.assertEqual({"/1.0/instances/vm", "/1.0/instances/vm/state"},
                         {seen[1] for seen in self.server.seen})

    def test_a_wait_that_times_out_with_an_error_body_keeps_waiting(self):
        # PR #442 review: an operation longer than one poll is not a failure.
        self.server.operation_status = "Running"
        self.server.wait_errors = 2
        self.server.final_status = "Success"
        client = repass.Lxd(self.path)
        config = camera(SERIAL_1, required="false")
        client.put_devices("vm", lambda d: {k: v for k, v in d.items() if k != "cam1"},
                           require=lambda d: d.get("cam1") == config)
        reads = [seen[1] for seen in self.server.seen if seen[0] == "GET"
                 and seen[1].startswith("/1.0/operations/") and "/wait" not in seen[1]]
        self.assertEqual(2, len(reads))

    def test_a_failed_operation_with_an_error_body_is_a_failure(self):
        self.server.operation_status = "Failure"
        self.server.wait_errors = 1
        client = repass.Lxd(self.path)
        with self.assertRaises(repass.Failure) as raised:
            client.put_devices("vm", lambda d: d, require=lambda d: True)
        self.assertNotIsInstance(raised.exception, repass.NotSent)

    def test_a_refused_etag_is_not_sent(self):
        # PR #442 review: 412 means LXD changed nothing.
        client = repass.Lxd(self.path)
        real = client.request

        def stale(method, path, body=None, etag=None, raw=False):
            return real(method, path, body, "etag-stale" if method == "PUT" else etag, raw)
        client.request = stale
        with self.assertRaises(repass.NotSent) as raised:
            client.put_devices("vm", lambda d: d, require=lambda d: True)
        self.assertEqual("usb_repass_update_precondition_failed", raised.exception.args[0])

    def test_an_outright_refusal_of_an_update_is_not_sent(self):
        # PR #442 review: a 4xx without an operation changed nothing.
        client = repass.Lxd(self.path)
        real = client.request

        def refused(method, path, body=None, etag=None, raw=False):
            if method == "PUT":
                return 400, {}, {"type": "error", "error": "Invalid devices"}
            return real(method, path, body, etag, raw)
        client.request = refused
        with self.assertRaises(repass.NotSent) as raised:
            client.put_devices("vm", lambda d: d, require=lambda d: True)
        self.assertEqual("usb_repass_update_refused", raised.exception.args[0])

    def test_the_guest_check_reads_sysfs_as_the_host_does_with_get_requests_only(self):
        # PR #442 review: LXD's file API, nothing runs in the guest and
        # nothing is written on the host.
        self.guest.plug("SYNTH 0002", 2, 3)
        (self.guest.sysfs / "1-15:1.0").mkdir()  # an interface: no idVendor
        (self.guest.sysfs / "usb1").mkdir()      # a root hub: no serial
        (self.guest.sysfs / "usb1" / "idVendor").write_text("1d6b\n")
        (self.guest.sysfs / "usb1" / "idProduct").write_text("0002\n")
        found = repass.Lxd(self.path).guest_usb("vm")
        self.assertEqual(set(repass.host_nodes(str(self.guest.sysfs))) | {("1d6b", "0002", "")}, found)
        self.assertEqual({"GET"}, {seen[0] for seen in self.server.seen})

    def test_a_guest_device_whose_vendor_cannot_be_read_fails_the_check(self):
        # Fail closed: it could be the camera itself (PR #442 review).
        (self.guest.sysfs / "1-15" / "idVendor").unlink()
        with self.assertRaises(repass.Failure) as raised:
            repass.Lxd(self.path).guest_usb("vm")
        self.assertEqual("usb_repass_guest_device_unreadable", raised.exception.args[0])

    def test_a_guest_read_that_is_refused_or_too_slow_is_a_failure(self):
        self.server.file_status = 500
        with self.assertRaises(repass.Failure) as raised:
            repass.Lxd(self.path).guest_usb("vm")
        self.assertEqual("usb_repass_guest_unreadable", raised.exception.args[0])
        self.server.file_status = None
        times = iter(range(0, 10 ** 6, 20))
        with self.assertRaises(repass.Failure) as raised:
            repass.Lxd(self.path, monotonic=lambda: next(times)).guest_usb("vm")
        self.assertEqual("usb_repass_guest_timeout", raised.exception.args[0])

    def test_a_wait_refused_at_once_backs_off_instead_of_looping(self):
        # PR #442 review: no tight loop against the LXD socket.
        sleeps = []
        clock = [0.0]

        def sleep(seconds):
            sleeps.append(seconds)
            clock[0] += seconds
        client = repass.Lxd(self.path, monotonic=lambda: clock[0], sleep=sleep)
        real = client.request

        def refused_wait(method, path, body=None, etag=None, raw=False):
            if "/wait?" in path:
                return 500, None, {"type": "error"}
            if path.startswith("/1.0/operations/"):
                return 200, None, {"type": "sync", "metadata": {"status": "Running"}}
            return real(method, path, body, etag, raw)
        client.request = refused_wait
        self.server.operation_status = "Running"
        with self.assertRaises(repass.Failure):
            client.put_devices("vm", lambda d: d, require=lambda d: True)
        self.assertTrue(sleeps)
        self.assertLessEqual(len(sleeps), repass.OPERATION_LIMIT_SECONDS + 1)

    def test_a_body_that_trickles_past_the_request_bound_is_a_failure(self):
        # PR #442 review (Codex P2): the socket timeout bounds each recv only,
        # and `read(n)` may receive many times; the whole request is bounded.
        original = repass.REQUEST_TIMEOUT_SECONDS
        repass.REQUEST_TIMEOUT_SECONDS = 0.3
        self.addCleanup(setattr, repass, "REQUEST_TIMEOUT_SECONDS", original)
        self.server.trickle = True
        started = time.monotonic()
        with self.assertRaises(repass.Failure) as raised:
            repass.Lxd(self.path).request("GET", "/1.0/instances/vm")
        self.assertEqual("usb_repass_lxd_unreachable", raised.exception.args[0])
        self.assertLess(time.monotonic() - started, 1.0)

    def test_an_oversized_guest_answer_fails_the_check_without_holding_it(self):
        # PR #442 review: the answers are held in memory under MemoryMax.
        (self.guest.sysfs / "1-15" / "serial").write_bytes(b"x" * (repass.GUEST_ATTRIBUTE_LIMIT + 1))
        with self.assertRaises(repass.Failure) as raised:
            repass.Lxd(self.path).guest_usb("vm")
        self.assertEqual("usb_repass_guest_unreadable", raised.exception.args[0])

    def test_device_updates_are_puts_with_the_etag_of_a_fresh_get(self):
        client = repass.Lxd(self.path)
        config = camera(SERIAL_1, required="false")
        client.put_devices("vm", lambda d: {k: v for k, v in d.items() if k != "cam1"},
                           require=lambda d: d.get("cam1") == config)
        method, path, etag, body = self.server.seen[1]
        self.assertEqual(("PUT", "/1.0/instances/vm", "etag-1"), (method, path, etag))
        # The writable fields only, as `lxc config device remove` sends them.
        self.assertEqual(set(repass.PUT_KEYS), set(body))
        self.assertEqual({"root"}, set(body["devices"]))
        self.assertTrue(self.server.seen[2][1].startswith("/1.0/operations/"))
        client.put_devices("vm", lambda d: {**d, "cam1": config}, require=lambda d: "cam1" not in d)
        self.assertEqual(config, self.server.instance["devices"]["cam1"])
        # Refused before anything is sent: the device changed, or no ETag.
        sent = len(self.server.seen)
        with self.assertRaisesRegex(repass.NotSent, "usb_repass_changed"):
            client.put_devices("vm", dict, require=lambda d: False)
        self.server.etag = ""
        with self.assertRaisesRegex(repass.NotSent, "usb_repass_etag_missing"):
            client.put_devices("vm", dict, require=lambda d: True)
        self.assertEqual({"GET"}, {seen[0] for seen in self.server.seen[sent:]})

    def test_a_failed_or_refused_update_is_a_plain_failure(self):
        client = repass.Lxd(self.path)
        self.server.operation_status = "Failure"
        with self.assertRaises(repass.Failure) as raised:
            client.put_devices("vm", dict, require=lambda d: True)
        self.assertNotIsInstance(raised.exception, repass.NotSent)
        self.assertEqual("usb_repass_operation_failed", raised.exception.args[0])

    def test_an_unfinished_operation_counts_as_failed(self):
        clock = [0.0]

        def monotonic():
            clock[0] += 25
            return clock[0]
        client = repass.Lxd(self.path, monotonic=monotonic)
        self.server.operation_status = "Running"
        with self.assertRaisesRegex(repass.Failure, "usb_repass_operation_failed"):
            client.put_devices("vm", dict, require=lambda d: True)

    def test_unreadable_answers_raise_fixed_words(self):
        client = repass.Lxd(self.path)
        self.server.instance_body = ["not", "an", "object"]
        with self.assertRaisesRegex(repass.Failure, "usb_repass_lxd_invalid"):
            client.instance("vm")
        self.server.instance_body = {"type": "sync", "metadata": {"devices": ["x"]}}
        with self.assertRaisesRegex(repass.Failure, "usb_repass_instance_unreadable"):
            client.instance("vm")
        with self.assertRaisesRegex(repass.Failure, "usb_repass_instance_unreadable"):
            client.instance("other")
        with self.assertRaisesRegex(repass.Failure, "usb_repass_lxd_unreachable"):
            repass.Lxd(self.path + ".missing").instance("vm")


class PackagingTests(unittest.TestCase):
    def _functions_using(self, predicate):
        import ast
        tree = ast.parse((ROOT / "infra/lxd/usb_repass.py").read_text())
        found = set()
        for function in [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)]:
            for inner in ast.walk(function):
                if predicate(inner):
                    found.add(function.name)
        return found

    def test_write_requests_and_writes_live_only_on_the_auto_path(self):
        import ast
        # LXD writes: only the device update.
        writes = self._functions_using(lambda n: isinstance(n, ast.Constant)
                                       and n.value in ("PUT", "POST", "DELETE", "PATCH"))
        # The guest check reads only (PR #442 review): no exec, no file on the host.
        self.assertEqual({"put_devices"}, writes)
        # Their callers: the auto mode only.
        updates = self._functions_using(lambda n: isinstance(n, ast.Attribute)
                                        and n.attr in ("put_devices", "guest_usb"))
        self.assertEqual({"repass", "auto_step", "verify"}, updates)
        files = self._functions_using(lambda n: isinstance(n, ast.Name) and n.id == "write_private")
        self.assertEqual({"latch", "repass", "save"}, files)
        unlinks = self._functions_using(lambda n: isinstance(n, ast.Attribute) and n.attr == "unlink")
        self.assertEqual({"repass"}, unlinks)
        source = (ROOT / "infra/lxd/usb_repass.py").read_text()
        self.assertEqual(1, source.count("connection.request("))
        self.assertNotIn("SYSTEMD_WANTS", source)

    def test_units_have_no_udev_trigger_and_only_the_state_directory_writable(self):
        directory = ROOT / "infra/lxd"
        self.assertEqual([], sorted(p.name for p in directory.glob("*.rules*")))
        service = (directory / "server-sentinel-usb-repass.service").read_text()
        timer = (directory / "server-sentinel-usb-repass.timer").read_text()
        self.assertIn("/usr/bin/python3 -I -S /usr/local/lib/server-sentinel-usb-repass/usb_repass.py", service)
        for line in ("RestrictAddressFamilies=AF_UNIX", "PrivateNetwork=yes", "ProtectSystem=strict",
                     "CapabilityBoundingSet=CAP_SYS_PTRACE CAP_DAC_READ_SEARCH", "NoNewPrivileges=yes",
                     "Type=oneshot", f"TimeoutStartSec={repass.UNIT_TIMEOUT_SECONDS}",
                     "StateDirectory=server-sentinel-usb-repass", "StateDirectoryMode=0700",
                     "UMask=0077", "ProtectHome=yes", "PrivateDevices=yes"):
            with self.subTest(line=line):
                self.assertIn(f"\n{line}\n", service)
        self.assertTrue(repass.DEFAULT_STATE_DIR.endswith("/server-sentinel-usb-repass"))
        for word in ("ReadWritePaths", "OnFailure", "Environment", "CAP_SYS_ADMIN", "CAP_DAC_OVERRIDE"):
            self.assertNotIn(word, service)
        self.assertLess(repass.RUN_WORST_SECONDS + 60, repass.UNIT_TIMEOUT_SECONDS)
        self.assertIn("WantedBy=timers.target", timer)
        self.assertIn("\nOnUnitActiveSec=5min\n", timer)
        self.assertNotIn("OnUnitInactiveSec", timer)
        # Two consecutive timer runs (5 minutes apart) fit the window.
        self.assertLess(repass.CONSECUTIVE_MIN_SECONDS, 300 - 30)
        self.assertGreater(repass.CONSECUTIVE_MAX_SECONDS, 300 + 30 + repass.CHECK_WORST_SECONDS / 4)
        # A timer run in between that recorded nothing breaks the count
        # (PR #442 review): two intervals no longer fit.
        self.assertLess(repass.CONSECUTIVE_MAX_SECONDS, 2 * 300 - 30)
        # The first timer run comes after the boot grace (Issue #402 (7)).
        self.assertIn("\nOnBootSec=10min\n", timer)
        self.assertLess(repass.BOOT_GRACE_SECONDS, 600)
        example = json.loads((directory / "usb-repass.example.json").read_text())
        self.assertEqual({"instance", "devices", "mode"}, set(example))
        # Rolled out in check mode first (README).
        self.assertEqual("check", example["mode"])

    def test_the_mode_defaults_to_check_and_is_validated(self):
        base = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, base, True)
        config = base / "config.json"
        for value, mode in (({"instance": "vm", "devices": ["cam1"]}, "check"),
                            ({"instance": "vm", "devices": ["cam1"], "mode": "auto"}, "auto")):
            config.write_text(json.dumps(value))
            os.chmod(config, 0o600)
            self.assertEqual(mode, repass.load_config(str(config), owner=os.getuid())[3])
        for bad in ("AUTO", "", None, 1, "remove"):
            config.write_text(json.dumps({"instance": "vm", "devices": ["cam1"], "mode": bad}))
            with self.assertRaisesRegex(repass.Failure, "usb_repass_config_invalid"):
                repass.load_config(str(config), owner=os.getuid())

    def test_standard_library_only(self):
        source = (ROOT / "infra/lxd/usb_repass.py").read_text()
        imports = {line.split()[1].split(".")[0] for line in source.splitlines()
                   if line.startswith(("import ", "from "))}
        self.assertLessEqual(imports, {"argparse", "fcntl", "http", "json", "os", "re", "socket",
                                       "stat", "sys", "time", "urllib"})


if __name__ == "__main__":
    unittest.main()
