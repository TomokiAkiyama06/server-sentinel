#!/usr/bin/python3 -I
"""Host-side check, and optional guarded re-pass, of USB cameras not passed to the LXD VM (Issue #301, #405).

Runs as root on the LXD host, never inside ServerSentinel. Standard library
only.

LXD (5.21 on the real host) does not pass a camera that the host
re-enumerated back to the running VM: QEMU keeps the deleted
`/dev/bus/usb` node open and the guest loses the camera. For each LXD `usb`
device named in the configuration this decides from host facts (never
`/dev/videoN`):

- the instance's own device, with `vendorid`, `productid` and `serial` and no
  `busnum` / `devnum` (any other device is `unidentified`); two configured
  devices for one camera are both `ambiguous`;
- exactly one host USB device with those three values (none: `absent`; more
  than one: `ambiguous`; changed between two samples: `unsettled`);
- whether the VM's QEMU process holds that device's current node open
  (`held`); otherwise the camera *looks* not passed
  (`usb_repass_looks_unpassed`). The judgement can be wrong (Issue #405: it
  reported healthy cameras on 2026-11-08).

Configuration `"mode"`:

- `check` (the default): read-only. Only GET requests are sent to LXD and
  nothing is written anywhere (Owner decision 2026-11-16, Issue #405); the
  re-pass is done by hand (`infra/lxd/README.md`, "Manual re-pass").
- `auto` (Owner decision 2026-12-07): additionally re-passes one camera per
  run, as the manual procedure does (save the device configuration, remove
  the device, add it again with every key it had), but only when every guard
  agrees: the camera looked not passed in two consecutive runs (same QEMU
  process, same host node), exactly one host node matches it, QEMU holds no
  live fd on that node and at least one fd on a deleted `/dev/bus/usb` node,
  QEMU is older than MIN_QEMU_AGE_SECONDS, and an independent check inside
  the guest (the guest's USB sysfs, read through LXD's file API with GET
  requests only) finds no device with the
  camera's vendor, product and serial. Any disagreement changes nothing.
  After the add, QEMU must hold the new node and the guest must list the
  camera. A failure after the remove has started, a run that died midway,
  or a re-pass beyond the rate cap (one per camera per hour, six per day in
  total) leaves a latch file: while it exists nothing is acted on again and
  every run asks for attention, until the Owner moves it away by hand.
  `--check` never acts or writes, whatever the mode.

A run whose result needs the Owner's attention prints `usb_repass_attention`
and exits 1 (0 under `--check`), so the unit shows in `systemctl --failed`.
Journal lines are fixed words plus the configured device label and counts;
no serial, vendor/product id, bus or device number is printed.
"""

import argparse
import fcntl
import http.client
import json
import os
import re
import socket
import stat
import sys
import time
import urllib.parse

DEFAULT_SOCKET = "/var/snap/lxd/common/lxd/unix.socket"
# The unit's StateDirectory. `state.json` there is only read: the pending
# records the automatic re-pass of PR #399 left (2026-11-08). The auto mode
# keeps its own files beside it (AUTO_STATE, LATCH, backups, LOCK).
DEFAULT_STATE_DIR = "/var/lib/server-sentinel-usb-repass"
AUTO_STATE = "auto.json"
LATCH = "latch.json"
LOCK = "lock"
BACKUP_PREFIX = "devices-"
SYSFS_USB = "/sys/bus/usb/devices"
PROC = "/proc"
MODES = ("check", "auto")
# The two C960 on the real host reset each other about a second apart
# (2026-09-30), so the host is sampled after a settle and twice.
SETTLE_SECONDS = 5.0
STABLE_GAP_SECONDS = 2.0
# QEMU opens the passed devices while the VM starts, and the guest's USB
# resets after the start re-enumerate on the host for a while (Issue #405:
# events past 120 s); a younger process is not judged.
MIN_QEMU_AGE_SECONDS = 300.0
REQUEST_TIMEOUT_SECONDS = 30
# Host boot (Issue #402 (7)): a run that starts within BOOT_GRACE_SECONDS of
# the host's boot waits up to LXD_WAIT_SECONDS for LXD to answer; if it still
# does not, the run ends without failing (`usb_repass_lxd_not_ready`) and the
# timer runs it again. A later run fails on `usb_repass_lxd_unreachable`.
BOOT_GRACE_SECONDS = 180.0
LXD_WAIT_SECONDS = 60.0
LXD_WAIT_GAP_SECONDS = 5.0
# Auto mode. Two runs count as consecutive when the second starts between
# these after the first (the timer runs every 5 minutes; a manual rerun right
# after a run, or a gap with missed runs, starts the count again).
CONSECUTIVE_MIN_SECONDS = 60.0
# 1.5 timer intervals (the timer runs every 5 min): a timer run in between
# that did not record a sighting (check mode, latched, pending records, a
# busy lock, a host reboot) makes the gap too long, so the count starts
# again (PR #442 review).
CONSECUTIVE_MAX_SECONDS = 450.0
# Rate cap (Owner decision 2026-12-07); a re-pass beyond it latches.
CAMERA_GAP_SECONDS = 3600.0
DAY_SECONDS = 86400.0
MAX_PER_DAY = 6
# LXD operations: one wait request asks LXD to wait this long; an operation
# not finished within its limit counts as failed.
OPERATION_POLL_SECONDS = 20
OPERATION_LIMIT_SECONDS = 60
# The guest check: every read of the guest's sysfs starts within this limit.
GUEST_LIMIT_SECONDS = 30
GUEST_SYSFS = "/sys/bus/usb/devices"
MAX_GUEST_ENTRIES = 256
# The guest's answers are held in memory (the unit's MemoryMax=128M): the
# listing up to 64 KiB, each attribute up to 256 bytes as the host reads
# them (PR #442 review); a longer answer makes the check fail closed.
GUEST_LISTING_LIMIT = 1 << 16
GUEST_ATTRIBUTE_LIMIT = 256
GUEST_ENTRY = re.compile(r"[A-Za-z0-9][A-Za-z0-9.-]{0,31}\Z")
# After the add: QEMU must hold the new node and the guest list the camera
# within VERIFY_SECONDS, sampled every VERIFY_GAP_SECONDS, with at most
# VERIFY_GUEST_ATTEMPTS guest checks.
VERIFY_SECONDS = 60.0
VERIFY_GAP_SECONDS = 3.0
VERIFY_GUEST_ATTEMPTS = 5
# The guest checks are spread over the window (PR #442 review): a guest that
# enumerates the camera late is still seen.
VERIFY_GUEST_GAP_SECONDS = 12.0
# Worst cases, derived. The read-only judgement: the boot wait (its last
# attempt starts before LXD_WAIT_SECONDS end), the instance and state reads,
# the settle and the second sample.
CHECK_WORST_SECONDS = (LXD_WAIT_SECONDS + REQUEST_TIMEOUT_SECONDS + 2 * REQUEST_TIMEOUT_SECONDS
                       + SETTLE_SECONDS + STABLE_GAP_SECONDS)
# An operation: its limit, then the last poll (started just before the
# limit) and the read of the operation after an error body.
OPERATION_WORST_EXTRA_SECONDS = 2 * REQUEST_TIMEOUT_SECONDS
# One guest check: its limit, then the last read (started just before it).
GUEST_WORST_SECONDS = GUEST_LIMIT_SECONDS + REQUEST_TIMEOUT_SECONDS
# One device update: the fresh GET, the PUT and its operation.
PUT_WORST_SECONDS = 2 * REQUEST_TIMEOUT_SECONDS + OPERATION_LIMIT_SECONDS + OPERATION_WORST_EXTRA_SECONDS
VERIFY_WORST_SECONDS = VERIFY_SECONDS + VERIFY_GAP_SECONDS + GUEST_WORST_SECONDS
# The guard's guest check, the backup read, the remove, the add (and its one
# retry after a refusal before it was sent), the check.
AUTO_WORST_SECONDS = (GUEST_WORST_SECONDS + REQUEST_TIMEOUT_SECONDS + 3 * PUT_WORST_SECONDS
                      + VERIFY_WORST_SECONDS)
RUN_WORST_SECONDS = CHECK_WORST_SECONDS + AUTO_WORST_SECONDS
# The unit's TimeoutStartSec leaves a margin above it for the interpreter
# start. A run killed anyway after the remove has started leaves the latch.
UNIT_TIMEOUT_SECONDS = 1200
LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}\Z")
HEX4 = re.compile(r"[0-9a-fA-F]{4}\Z")
IDENTITY_KEYS = ("vendorid", "productid", "serial")
PINNED_KEYS = ("busnum", "devnum")
ATTENTION = "usb_repass_attention see=infra/lxd/README.md#manual-re-pass"
LATCHED = "usb_repass_latched see=infra/lxd/README.md#clearing-the-latch"
# The writable instance fields a PUT takes (as `lxc config device` sends).
PUT_KEYS = ("architecture", "config", "devices", "ephemeral", "profiles", "stateful", "description")
class Failure(Exception):
    """A fixed, value-free reason."""


class NotSent(Failure):
    """A device update refused before any write request was sent."""


def log(event, device=None):
    print(event if device is None else f"{event} device={device}", flush=True)


class _UnixConnection(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("lxd", timeout=REQUEST_TIMEOUT_SECONDS)
        self._path = path

    def connect(self):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.settimeout(REQUEST_TIMEOUT_SECONDS)
            sock.connect(self._path)
        except OSError:
            sock.close()
            raise
        self.sock = sock


class Lxd:
    """The LXD REST calls this needs, over the local unix socket.

    The check mode uses `instance` and `state` (GET only). `put_devices` (the
    only write) and `guest_usb` (GET only) are used by the auto mode only.
    """

    def __init__(self, path, monotonic=time.monotonic, sleep=time.sleep):
        self.path = path
        self.monotonic = monotonic
        self.sleep = sleep

    def request(self, method, url, body=None, etag=None, raw=False, limit=1 << 20):
        """`(status, etag, data)`: data is the JSON object, or the bytes when `raw`.

        One total bound of REQUEST_TIMEOUT_SECONDS for the connect, the
        request, the headers and the body (PR #442 review): before every
        blocking step the socket timeout is set to the time left, and the
        body is read with `read1`, which returns after at most one receive,
        so a peer that trickles cannot keep a request open past the bound.
        """
        deadline = time.monotonic() + REQUEST_TIMEOUT_SECONDS

        def left():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise socket.timeout()
            return remaining

        connection = _UnixConnection(self.path)
        try:
            headers = {}
            payload = None
            if body is not None:
                headers["Content-Type"] = "application/json"
                payload = json.dumps(body).encode()
            if etag:
                headers["If-Match"] = etag
            connection.connect()
            # Kept: `getresponse` may drop the connection's reference when the
            # answer closes the connection, while the response still reads it.
            sock = connection.sock
            sock.settimeout(left())
            connection.request(method, url, body=payload, headers=headers)
            sock.settimeout(left())
            response = connection.getresponse()
            content = b""
            # `isclosed`: the whole body was read (the socket may be closed).
            while len(content) < limit and not response.isclosed():
                sock.settimeout(left())
                chunk = response.read1(min(1 << 16, limit - len(content)))
                if not chunk:
                    break
                content += chunk
            status, tag = response.status, response.getheader("ETag")
            data = content if raw else json.loads(content or b"{}")
        except (OSError, ValueError, http.client.HTTPException):
            raise Failure("usb_repass_lxd_unreachable") from None
        finally:
            connection.close()
        if not raw and not isinstance(data, dict):
            raise Failure("usb_repass_lxd_invalid")
        return status, tag, data

    def get(self, url):
        status, _, data = self.request("GET", url)
        return status, data

    def _instance(self, name):
        status, etag, data = self.request("GET", f"/1.0/instances/{name}")
        if status != 200 or not isinstance(data.get("metadata"), dict):
            raise Failure("usb_repass_instance_unreadable")
        metadata = data["metadata"]
        if not isinstance(metadata.get("devices", {}), dict):
            raise Failure("usb_repass_instance_unreadable")
        return metadata, etag

    def instance(self, name):
        return self._instance(name)[0]

    def state(self, name):
        status, data = self.get(f"/1.0/instances/{name}/state")
        if status != 200 or not isinstance(data.get("metadata"), dict):
            raise Failure("usb_repass_instance_unreadable")
        return data["metadata"]

    def wait_operation(self, operation, limit):
        """The finished operation's metadata when it succeeded, else a Failure."""
        deadline = self.monotonic() + limit
        while True:
            wait = max(1, min(OPERATION_POLL_SECONDS, int(deadline - self.monotonic())))
            status, _, data = self.request("GET", f"{operation}/wait?timeout={wait}")
            metadata = data.get("metadata")
            outcome = metadata.get("status") if isinstance(metadata, dict) else None
            if status == 200 and outcome == "Success":
                return metadata
            if status != 200 or outcome is None:
                # LXD 5.21 `operationWaitGet` sends 200 before it waits and,
                # when its timeout passes (or the operation failed), writes an
                # error body instead (PR #442 review): read the operation.
                metadata = self.operation_metadata(operation)
                outcome = metadata.get("status") if isinstance(metadata, dict) else None
                if outcome == "Success":
                    return metadata
            if outcome in ("Running", "Pending") and self.monotonic() < deadline:
                if status != 200:
                    # The wait itself was refused at once: no tight loop
                    # (PR #442 review).
                    self.sleep(1)
                continue
            raise Failure("usb_repass_operation_failed")

    def operation_metadata(self, operation):
        """The operation's metadata without waiting, or None."""
        try:
            status, _, data = self.request("GET", operation)
        except Failure:
            return None
        metadata = data.get("metadata") if status == 200 else None
        return metadata if isinstance(metadata, dict) else None

    def _operation(self, status, data):
        operation = data.get("operation")
        if status != 202 or not isinstance(operation, str) or not re.match(
                r"/1\.0/operations/[0-9a-f-]{1,64}\Z", operation):
            return None
        return operation

    def put_devices(self, name, devices, require):
        """Replace the instance's own devices as `lxc config device` does, and wait.

        A fresh GET; `require` sees its devices and, when false, nothing is
        sent (`usb_repass_changed`). The PUT carries the GET's ETag, so an
        edit in between makes LXD refuse it. Refusals before the PUT is sent
        are `NotSent`; any failure after it (refused, lost answer, operation
        failed or unfinished) is a plain Failure: its outcome may be either.
        """
        try:
            metadata, etag = self._instance(name)
        except Failure as error:
            raise NotSent(error.args[0]) from None
        if not etag:
            raise NotSent("usb_repass_etag_missing")
        current = dict(metadata.get("devices") or {})
        if not require(current):
            raise NotSent("usb_repass_changed")
        body = {key: metadata[key] for key in PUT_KEYS if key in metadata}
        body["devices"] = devices(current)
        status, _, data = self.request("PUT", f"/1.0/instances/{name}", body, etag)
        if status == 200 and data.get("type") == "sync":
            return
        if status == 412:
            # The ETag no longer matches (LXD itself may have changed a
            # `volatile.*` key): LXD changed nothing (PR #442 review).
            raise NotSent("usb_repass_update_precondition_failed")
        if 400 <= status < 500:
            # Refused outright (validation, permission): no operation was
            # started and nothing changed (PR #442 review).
            raise NotSent("usb_repass_update_refused")
        operation = self._operation(status, data)
        if operation is None:
            raise Failure("usb_repass_update_refused")
        self.wait_operation(operation, OPERATION_LIMIT_SECONDS)

    def guest_usb(self, name):
        """`{(vendor, product, serial)}` of the guest's USB devices, through LXD's file API.

        GET requests only (PR #442 review): LXD's lxd-agent in the VM answers
        each read, nothing runs in the guest on our behalf and nothing is
        written on the host, so a guest cannot fill the host's disk and no
        file with the guest's serials is left behind. Each answer is read up
        to 1 MiB into memory. Interfaces (`1-1:1.0`) are skipped; a device
        whose vendor or product cannot be read (for example while the guest
        re-enumerates it) becomes `bad`, so the whole check fails closed: it
        could be the camera itself.
        """
        deadline = self.monotonic() + GUEST_LIMIT_SECONDS

        def read(path, limit):
            if self.monotonic() >= deadline:
                raise Failure("usb_repass_guest_timeout")
            query = urllib.parse.quote(path, safe="/")
            # One byte over the limit tells a longer answer from one that fits.
            status, _, content = self.request("GET", f"/1.0/instances/{name}/files?path={query}",
                                              raw=True, limit=limit + 1)
            if len(content) > limit:
                raise Failure("usb_repass_guest_unreadable")
            return status, content

        status, content = read(GUEST_SYSFS, GUEST_LISTING_LIMIT)
        try:
            listing = json.loads(content).get("metadata") if status == 200 else None
        except (ValueError, AttributeError):
            listing = None
        if (not isinstance(listing, list) or not listing or len(listing) > MAX_GUEST_ENTRIES
                or not all(isinstance(entry, str) for entry in listing)):
            raise Failure("usb_repass_guest_unreadable")
        lines = []
        for entry in sorted(listing):
            if ":" in entry:
                continue
            if not GUEST_ENTRY.match(entry):
                raise Failure("usb_repass_guest_unreadable")
            values = []
            for attribute in ("idVendor", "idProduct", "serial"):
                status, content = read(f"{GUEST_SYSFS}/{entry}/{attribute}", GUEST_ATTRIBUTE_LIMIT)
                if status == 404:
                    content = b""
                elif status != 200 or not isinstance(content, bytes):
                    raise Failure("usb_repass_guest_unreadable")
                values.append(content.split(b"\n", 1)[0].strip())
            vendor, product, serial = values
            lines.append(b"dev\t" + vendor + b"\t" + product + b"\t" + serial
                         if vendor and product else b"bad")
        lines.append(b"end")
        return parse_guest(b"\n".join(lines))


def parse_guest(content):
    """The guest's devices as lines (`dev<TAB>vendor<TAB>product<TAB>serial` or
    `bad`, then `end`) to `{(vendor, product, serial)}`; anything else is a Failure."""
    try:
        lines = content.decode("utf-8", "strict").split("\n")
    except (AttributeError, UnicodeDecodeError):
        raise Failure("usb_repass_guest_output_invalid") from None
    while lines and lines[-1] == "":
        lines.pop()
    # `end` closes the listing; a guest with no USB device at
    # all (not even a root hub) is not a guest whose answer can be trusted.
    if len(lines) < 2 or lines[-1] != "end":
        raise Failure("usb_repass_guest_output_invalid")
    found = set()
    for line in lines[:-1]:
        if line == "bad":
            raise Failure("usb_repass_guest_device_unreadable")
        fields = line.split("\t")
        if (len(fields) != 4 or fields[0] != "dev" or not HEX4.match(fields[1])
                or not HEX4.match(fields[2])):
            raise Failure("usb_repass_guest_output_invalid")
        found.add((fields[1].lower(), fields[2].lower(), fields[3]))
    return found


def load_config(path, owner=0):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        raise Failure("usb_repass_config_unreadable") from None
    try:
        info = os.fstat(fd)
        # root-owned and not writable by anyone else: root acts on it.
        if not stat.S_ISREG(info.st_mode) or info.st_uid != owner or info.st_mode & 0o022:
            raise Failure("usb_repass_config_unsafe")
        with os.fdopen(os.dup(fd), "rb") as handle:
            raw = json.loads(handle.read(65536))
    except (OSError, ValueError):
        raise Failure("usb_repass_config_invalid") from None
    finally:
        os.close(fd)
    if not isinstance(raw, dict) or set(raw) - {"instance", "devices", "socket", "mode"}:
        raise Failure("usb_repass_config_invalid")
    instance, devices = raw.get("instance"), raw.get("devices")
    sock = raw.get("socket", DEFAULT_SOCKET)
    mode = raw.get("mode", "check")
    if (not isinstance(instance, str) or not LABEL.match(instance)
            or not isinstance(devices, list) or not 1 <= len(devices) <= 4
            or len(set(devices)) != len(devices)
            or not all(isinstance(d, str) and LABEL.match(d) for d in devices)
            or not isinstance(sock, str) or not sock.startswith("/")
            or mode not in MODES):
        raise Failure("usb_repass_config_invalid")
    return instance, devices, sock, mode


def identity(device):
    """`(vendor, product, serial)` of a fully serial-identified usb device, else None."""
    if not isinstance(device, dict) or device.get("type") != "usb":
        return None
    values = [device.get(key) for key in IDENTITY_KEYS]
    if not all(isinstance(v, str) and v for v in values):
        return None
    vendor, product, serial = values
    if not HEX4.match(vendor) or not HEX4.match(product):
        return None
    # A device pinned to a bus or device number names an enumeration, not a
    # camera (PR #399 review): not judged.
    if any(device.get(key) not in (None, "") for key in PINNED_KEYS):
        return None
    return vendor.lower(), product.lower(), serial


def _read(path):
    try:
        with open(path, encoding="ascii", errors="strict") as handle:
            return handle.read(256).strip()
    except (OSError, ValueError):
        return None


def host_nodes(sysfs=SYSFS_USB):
    """`{(vendor, product, serial): [node, ...]}` of the host USB devices with a serial."""
    found = {}
    try:
        entries = sorted(os.listdir(sysfs))
    except OSError:
        raise Failure("usb_repass_sysfs_unreadable") from None
    for entry in entries:
        base = os.path.join(sysfs, entry)
        vendor, product = _read(os.path.join(base, "idVendor")), _read(os.path.join(base, "idProduct"))
        serial = _read(os.path.join(base, "serial"))
        bus, dev = _read(os.path.join(base, "busnum")), _read(os.path.join(base, "devnum"))
        if not (vendor and product and serial and bus and dev):
            continue
        try:
            node = f"/dev/bus/usb/{int(bus):03d}/{int(dev):03d}"
        except ValueError:
            continue
        found.setdefault((vendor.lower(), product.lower(), serial), []).append(node)
    return found


def usb_fds(pid, proc=PROC):
    """`(live nodes, open fds on deleted nodes)` of the process's `/dev/bus/usb` fds."""
    base = os.path.join(proc, str(pid), "fd")
    try:
        entries = os.listdir(base)
    except OSError:
        raise Failure("usb_repass_qemu_unreadable") from None
    held, deleted = set(), 0
    for entry in entries:
        try:
            target = os.readlink(os.path.join(base, entry))
        except OSError:
            continue
        if not target.startswith("/dev/bus/usb/"):
            continue
        if target.endswith(" (deleted)"):
            deleted += 1
        else:
            held.add(target)
    return held, deleted


def held_nodes(pid, proc=PROC):
    """The live `/dev/bus/usb` nodes the process holds open (deleted ones excluded)."""
    return usb_fds(pid, proc)[0]


def host_uptime(proc=PROC):
    """Seconds since the host booted, or None when `/proc/uptime` cannot be read."""
    try:
        with open(os.path.join(proc, "uptime"), "rb") as handle:
            return float(handle.read(64).split()[0])
    except (OSError, ValueError, IndexError):
        return None


def wait_for_lxd(lxd, instance, sleep, monotonic):
    """Whether LXD answers within LXD_WAIT_SECONDS (Issue #402 (7)).

    Only `usb_repass_lxd_unreachable` is waited for; any other failure is
    raised as it is.
    """
    deadline = monotonic() + LXD_WAIT_SECONDS
    while True:
        try:
            lxd.instance(instance)
            return True
        except Failure as error:
            if error.args[0] != "usb_repass_lxd_unreachable":
                raise
        if monotonic() + LXD_WAIT_GAP_SECONDS > deadline:
            return False
        sleep(LXD_WAIT_GAP_SECONDS)


def process_age(pid, proc=PROC):
    """Seconds since the process started (`stat` field 22 against `/proc/uptime`)."""
    try:
        with open(os.path.join(proc, str(pid), "stat"), "rb") as handle:
            fields = handle.read(4096).rsplit(b")", 1)[1].split()
        with open(os.path.join(proc, "uptime"), "rb") as handle:
            uptime = float(handle.read(64).split()[0])
        # After "pid (comm)" the third field is index 0, so field 22 is 19.
        return uptime - int(fields[19]) / os.sysconf("SC_CLK_TCK")
    except (OSError, ValueError, IndexError):
        raise Failure("usb_repass_qemu_unreadable") from None


def process_start(pid, proc=PROC):
    """The process's start time in clock ticks since boot (`stat` field 22), or None."""
    try:
        with open(os.path.join(proc, str(pid), "stat"), "rb") as handle:
            return int(handle.read(4096).rsplit(b")", 1)[1].split()[19])
    except (OSError, ValueError, IndexError):
        return None


def read_pending(directory):
    """The pending device configurations the old automatic re-pass left, read only.

    A run of PR #399 wrote a device's configuration here before removing it
    and dropped it after the add. A record left behind (2026-11-08) may be
    the only copy of a removed device's configuration, so the file is never
    changed here; restoring it is a manual step (README).
    """
    try:
        with open(os.path.join(directory, "state.json"), "rb") as handle:
            raw = json.loads(handle.read(1 << 20))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError):
        raw = None
    pending = raw.get("pending") if isinstance(raw, dict) else None
    if (not isinstance(pending, dict)
            or not all(isinstance(k, str) and LABEL.match(k) and isinstance(v, dict)
                       for k, v in pending.items())):
        raise Failure("usb_repass_state_unreadable")
    return pending


def latched(directory):
    """Whether a latch file exists (whatever it holds: its presence is the latch)."""
    return os.path.lexists(os.path.join(directory, LATCH))


def check_state_dir(directory, owner=0):
    """The auto mode writes only into a directory owned by root and private to it."""
    try:
        info = os.lstat(directory)
    except OSError:
        raise Failure("usb_repass_state_dir_unusable") from None
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != owner or info.st_mode & 0o077:
        raise Failure("usb_repass_state_dir_unsafe")


def _fsync_dir(directory):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write_private(directory, name, value, exclusive=False):
    """Write `value` as JSON to `directory/name`, mode 0600, durable.

    `exclusive` creates a new file and never replaces one; otherwise the file
    is replaced atomically through a temporary file.
    """
    target = os.path.join(directory, name)
    path = target if exclusive else target + ".tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | (os.O_EXCL if exclusive else os.O_TRUNC)
    try:
        fd = os.open(path, flags, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(value, handle, sort_keys=True, indent=1)
            handle.flush()
            os.fsync(handle.fileno())
        if not exclusive:
            os.replace(path, target)
        _fsync_dir(directory)
    except OSError:
        raise Failure("usb_repass_state_unwritable") from None


class AutoState:
    """The auto mode's memory: the previous run's sightings and the re-pass times."""

    def __init__(self, directory):
        self.directory = directory
        self.observed, self.history = {}, []
        try:
            with open(os.path.join(directory, AUTO_STATE), "rb") as handle:
                raw = json.loads(handle.read(1 << 20))
        except FileNotFoundError:
            self.saved = self.snapshot()
            return
        except (OSError, ValueError):
            raw = None
        observed = raw.get("observed") if isinstance(raw, dict) else None
        history = raw.get("history") if isinstance(raw, dict) else None
        if (not isinstance(observed, dict) or not isinstance(history, list)
                or not all(isinstance(k, str) and LABEL.match(k) and isinstance(v, dict)
                           and isinstance(v.get("pid"), int) and isinstance(v.get("node"), str)
                           and isinstance(v.get("at"), (int, float))
                           for k, v in observed.items())
                or not all(isinstance(e, list) and len(e) == 2 and isinstance(e[0], str)
                           and isinstance(e[1], (int, float)) for e in history)):
            # Kept as it is (it holds the rate cap's history); nothing is acted on.
            raise Failure("usb_repass_auto_state_unreadable")
        self.observed, self.history = observed, history
        self.saved = self.snapshot()

    def snapshot(self):
        return json.dumps({"observed": self.observed, "history": self.history}, sort_keys=True)

    def save(self):
        if self.snapshot() != self.saved:
            write_private(self.directory, AUTO_STATE,
                          {"observed": self.observed, "history": self.history})
            self.saved = self.snapshot()

    def consecutive(self, name, pid, start, node, elapsed):
        # The QEMU start time too: after a host reboot a new QEMU may get the
        # same pid (PR #442 review). The window is measured on the monotonic
        # clock (`mono`), so a stepped wall clock cannot join two sightings
        # that were not consecutive (PR #442 review); the same QEMU start
        # time means the same boot, where that clock is comparable.
        previous = self.observed.get(name)
        mono = previous.get("mono") if previous is not None else None
        return (previous is not None and previous["pid"] == pid and start is not None
                and previous.get("start") == start and previous["node"] == node
                and isinstance(mono, (int, float))
                and CONSECUTIVE_MIN_SECONDS <= elapsed - mono <= CONSECUTIVE_MAX_SECONDS)

    def allowed(self, name, now):
        """Within the rate cap.

        A stamp up to a day in the future (the clock stepped back) counts as
        recent; one further ahead (written while the clock was far off) is
        dropped, so it cannot cap the camera for ever (PR #442 review).
        """
        self.history = [e for e in self.history if abs(now - e[1]) < DAY_SECONDS]
        if len(self.history) >= MAX_PER_DAY:
            return False
        return not any(e[0] == name and now - e[1] < CAMERA_GAP_SECONDS for e in self.history)


def classify(devices, names, nodes_first, nodes_second, held):
    """Per configured label: held, needs_repass, absent, ambiguous, unsettled, unidentified, not_configured."""
    result = {}
    keys = {name: identity(devices[name]) for name in names if name in devices}
    counts = {}
    for key in keys.values():
        if key is not None:
            counts[key] = counts.get(key, 0) + 1
    for name in names:
        if name not in devices:
            result[name] = "not_configured"
            continue
        key = keys[name]
        if key is None:
            result[name] = "unidentified"
            continue
        first, second = nodes_first.get(key, []), nodes_second.get(key, [])
        if counts[key] > 1:
            result[name] = "ambiguous"
        elif not second:
            result[name] = "absent"
        elif len(second) > 1 or len(first) > 1:
            result[name] = "ambiguous"
        elif first != second:
            result[name] = "unsettled"
        elif second[0] in held:
            result[name] = "held"
        else:
            result[name] = "needs_repass"
    return result


# Verdicts that make the run ask for the Owner's attention. `absent` (the
# host itself lost the camera) is not: ServerSentinel's camera_offline notice
# covers it and no re-pass can help.
ATTENTION_VERDICTS = {"needs_repass": "usb_repass_looks_unpassed",
                      "not_configured": "usb_repass_not_configured"}


def latch(directory, reason, name, now):
    """Write (or overwrite) the latch with a fixed reason; the Owner clears it by hand."""
    write_private(directory, LATCH, {"reason": reason, "device": name,
                                     "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now))})
    if reason != "in_progress":
        log(f"usb_repass_auto_latch reason={reason}", name)


def newest_backup(directory, name):
    """The newest backup of `name`'s configuration, or None (also when unreadable)."""
    try:
        # `devices-<16-character UTC stamp>-<label>.json`, the label exact (a
        # label may hold `-`, so a suffix match could find another camera).
        size = len(BACKUP_PREFIX) + 16
        names = sorted(n for n in os.listdir(directory)
                       if n.startswith(BACKUP_PREFIX) and n[size:size + 1] == "-"
                       and n[size + 1:] == f"{name}.json")
        if not names:
            return None
        with open(os.path.join(directory, names[-1]), "rb") as handle:
            return json.loads(handle.read(1 << 20))
    except (OSError, ValueError):
        return None


def verify(lxd, instance, key, pid, sleep, monotonic, sysfs, proc):
    """Whether QEMU holds the camera's one host node and the guest lists the camera."""
    deadline = monotonic() + VERIFY_SECONDS
    guest_checks = 0
    next_guest = monotonic()
    while True:
        sleep(VERIFY_GAP_SECONDS)
        nodes = host_nodes(sysfs).get(key, [])
        if (len(nodes) == 1 and nodes[0] in usb_fds(pid, proc)[0]
                and guest_checks < VERIFY_GUEST_ATTEMPTS and monotonic() >= next_guest):
            guest_checks += 1
            next_guest = monotonic() + VERIFY_GUEST_GAP_SECONDS
            try:
                if key in lxd.guest_usb(instance):
                    return True
            except Failure as error:
                log(error.args[0])
        if monotonic() >= deadline:
            return False


def repass(lxd, instance, name, config, key, pid, state, directory, sleep, now, monotonic,
           sysfs, proc):
    """Remove and add `name` again; True when verified. Anything else leaves the latch.

    The order makes every interruption safe: the backup is written first,
    then the latch (`in_progress`), then the rate-cap stamp, and only then is
    the remove sent. Only a verified add removes the latch again. A remove
    that LXD never applied (a `412`, a changed device, a missing ETag, a
    failed fresh GET) removes it too (nothing changed); a `4xx` refusal of
    the remove latches `remove_refused`.
    """
    moment = now()

    def fail(reason):
        latch(directory, reason, name, moment)
        # Sightings from before the latch never count after the Owner clears
        # it (PR #442 review): two new consecutive sightings are needed.
        state.observed = {}
        state.save()
        return False

    metadata = lxd.instance(instance)
    devices = metadata.get("devices") or {}
    if devices.get(name) != config:
        log("usb_repass_auto_skipped reason=changed", name)
        return False
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(moment))
    backup = {"instance": instance, "devices": devices}
    if newest_backup(directory, name) != backup:
        write_private(directory, f"{BACKUP_PREFIX}{stamp}-{name}.json", backup, exclusive=True)
    # The latch before the stamp (PR #442 review): a failed latch write
    # leaves no rate-cap stamp for a re-pass that never started.
    latch(directory, "in_progress", name, moment)
    state.history.append([name, moment])
    state.save()
    log("usb_repass_auto_removing", name)
    try:
        lxd.put_devices(instance, lambda d: {k: v for k, v in d.items() if k != name},
                        require=lambda d: d.get(name) == config)
    except NotSent as error:
        log(f"{error.args[0]} step=remove", name)
        if error.args[0] == "usb_repass_update_refused":
            # LXD refused the body outright: it will refuse it again, so the
            # Owner looks (nothing changed) instead of a retry every run. Not
            # a re-pass for the rate cap either (PR #442 review).
            if state.history and state.history[-1] == [name, moment]:
                state.history.pop()
            return fail("remove_refused")
        log("usb_repass_auto_skipped reason=remove_not_sent", name)
        try:
            os.unlink(os.path.join(directory, LATCH))
            _fsync_dir(directory)
        except OSError:
            raise Failure("usb_repass_state_unwritable") from None
        # Nothing changed, so not a re-pass for the rate cap: a single
        # transient `412` must not cap the next attempt (PR #442 review). A
        # refusal that repeats costs one GET and one refused PUT per attempt
        # and no new backup (an identical one is not written again). After
        # the latch is gone, so a failed save cannot leave a false
        # `in_progress`.
        if state.history and state.history[-1] == [name, moment]:
            state.history.pop()
            state.save()
        return False
    except Failure as error:
        log(f"{error.args[0]} step=remove", name)
        return fail("remove_failed")
    log("usb_repass_auto_adding", name)
    try:
        # The same configuration, every key it had (README "Manual re-pass").
        try:
            lxd.put_devices(instance, lambda d: {**d, name: config}, require=lambda d: name not in d)
        except NotSent as error:
            if error.args[0] in ("usb_repass_update_refused", "usb_repass_changed"):
                raise
            # LXD never got the add (a `412`, or the fresh GET failed), so
            # QEMU's refusal of 2026-11-08 cannot be behind it: one more try
            # with a fresh GET (PR #442 review). A plain Failure and an
            # outright refusal (LXD would refuse it again) are not retried.
            log(f"{error.args[0]} step=add", name)
            lxd.put_devices(instance, lambda d: {**d, name: config}, require=lambda d: name not in d)
    except NotSent as error:
        log(f"{error.args[0]} step=add", name)
        if error.args[0] == "usb_repass_changed":
            # The device is back in the instance (someone added it in
            # between): not missing (PR #442 review).
            return fail("add_present")
        return fail("add_not_sent")
    except Failure as error:
        # Never retried (Issue #405: QEMU then refuses every add until the VM
        # restarts); the Owner decides.
        log(f"{error.args[0]} step=add", name)
        return fail("add_failed")
    try:
        verified = verify(lxd, instance, key, pid, sleep, monotonic, sysfs, proc)
    except Failure as error:
        # E.g. QEMU gone or sysfs unreadable: still a failed verification,
        # not the `in_progress` of a run that died (PR #442 review).
        log(error.args[0])
        verified = False
    if not verified:
        return fail("verify_failed")
    try:
        os.unlink(os.path.join(directory, LATCH))
        _fsync_dir(directory)
    except OSError:
        raise Failure("usb_repass_state_unwritable") from None
    log("usb_repass_repassed", name)
    return True


def auto_step(lxd, instance, names, devices, verdicts, second, pid, deleted, state, directory,
              sleep, now, monotonic, sysfs, proc):
    """Act on at most one camera; the labels re-passed and verified (zero or one)."""
    moment = now()
    observed = {}
    candidates = []
    start = process_start(pid, proc)
    for name in names:
        if verdicts[name] != "needs_repass":
            continue
        key = identity(devices[name])
        node = second[key][0]
        elapsed = monotonic()
        observed[name] = {"pid": pid, "start": start, "node": node, "at": moment, "mono": elapsed}
        if not state.consecutive(name, pid, start, node, elapsed):
            log("usb_repass_auto_waiting", name)
        elif deleted < 1:
            # The re-enumeration this repairs leaves QEMU on a deleted node.
            log("usb_repass_auto_skipped reason=no_deleted_fd", name)
        else:
            candidates.append(name)
    state.observed = observed
    state.save()
    if not candidates:
        return set()
    try:
        guest = lxd.guest_usb(instance)
    except Failure as error:
        log(error.args[0])
        for name in candidates:
            log("usb_repass_auto_skipped reason=guest_unreadable", name)
        return set()
    # The guest's listing must be comparable with the host's (PR #442
    # review): every camera the host sees passed must be in it with the same
    # vendor, product and serial, or a camera missing from it proves nothing.
    # Also when no camera is held (as on 2026-11-08): a guest device of a
    # candidate's model whose serial matches no configured camera means the
    # guest reports serials differently (empty, unreadable), so it is no proof.
    configured = {identity(devices[name]) for name in names if name in devices} - {None}
    models = {identity(devices[name])[:2] for name in candidates}
    odd = any(entry[:2] in models and entry not in configured for entry in guest)
    if odd or any(verdicts[name] == "held" and identity(devices[name]) not in guest for name in names):
        for candidate in candidates:
            log("usb_repass_auto_skipped reason=guest_inconsistent", candidate)
        return set()
    # A camera-specific rejection moves on to the next candidate (PR #442
    # review), so one camera the guard keeps refusing cannot starve another;
    # still at most one re-pass per run.
    chosen = None
    for name in candidates:
        key = identity(devices[name])
        node = observed[name]["node"]
        if key in guest:
            # Issue #405: the guest has the camera, so the host-side signal is
            # wrong or the guest keeps a stale device; either way, by hand.
            log("usb_repass_auto_skipped reason=guest_has_camera", name)
            continue
        held, still_deleted = usb_fds(pid, proc)
        if host_nodes(sysfs).get(key, []) != [node] or node in held or still_deleted < 1:
            log("usb_repass_auto_skipped reason=host_changed", name)
            continue
        chosen = name
        break
    if chosen is None:
        return set()
    key = identity(devices[chosen])
    # Only for the camera every other guard let through (PR #442 review): a
    # capped camera the guest still lists, or that the host no longer
    # agrees on, does not stop the auto mode.
    if not state.allowed(chosen, moment):
        latch(directory, "rate_cap", chosen, moment)
        state.observed = {}
        state.save()
        return set()
    del state.observed[chosen]
    state.save()
    if repass(lxd, instance, chosen, devices[chosen], key, pid, state, directory, sleep, now,
              monotonic, sysfs, proc):
        return {chosen}
    return set()


def run(config_path, state_dir, check=False, lxd_factory=Lxd, sleep=time.sleep, now=time.time,
        monotonic=time.monotonic, sysfs=SYSFS_USB, proc=PROC, config_owner=0):
    """Judge every configured camera (and, in auto mode, act on one); 1 when one needs attention."""
    instance, names, sock, mode = load_config(config_path, config_owner)
    lxd = lxd_factory(sock)
    attention = set()
    auto = mode == "auto" and not check
    state = None
    lock = None

    def finish():
        if state is not None:
            # A run that judged nothing breaks the run of sightings.
            state.observed = {}
            state.save()
        if attention:
            log(ATTENTION)
        return 1 if attention and not check else 0

    try:
        pending = read_pending(state_dir)
    except Failure as error:
        # Kept as it is: it may hold a removed device's only configuration.
        log(error.args[0])
        pending = {}
        attention.add(None)
    # Reported before anything that needs LXD (PR #419 review).
    for name in sorted(pending):
        log("usb_repass_pending_record", name)
    if auto and (pending or None in attention):
        # README: the 2026-11-08 records are cleared before the auto mode
        # acts, so they never mix with its backups (PR #442 review).
        log("usb_repass_auto_skipped reason=pending_records")
        auto = False
    if latched(state_dir):
        # Reported in every mode and under --check; only the auto mode acts on it.
        log(LATCHED)
        attention.add(None)
        auto = False
    if auto:
        try:
            check_state_dir(state_dir, config_owner)
            lock = os.open(os.path.join(state_dir, LOCK), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            # Read again under the lock: another run may just have latched.
            if latched(state_dir):
                log(LATCHED)
                raise Failure("usb_repass_latched_meanwhile")
            state = AutoState(state_dir)
        except (Failure, OSError) as error:
            if isinstance(error, BlockingIOError):
                log("usb_repass_busy")
            elif isinstance(error, Failure) and error.args[0] != "usb_repass_latched_meanwhile":
                log(error.args[0])
            elif not isinstance(error, Failure):
                log("usb_repass_state_unwritable")
            attention.add(None)
            auto = False
    try:
        return _judge(lxd, instance, names, check, auto, state, state_dir, attention, pending,
                      finish, sleep, now, monotonic, sysfs, proc)
    except Failure:
        if state is not None:
            # A run that could not judge breaks the run of sightings too
            # (auto_step handles its own failures, so none come from it).
            state.observed = {}
            try:
                state.save()
            except Failure as error:
                log(error.args[0])
        raise
    finally:
        if lock is not None:
            os.close(lock)


def _judge(lxd, instance, names, check, auto, state, state_dir, attention, pending, finish,
           sleep, now, monotonic, sysfs, proc):
    uptime = host_uptime(proc)
    if (uptime is not None and uptime < BOOT_GRACE_SECONDS
            and not wait_for_lxd(lxd, instance, sleep, monotonic)):
        log("usb_repass_lxd_not_ready")
        return finish()
    metadata = lxd.instance(instance)
    devices = metadata.get("devices") or {}
    for name, config in sorted(pending.items()):
        if name not in devices:
            # Removed by the old re-pass and never added back: restore by hand.
            log("usb_repass_pending_device_missing", name)
            attention.add(None)
        elif devices[name] == config:
            # The device is there as recorded: the record is stale.
            log("usb_repass_pending_device_present", name)
        else:
            log("usb_repass_pending_device_differs", name)
    if metadata.get("status") != "Running":
        log("usb_repass_instance_not_running")
        return finish()
    pid = lxd.state(instance).get("pid")
    if not isinstance(pid, int) or pid <= 0:
        raise Failure("usb_repass_qemu_unreadable")
    if process_age(pid, proc) < MIN_QEMU_AGE_SECONDS:
        log("usb_repass_instance_starting")
        return finish()
    # Issue #402 (9): one sample finding every camera held is the normal
    # state and needs no settle or second sample.
    nodes = host_nodes(sysfs)
    quick = classify(devices, names, nodes, nodes, held_nodes(pid, proc))
    if all(verdict == "held" for verdict in quick.values()):
        for name in names:
            log("usb_repass_held", name)
        return finish()
    if not check:
        sleep(SETTLE_SECONDS)
    first = host_nodes(sysfs)
    sleep(STABLE_GAP_SECONDS)
    second = host_nodes(sysfs)
    held, deleted = usb_fds(pid, proc)
    verdicts = classify(devices, names, first, second, held)
    for name in names:
        verdict = verdicts[name]
        if verdict in ATTENTION_VERDICTS:
            log(ATTENTION_VERDICTS[verdict], name)
            attention.add(name)
        else:
            log(f"usb_repass_{verdict}", name)
    # Counts only, for the manual verification (Issue #405 compared them by
    # hand): how many /dev/bus/usb fds QEMU holds on live and deleted nodes.
    log(f"usb_repass_qemu_usb_fds live={len(held)} deleted={deleted}")
    if auto:
        try:
            done = auto_step(lxd, instance, names, devices, verdicts, second, pid, deleted, state,
                             state_dir, sleep, now, monotonic, sysfs, proc)
        except Failure as error:
            log(error.args[0])
            attention.add(None)
            done = set()
        attention.difference_update(done)
        if latched(state_dir):
            log(LATCHED)
            attention.add(None)
        if attention:
            log(ATTENTION)
        return 1 if attention else 0
    return finish()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--config", default="/etc/server-sentinel-usb-repass.json")
    parser.add_argument("--state-dir", default=DEFAULT_STATE_DIR)
    parser.add_argument("--check", action="store_true",
                        help="the same judgement without the settle, never acting or writing in any "
                             "mode; exits 0 whatever it judged (1 only when it cannot judge)")
    args = parser.parse_args(argv)
    if os.geteuid() != 0:
        log("usb_repass_requires_root")
        return 2
    try:
        return run(args.config, args.state_dir, check=args.check)
    except Failure as error:
        log(error.args[0])
        return 1


if __name__ == "__main__":
    sys.exit(main())
