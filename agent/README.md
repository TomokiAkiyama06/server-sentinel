# media-capture-agent

Issue #12 supplies a native Linux service foundation with no third-party runtime
dependencies. It has no GUI/tray, listener, microphone capture or audio setting.
The current production entry point deliberately reports `capture_unconfigured`,
and `pairing_required` until a node credential is installed, then
`main_ingest_unconfigured` until the `main_ingest` endpoint is configured: authenticated transport (#13), approved physical UVC
binding (#11/#14), media transport (#15) and ring management (#16) plug into the
core before it can become an operational capture node. This is not hardware
acceptance or a claim of functional remote video delivery.

Issue #14 adds the Agent's capture ingest session (`ingest_session.py`,
stdlib only; the connection helpers it shares with enrollment live in
`main_link.py`, re-exported by `node_tls`). With `main_ingest` configured and a
node credential installed, each tick sends the node heartbeat to the Main's
ingest listener over TLS 1.3 mTLS (ALPN `serversentinel-capture-ingest/1`) and
waits for its acknowledgement, whose times give the clock exchange of the
next heartbeat. Failures report `main_unavailable` and reconnect with a
1 s to 30 s back-off. A session the Main closed while the Agent was idle is
reconnected at once the first time; repeated idle closes (within 60 s of each
other, as when two Agents share one node credential and supersede each
other) back off the same way (Issue #407). It carries no media yet (#15 / #17). See
`SPECIFICATION.md` §5.7.

Issue #14 also wires the UVC capture into the service: with a `capture`
section the service runs `uvc_capture.UvcCapture` for its sources (each
camera in its sandboxed GStreamer child, see `capture/README.md`) and
`preview.PreviewTap`, which keeps only the newest JPEG of each source in
memory for the live preview the ingest session sends to the Main (Owner
decision 2026-11-12, option A: the Main shows it in the live view; nothing
is recorded yet, the ring buffer is wired later). `--check` only verifies the
pipeline launcher (`capture_pipeline_unavailable`), never the approval state,
because the running service holds its lock.

With `main_ingest` too, `live_sender.LiveSender` sends each source's newest
JPEG to the Main as a `LIVE_FRAME` (`0x10`: the 16-byte source UUID, then the
JPEG, at most 1 MiB) at most 5 times a second per source, only when it is
newer than the last one sent and only on the connection the heartbeat
opened: it never connects or retries by itself, so nothing is queued while
the Main is unreachable. The Main sends no reply and keeps the frame in
memory for the live view only. The connection sets `TCP_NOTSENT_LOWAT`
(128 KiB), so frames never queue megabytes of unsent bytes ahead of a
heartbeat and widen its clock exchange.

The node credential renews over the same session (Issue #109, ADR-0007
addendum 2026-11-16; mock/loopback-verified only). From 30 days before the
installed certificate expires (`node_tls.RenewalSchedule`), after an
acknowledged heartbeat the session sends a `RENEWAL_REQUEST` (`0x20`,
`{"csr": <PEM>}`) on the heartbeat's connection, under the same lock as the
heartbeat and the live frames; it never connects for it, and at most one
request is outstanding. The Main's `RENEWAL_REPLY` (`0x21`) comes directly
before a later heartbeat's ack: an issued certificate is installed as a new
credential generation (`node_tls.complete_renewal`) and the session
reconnects with it at once; a refusal word, no reply within 60 s or a lost
connection keeps the current credential and retries after 1 hour, doubling
to 24 hours, with the same pending key. The status line then carries the
fixed word as `"renewal"` (for example `renewal_requested`,
`renewal_installed`, `renewal_signer_unavailable`,
`renewal_unsupported_by_main` for a Main release without renewal, or
`renewal_credential_expired`, after which only re-pairing helps).
The installed generation is looked at again at most every 60 s, so a
credential installed while the service runs (`enroll pair --repair expired`
after an expiry, a rotation) re-reads its expiry and restarts the schedule.
`credential_renewal.py` imports `node_tls`, and so `cryptography`, only when
it first checks, so the service still starts without it; renewal then
reports `renewal_dependency_unavailable`. On the capture host the system
`python3` gets it from the OS package (Owner decision 2026-11-16; see
"Versioned installation").

Cameras are approved locally with the service stopped, as the service
account, typing `APPROVE` on the controlling terminal:

```bash
sudo systemctl stop media-capture-agent.service
sudo -u <service account> env PYTHONPATH=<installed artifact> python3 -m \
    media_capture_agent.capture_admin candidates --config <agent config>
#   candidate cam-<10 hex> usb=<vendor>:<product> serial=present formats=MJPG,YUYV approved_for=-
sudo -u <service account> env PYTHONPATH=<installed artifact> python3 -m \
    media_capture_agent.capture_admin approve --config <agent config> <source uuid> cam-<10 hex>
sudo systemctl start media-capture-agent.service
```

`candidates` prints labels, never a serial, path or USB port; a label changes
when the camera is re-plugged or the host restarts (`approved_for` follows the
serial). `approve` refuses a camera without a serial, a serial shared with
another connected camera or latched as ambiguous, and a camera already
approved for another source (checked again under the approval store's lock
after the confirmation); `revoke <source uuid>` (type `REVOKE`) removes a
source's approval so its camera can be moved to another source. Every
refusal is one fixed word; an interruption after an approval was stored no
longer reports a refusal.

The service account must be in the `video` group (device files are group
`video`) and never in `audio`; `capture_admin` runs outside the unit and needs
it too. With a `capture` section the generated unit allows the video device
class (`DeviceAllow=char-video4linux rw`, `SupplementaryGroups=video`): the
discovery probes every video node (a UVC camera also has a metadata node) and
a re-plugged camera may get another number, so a per-path `--video-device`
rule would block it. Which camera is used stays the identity check's
decision, and the capture child can open only the approved device. The unit
also loads the `videodev` module first (`Wants=`/`After=modprobe@videodev`),
because systemd drops a device class unknown when the service starts.

Adding `capture` to an already installed host changes the generated unit, and
the installer has no operation to re-render it: `update` refuses a differing
service configuration and `install` refuses an existing installation. On such
a host, as the administrator: stop the service, move the installed unit file
and the installation directory (`--destination`) aside (this gives up the
`previous` release for rollback; configuration, credentials, runtime state and
media are elsewhere and untouched), create the installation directory again
at the same path, empty, root-owned and mode 0755, run `install` again with
the same arguments, run `systemctl daemon-reload`, then review and enable the
new unit. Restarting the old unit
instead would let `capture_admin` approve a camera the service cannot open.
Before rolling back to a release without Issue #14 capture support, remove the
`capture` section, which that release refuses as an unknown key.

The unit's additional sandboxing (Owner approval 2026-12-01) also changes the
generated unit, so a host installed before it is moved to it by the same
re-install procedure (on the production capture host only with Owner
confirmation); until then `update` refuses the differing unit. Added:
`SystemCallArchitectures=native`; `SystemCallFilter=@system-service` plus
`landlock_create_ruleset`, `landlock_add_rule` and `landlock_restrict_self`
(in systemd 255, Ubuntu 24.04's version, they belong to `@sandbox`, not
`@system-service`, and `uvc_sandbox` needs them), then `SystemCallFilter=~@privileged`, with
`SystemCallErrorNumber=EPERM`; `RestrictNamespaces=`, `RestrictRealtime=`,
`ProtectKernelLogs=`, `ProtectClock=` (systemd then also allows reading the RTC
devices in the device ACL; their files remain root-only), `ProtectHostname=`,
`ProtectProc=invisible` and `ProcSubset=pid` (the Agent reads only
`/proc/self/...` and `/proc/<pid>/stat` of its own children), `PrivateIPC=` and
`RemoveIPC=`. Not set: `MemoryDenyWriteExecute=` (the encoder child's
`videoconvert` uses ORC, which generates code at run time), `IPAddressAllow=` /
`IPAddressDeny=` (the ingest host may be a DNS name and may change in the
configuration without a re-install), `SystemCallFilter=~@resources` (it is not
verified that the GStreamer/OpenH264 children make no scheduling or
resource-limit call)
and `PrivateUsers=` (it would show root-owned files as `nobody` to the
ownership checks). Every directive exists in systemd 255 (Ubuntu 24.04).

The installer's `rollback` only swaps release pointers and never touches the
unit, so it cannot undo this hardening. The re-install also gives up the
`previous` release: the new installation directory holds only the new release,
so its `rollback` has nothing to return to. Keep what the re-install moved
aside (the old unit file and the old installation directory, with its
`current` and `previous`) unchanged and do not delete it; it is the only way
back, at least until the hardened service has passed the checks in
`MANUAL_TEST.md` ("Agent unit sandbox hardening") and the Owner agrees. If the
hardened service fails (for example a child exits with EPERM and no source
reaches `video_ready`), as the administrator: stop the service, move the
hardened unit file and the new installation directory aside (keep them for the
analysis), move the old unit file and the old installation directory back to
their original paths, then restart only after the old release's check passed:

```bash
systemctl daemon-reload \
  && sudo -u <service account> <installation>/current/media-capture-agent --config <config> --check \
  && systemctl restart media-capture-agent.service
```

Record the failure for the Owner; the restored host
again refuses `update` to a release with this unit until it is re-installed.

Issue #16: with a `ring` section the Owner chooses the ring's mode and value
locally, the same way (service stopped, as the service account, a typed word on
the controlling terminal):

```bash
sudo systemctl stop media-capture-agent.service
sudo -u <service account> env PYTHONPATH=<installed artifact> python3 -m \
    media_capture_agent.ring_admin configure --config <agent config> --mode capacity --value 100GiB
#   type CONFIGURE; the ring refuses a value that cannot keep 10 minutes before
#   a loss and record the 10 minutes after it at the same time
sudo -u <service account> env PYTHONPATH=<installed artifact> python3 -m \
    media_capture_agent.ring_admin status --config <agent config>
sudo systemctl start media-capture-agent.service
```

`--mode duration --value <seconds>` keeps a target duration instead; a capacity
takes bytes or a `MiB`/`GiB`/`TiB` suffix. `status` prints the mode and value,
the estimate (bytes for a duration, duration for a capacity), ordinary and
protected usage, filesystem free, the safety reserve, the state and every
protected incident (bytes, expiry, state). `delete-incident <incident id>`
(type `DELETE`) removes a protected incident before its 60 days end. Every
command refuses `service_running` while the service runs; refusals are one
fixed word. The recorder writes nothing until the ring is configured, and
after a change of the `ring` section's profiles it waits for `configure` again
(`ring_reconfiguration_required`).

A serial the Agent ever latched as duplicated stays unapprovable for good:
`capture_admin` records every latch it sees in `uvc-latched-serials.json`
under the runtime root (SHA-256 digests of the identity, never a serial)
before it approves or revokes anything, so neither replacing nor revoking a
source's approval makes that camera approvable again (`camera_serial_not_unique`;
`candidates` shows it as `serial=latched`). Such a source can still be
revoked and given another camera; the latched camera itself cannot be used
by this tool.

Issue #16 adds the tested disk-ring/incident core under `ring.py`, `ring_models.py`
and `ring_ledger.py`. It uses real immutable disk segments and private SQLite;
its production capture/transport/Owner-UI integration is still pending. See
[`docs/RING_BUFFER.md`](docs/RING_BUFFER.md) for bounds, safe admission, coverage,
expiry, recovery and validation limits.

Issue #12 also adds the Agent-side UVC capture adapter (`uvc_identity.py`,
`uvc_discovery.py`, `uvc_approvals.py`, `uvc_pipeline.py`, `uvc_capture.py`):
stable identity/ambiguity rules ported from the Main local adapter, a durable
approval latch, and one bounded video-only subprocess pipeline per source
(operator-installed GStreamer `v4l2src` MJPEG) with separate per-source health.
It is not yet wired into the production CLI, Owner approval route or transport;
see [`capture/README.md`](capture/README.md).

Implemented runtime modules live in `media_capture_agent/`: `config.py`,
`storage.py`, `health.py`, `runtime.py`, and `cli.py`. Existing responsibility
folders describe subsequent capture/pairing/transport work. Synthetic adapters
are test-only; the production CLI does not offer a synthetic mode or silently
substitute mock capture.

## Local configuration and service

Use CPython 3.12, 3.13 or 3.14 on Linux, the versions with reviewed wheel
hashes in `requirements.lock` (3.13 is the Debian 13 / Raspberry Pi OS trixie
default). Run
`python3 agent/media-capture-agent --config <protected-config-file> --check`
from a checkout, or invoke the installed `media-capture-agent` executable.
`--check` validates the local account, storage
identity, permissions and reserve without opening devices, writing media or
connecting to any host. Its only possible write is the installed-identity
evidence: when a valid paired credential lacks
`<runtime_root>/node-identity-installed` (paired by an earlier release, or
stopped right after its commit), `--check` and service startup create that
0600 file and fsync it; if they cannot, they fail with
`node_credential_unavailable` (see `pairing/README.md`). Normal service execution must use a dedicated non-root
account; configuration is a regular file with mode 0600, owned by that account.
Agent and installer reject FIFOs/special files without waiting for a writer.
Both read at most 65,537 bytes before parsing, enforce the 64 KiB configuration
limit and reject metadata changes during the read.

### `--check` reason codes

On failure `--check` exits with status 1 and prints exactly one line,
`media-capture-agent: local deployment validation failed: <reason>`, to stderr.
With `--check --json` it instead prints only `{"ok": false, "reason": "<reason>"}`
to stdout (success: `{"ok": true}`, or `{"ok": true, "warnings": [...]}` with fixed
warning codes, see below); `--json` without `--check` is a usage error.
The success line without `--json` is unchanged. The reason is a fixed word from
the table below: filesystem UUIDs, device numbers, paths, mount sources, sizes,
usernames and exception text are never printed. The Owner compares the code with
their private configuration locally. Normal service startup reports the same
codes. Validation stops at the first failing check, so only that check's code
is reported; fix it and rerun to reveal any later failure.

| Reason | Failing check |
| --- | --- |
| `config_invalid` | Configuration missing, unreadable, not a protected 0600 file owned by the running account, not JSON, unknown/missing key, or an invalid value/path (including a media root of `/` or overlapping roots) |
| `mount_missing` | The approved mount is absent: the media root cannot be opened and the approved `mount_point` is not in the mount inventory, the pinned directory's mount is not listed, or a service bind exists without its approved parent mount |
| `media_root_unavailable` | The media root cannot be opened (missing, not a directory, symlink component, not traversable) although the approved mount point is mounted |
| `mount_replaced` | The mount or media directory changed between checks, or the directory is not on the device mountinfo reports (stacked/replaced mount) |
| `media_root_owner_mismatch` | The media root is not owned by `service_uid` |
| `media_root_permissions_too_open` | The media root is group- or world-writable |
| `not_writable_by_service_account` | The owner lacks write or search permission on the media root |
| `mount_inventory_unavailable` | `/proc/self/mountinfo` or fdinfo could not be read or parsed |
| `media_root_on_root_filesystem` | The approved mount is not `/`, but the media root currently resolves to the root filesystem |
| `mount_point_is_root` | `expected_mount.mount_point` is `/`, but the media root lives on a separate mount |
| `mount_source_mismatch` | The mount `source` differs from the approved value and is not an accepted kernel-name rename (see below) |
| `mount_device_mismatch` | The mount's device `major`/`minor` differs from the approved values and is not an acceptable reboot renumbering (see below): the major differs, only the minor differs but the device is not hardware-backed in sysfs (loop, nbd, zram, a dm/md mapping on one), its sysfs entry is missing or unreadable, it is the operating-system root filesystem's device, or the approved `mount_point` is `/` |
| `mount_identity_mismatch` | Any other approved-mount difference: filesystem type, `filesystem_root`, a different mount point, or a bind of another backing directory |
| `mount_readonly` | The approved mount or filesystem is read-only |
| `filesystem_uuid_mismatch` | `filesystem_uuid` does not resolve through `/dev/disk/by-uuid/` to the block device the approved mount is currently on |
| `insufficient_free_space` | Free space is below `safety_reserve_bytes` (including a reserve larger than the filesystem) |
| `storage_unavailable` | A filesystem query on the pinned media directory failed |
| `service_account_mismatch` | Running as root, or not as `service_uid` |
| `runtime_root_unavailable` | The runtime root cannot be opened |
| `runtime_root_permissions_unsafe` | The runtime root is not owned by `service_uid` or grants any group/world access |
| `runtime_root_not_writable` | The owner lacks write or search permission on the runtime root |
| `node_identity_mismatch` | An installed node credential names a different node than the configuration's `node_id` (for example after `enroll pair --repair revoked` before `node_id` was updated); the Agent starts no capture or session |
| `node_credential_unavailable` | The installed node credential under the runtime root is damaged or unreadable (never treated as unpaired) |
| `capture_pipeline_unavailable` | With a `capture` section: `gst_launch` is not a root-controlled executable (not root-owned, group/world-writable, or under such a directory), its `coreelements` / `video4linux2` plugins or the sandbox helper are not root-controlled, or Landlock is unavailable (`uvc_pipeline.GStreamerLauncher`; fail closed); with a `ring` section also when the OpenH264 encoder child's plugins (`coreelements`, `jpegformat`, `jpeg`, `videoconvertscale`, `openh264`) are missing or not root-controlled (`h264_encoder.EncoderLauncher`, Issue #16) |
| `capture_state_unavailable` | At service start only: the UVC approval state under the runtime root cannot be opened (unsafe ownership, damaged, or another process holds its lock) |
| `ring_state_unavailable` | At service start only, with a `ring` section: the ring ledger under the runtime root cannot be opened (unsafe ownership, damaged, unsupported format, or over its size limit) |
| `check_failed` | Any other internal error; exception text is suppressed |

`--check` can also pass with a warning (Issue #324). The exit status is 0 and
the unchanged success line is printed; one extra stderr line
`media-capture-agent: local deployment validation warning: device_numbers_stale`
follows (`--check --json`: `{"ok": true, "warnings": ["device_numbers_stale"]}`;
without a warning the JSON stays exactly `{"ok": true}`). It means the approved
filesystem (UUID, mount and pinned media directory agree) is mounted under
renumbered device numbers (and possibly a renamed kernel source) that the rule
below accepts. Neither the recorded nor the current numbers or sources are
printed. The installer forwards exactly this fixed line to its stderr and
discards all other `--check` output, as before.

The deployment-local JSON configuration requires every field below. No private
path, device identity, disk reserve, segment limit or clock threshold is a public
default. Unknown keys (including audio) are rejected. Keep the actual config and
all runtime/media data outside the Git checkout and the application install:

| Field | Meaning |
| --- | --- |
| `node_id` | Stable node UUID, independent of source UUIDs |
| `runtime_root` | Existing private directory, dedicated UID, mode 0700 |
| `media_root` | Existing dedicated-UID directory on the approved filesystem; no group/world write |
| `expected_mount` | `mount_point`, `filesystem`, `source`, device `major` and `minor`, `filesystem_root` (mountinfo field 4), and the Owner-approved local `filesystem_uuid` |
| `service_uid` | Dedicated non-root numeric UID |
| `safety_reserve_bytes` | Positive Owner-configured hard reserve |
| `max_segment_bytes` | Positive bound for each opaque video segment |
| `heartbeat_seconds` | Positive finite interval, at most 5 s: the Main closes an ingest session after its idle timeout (30 s by default) without a frame, which must allow three intervals plus a slow tick (Issue #14). With `main_ingest` it must also be at least 1 s, so a node stays within the Main's rate budget of 10 frames per second (PR #406 review) |
| `clock_offset_limit_seconds` | Positive finite acceptable absolute clock offset |
| `clock_uncertainty_limit_seconds` | Positive finite clock-exchange uncertainty bound |
| `clock_step_limit_seconds` | Positive finite wall/monotonic elapsed-time disagreement bound |
| `capture` | Optional (absent or `null`: no camera is opened, reason `capture_unconfigured`). `{"gst_launch": "/usr/bin/gst-launch-1.0", "sources": [{"source_id": "<uuid>", "profile": "1920x1080@30/MJPG"}]}`: the operator-installed, root-owned `gst-launch-1.0` (never PATH-searched) and one to four sources, each with the UUID the Main gave its `remote_agent` source and an explicit MJPEG profile. A source opens a camera only after the Owner approved one for it with `capture_admin approve` (below) (Issue #14) |
| `ring` | Optional (Issue #16; absent or `null`: nothing is recorded to the disk ring). Requires `capture`. `{"segment_seconds": 10, "overhead_bytes": 65536, "ledger_maximum_bytes": 268435456, "clock_holdover_seconds": 900, "sources": [{"source_id": "<uuid>", "target_bitrate": 2000000, "maximum_bitrate": 4000000, "expected_bitrate": 2000000, "gop_frames": 60}]}`: one entry per `capture` source (same UUIDs). OpenH264 aims at `target_bitrate`; `maximum_bitrate` is the hard per-segment bound the ring admits and budgets, and `maximum_bitrate × segment_seconds / 8 + overhead_bytes` must not exceed `max_segment_bytes`; `expected_bitrate` is the planning estimate; `gop_frames` must divide the segment's frame count. After the last good clock exchange with the Main the clock stays trusted for `clock_holdover_seconds` (no wall-clock step beyond `clock_step_limit_seconds`), so the 10 minutes after a lost connection are recorded with trusted times. The ring's mode and value are not here: the Owner sets them with the local ring command, which stores them in the ring ledger. The values above are the 2026-11-26 Owner decision's starting point for 1280x720@30 (`docs/decisions/2026-11-26-agent-ring-h264.md`) |
| `main_ingest` | Optional (absent or `null`: no ingest session, reason `main_ingest_unconfigured`). `{"host", "port"}` of the Main's capture ingest listener (its `capture_ingest` section, not the enrollment endpoint of the trust bundle). `host` is an IP literal (not unspecified, multicast or Tailscale) or a DNS name that resolves only to LAN addresses (Issue #14). An IP literal is recommended: name resolution has no timeout and would delay a tick |

The Owner provisions paths and approves mount identity locally. Runtime never
creates roots, follows path symlinks, repairs an unexpected mount, or substitutes
a root-filesystem directory.

The filesystem UUID and the actual mount are the identity; the recorded
`major`/`minor` only corroborate it, and a reboot can renumber the same disk
(Issue #324, the Agent counterpart of Main's Issue #321). At every admission the
UUID must resolve through `/dev/disk/by-uuid/` to the device the matching mount
inventory entry and the pinned media directory are on. If the recorded numbers
still differ, they are accepted only as a renumbering of the same kind of
hardware device: the major (the driver) is unchanged and only the minor differs,
the device is not the operating-system root filesystem's, the approved
`mount_point` is not `/`, and sysfs shows it rests only on hardware disks.
`/sys/dev/block/<maj>:<min>` is resolved; a partition is judged by its parent
disk, a dm/md device by every device under `slaves/`, recursively (at most 8
levels), and every leaf disk must have the `device` link to its bus device
(SCSI, NVMe, virtio, USB storage). Loop, nbd, ublk, zram and ram disks have none,
so they and any mapping on them are refused, as are a changed major, a missing
or unreadable sysfs entry and a deeper stack (`mount_device_mismatch`).

The mount `source` is corroboration too. The sd driver derives a disk's name and
minor from the same index, so renumbering `8:16` to `8:0` also renames
`/dev/sdb1` to `/dev/sda1`, and mountinfo reports that kernel name even when
fstab uses `UUID=` or `/dev/disk/by-uuid/`. A differing source is accepted only
when the recorded and the current source are both a single kernel block-device
name under `/dev` (`/dev/` plus lowercase letters and digits, such as `sda1` or
`nvme0n1p1`), the current source is a block device node whose `st_rdev` is the
mounted device (which the pinned directory's `st_dev` must also be), and the
recorded numbers are an accepted renumbering as above. Any other source change,
including a rename with unchanged numbers, refuses with `mount_source_mismatch`.

Owner decision (2026-10-23): like Main (#323), the Agent keeps recording when
only the minor changes, as degraded `device_numbers_stale`. The sysfs topology
of a renumbered device is walked again at every admission, not cached: a live
dm table reload or md member replacement can move it onto loop or virtual
backing without changing its own number or the mount ID, and then the next
write refuses with `mount_device_mismatch` (refused, not degraded). The refusal
is not latched: once the topology rests only on hardware again, the next check
admits writes again (still degraded while the numbers are stale). A reload in
the middle of writing one segment is not prevented inside that segment; the
store's next internal check (after `posix_fallocate`, then after the write and
fsync) refuses, and the partial segment is removed. An accepted
renumbering keeps writing but is degraded and value-free: `--check`
prints the `device_numbers_stale` warning, and every heartbeat reports
`storage.state = "degraded"`, `storage.reason = "device_numbers_stale"` and node
reason `storage_device_numbers_stale` (node `degraded`) until the Owner verifies
the device and updates `major`/`minor` (and `source`) in the private configuration. The service
heartbeat line on stdout (journal) carries the same reason. Mount IDs are
read from pinned-directory fdinfo and compared with mountinfo, including stacked
bind mounts; a mount ID change during execution refuses writes. A systemd
`ReadWritePaths` bind at exactly `media_root` is accepted only while the approved
parent mount remains present on the same device as the bind and
source/filesystem plus backing filesystem root match the approved parent and
relative media path. At every admission, the configured UUID must still resolve
through `/dev/disk/by-uuid/` to the mounted block device, and the recorded
numbers are judged by the rule above; unavailable or replaced identity refuses
writes. A
same-device bind of another backing directory fails. This preserves the narrow write allowlist and
`ProtectSystem=strict`; it does not approve arbitrary bind mounts.

`MediaStore` serializes admissions with a directory lock, reserves physical blocks
before writing, rechecks actual free space and fsyncs data/directory. It creates
exclusive UUID-named segments under pinned directory descriptors. No sparse-write
fallback exists when allocation is unsupported. The store can open at hard stop
for inventory/recovery/deletion, but new writes and installer checks refuse it.
Ring retention authorization belongs to #16; the foundation never automatically
deletes evidence. Inventory uses no-follow metadata; recovery verifies bounded
SHA-256 content so full-size partially written allocations are not called healthy.
Filesystem free space already accounts for all existing files. A dedicated
filesystem is preferred: unrelated external writers can consume space between
syscalls, so deployment monitoring and pressure handling remain necessary.

Heartbeat node, per-source, storage and clock status are independent. A camera
unplug leaves an otherwise healthy node online. Every tick obtains a fresh clock
exchange from the authenticated injected outbound session; absent samples remain
unknown, excessive offset/uncertainty or wall-clock jumps degrade the node.
Production currently has no paired session and initiates no network connection.
No network or application credential is accepted in this foundation.

## Versioned installation

Build with `python3 agent/build_artifact.py --output <new-artifact-path>
--version <release-version> --source-commit <full-lowercase-git-commit>`. The
result is an executable zipapp containing only application sources, the Apache
license, and digest-bound version/commit provenance. Record the printed SHA-256
through the trusted release channel;
an unauthenticated hash downloaded beside an artifact is not an authenticity
check. CI executes the artifact outside its development checkout.

After the Owner provisions a dedicated account, approved storage, protected
config, a root-controlled install directory and unit directory, an administrator
first installs `cryptography` for the system interpreter from the OS package
(Owner decision 2026-11-16) and checks it as the service account:

```text
sudo apt install python3-cryptography
sudo -u <service account> python3 -c 'import cryptography'
```

The service starts without it, but certificate renewal over the ingest
session needs it (Issue #109); without it the status line shows
`"renewal": "renewal_dependency_unavailable"` and the node must re-pair once
its certificate expires. The OS package is the distribution's build, not the
hash-pinned wheel of `requirements.lock`. The Agent reads certificate expiry through
`node_tls.certificate_not_after`, so it also works with Ubuntu 24.04's
`python3-cryptography` 41, which lacks the `not_valid_after_utc` attribute of
cryptography 42 and later (2026-11-23: the first production start stopped there). Then the administrator may
explicitly run:

```text
python3 agent/install.py --artifact <verified-artifact> --sha256 <trusted-sha256> \
  --version <release-version> --destination <root-controlled-install-directory> \
  --config <protected-config-file> --unit <unit-directory>/media-capture-agent.service \
  --video-device /dev/video0 --operation install
```

The installer reads only a non-symlink, regular artifact of at most 16 MiB,
through a nonblocking descriptor; FIFOs, devices and concurrent file changes
are rejected before execution.

The device path above is illustrative, never durable UVC identity. Repeat the
option for explicitly allowed video nodes; without a `capture` section the
default device allowlist is empty, and with one the unit allows the video
device class instead (see "Cameras are approved locally" above).
The generated unit uses `DevicePolicy=closed` and never allows `/dev/snd`.
Approved stable identity still must be verified by the capture layer on open and
reconnect. The installer writes a new, root-owned version directory, runs local
validation as the dedicated service UID, and emits a hardened systemd unit. It
never creates users, changes permissions/mounts/firewall, overwrites an existing
unit/version, starts a service or removes prior releases. Review the unit and
explicitly install/enable it with the host's normal administration workflow.
Config/storage paths hidden by `ProtectHome` or unavailable in the unit's mount
namespace require a deployment path change; do not disable sandboxing casually.
Dollar/control characters in unit paths are rejected; percent is escaped.

For an explicit update, repeat the verified artifact, digest, version, config,
unit and device arguments with `--operation update`. The installer stages and
validates the new executable, then atomically moves `current` while retaining the
old target as `previous`; it does not download releases or restart the service.
Inspect the result and explicitly restart it using the Capture Node's local
administrator workflow. If that restart fails, run
`python3 agent/install.py --destination <installation> --operation rollback`
and restart again. Rollback only swaps immutable release pointers. Install,
update and rollback never modify or delete configuration, node credentials,
runtime state, ring ledgers, protected incidents, or media. There is deliberately
no destructive uninstall/data-removal operation in this installer.

The service and executable command line retain `media-capture-agent`. Linux's
kernel `comm` field truncates names to 15 visible bytes; verify the executable
command line and systemd unit rather than claiming a longer kernel field.
Physical process/device/account/mount behavior remains a manual acceptance item.

## Validation

`python3 -m unittest discover -s tests -p 'test_*.py' -v` from `agent/` tests mount
loss/substitution, admission-to-open races, partial recovery, reserve, clock skew,
source/node separation, configuration privacy and artifact execution. CI runs
normal/error core smoke with synthetic capture and transport in an isolated
non-root Docker container. Python audit hooks count and reject all socket creation,
DNS, connect, bind, send and subprocess attempts during both core scenarios. This
verifies the implemented stdlib core; future native libraries/transports need
additional observation and actual hardware/network acceptance. See
`docs/DEPENDENCIES.md` and repository `MANUAL_TEST.md`.
