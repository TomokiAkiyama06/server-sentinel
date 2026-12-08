# LXD host: check, and optional guarded re-pass, of USB cameras not passed to the VM (Issue #301, #405)

For the LXD VM environment (`server/docs/REMOTE_LIVE_VIEW_SETUP.md`, D2) only.
These files are installed **on the LXD host** by the Owner, as root. They are
not part of the ServerSentinel release, ServerSentinel never runs them, and
neither ServerSentinel nor `media-capture-agent` gets root, a capability or
LXD access for them.

Two modes, chosen by `"mode"` in the configuration:

- **`check`** (the default): **it never changes the VM** (Owner decision
  2026-11-16, Issue #405). It reports a camera that *looks* not passed; the
  re-pass is done by hand ("Manual re-pass" below), after verifying.
- **`auto`** (Owner decision 2026-12-07, optional): the same check, and in
  addition one **guarded** re-pass per run, done as the manual procedure does
  it, only when every guard agrees, including an independent check inside the
  guest ("Auto mode" below). Any failure after the remove has started sets a
  **latch**: nothing is acted on again until the Owner clears it by hand
  ("Clearing the latch").

History: the first version (PR #399) removed and added the LXD `usb` device
by itself, judged from host facts alone. On the real host on 2026-11-08 it
judged both healthy cameras not passed, removed them, and QEMU then refused
every add (`/dev/fdset`) until the VM was stopped; a udev rule started it
again on the VM start's own USB resets, so the cameras were out of the VM
twice. The auto mode keeps the lessons: a guest-side guard independent of
the host signal, two consecutive sightings, one camera per run, no retry of
an add that reached QEMU, a latch, a rate cap, and the timer as the only trigger (no
udev rule).

## What it checks

LXD 5.21 does not pass a camera that the host re-enumerated (`USB disconnect`
and reconnect, even within a second and without anyone touching it) back to
the running VM. QEMU keeps the old, deleted `/dev/bus/usb` node open and the
guest either keeps a device that delivers nothing (observed 2026-10-19) or
loses the camera entirely (observed on every drop on 2026-12-07 and
2026-12-08: the guest's `lsusb` listed only its root hubs and no
`/dev/video*` was left); either way the source stays `offline`.

`usb_repass.py` (Python standard library only) checks, for each LXD `usb`
device named in its configuration:

| Check | Line |
| --- | --- |
| the instance has a device of that name | otherwise `usb_repass_not_configured` (asks for attention) |
| the device has `vendorid`, `productid` and `serial`, and no `busnum` / `devnum` | otherwise `usb_repass_unidentified`: not judged (identical non-serial cameras are never matched) |
| no other configured device names the same camera | otherwise both `usb_repass_ambiguous` |
| exactly one host USB device has those three values, unchanged across two samples 2 s apart after a 5 s settle | none: `usb_repass_absent`; more than one: `usb_repass_ambiguous`; changed: `usb_repass_unsettled` |
| the VM's QEMU process holds that device's current node open (`/proc/<qemu pid>/fd`, deleted nodes excluded) | `usb_repass_held`: the normal state |
| otherwise | `usb_repass_looks_unpassed` (asks for attention) |

When one first sample already finds every configured camera held, the
settle and the second sample are skipped. Otherwise the judgement ends with
`usb_repass_qemu_usb_fds live=<n> deleted=<m>`: how many `/dev/bus/usb` fds
QEMU holds on live and on deleted nodes (counts only, for the manual
verification).

**The judgement can be wrong.** On 2026-11-08 it reported both cameras
`needs_repass` (the old word) while they were passed; after the VM restart
QEMU held four live USB nodes for two cameras, and why (one fd per
interface, or a second open through LXD's `/dev/fdset`) is not known (Issue
#405). Treat `usb_repass_looks_unpassed` as "verify by hand", never as a
reason to remove a device.

The judgement decides from host facts only (LXD's instance configuration
and state over its unix socket, sysfs, `/proc/<qemu pid>/fd`), never from
`/dev/videoN`. Only the auto mode asks the guest, and only as a guard that
can stop a re-pass, never start one. It judges nothing while the VM is not
running or its QEMU process is younger than 300 s (the VM start's own USB
resets re-enumerate on the host for a while; Issue #405 saw them after
120 s).

In `check` mode (and with `--check` in any mode) it is read-only: the LXD
client sends only `GET /1.0/instances/<vm>` and
`GET /1.0/instances/<vm>/state`, and nothing is written anywhere (the state
directory is only read). The unit has `ProtectSystem=strict`, a state
directory as its only writable path (written in `auto` mode only),
`PrivateNetwork=yes` and `RestrictAddressFamilies=AF_UNIX`.

Leftover pending records: the old version wrote a device's configuration to
`/var/lib/server-sentinel-usb-repass/state.json` before each remove. The
check reads that file (never writes it) and prints, for each record,
`usb_repass_pending_record device=<label>` first (also while LXD does not
answer), then one of:

- `usb_repass_pending_device_missing`: the instance has no device of that
  name; the record may be its only configuration. Asks for attention; restore
  it by hand ("Leftover pending records" below).
- `usb_repass_pending_device_present`: the device is there exactly as
  recorded; the record is stale.
- `usb_repass_pending_device_differs`: a device of that name is there with
  another configuration (an Owner edit); check it by hand.

A state file that cannot be read prints `usb_repass_state_unreadable`, asks
for attention and is kept as it is.

## Auto mode (optional; Owner decision 2026-12-07)

With `"mode": "auto"`, a timer run (not `--check`) re-passes **at most one
camera** when **every** guard below agrees. If one does not, nothing is
changed and the run says why (`usb_repass_auto_waiting` or
`usb_repass_auto_skipped reason=<word>`); the camera still prints
`usb_repass_looks_unpassed` and the unit fails as in check mode.

| Guard | When it does not hold |
| --- | --- |
| no latch file (`latch.json`) in the state directory | `usb_repass_latched`: nothing acted on |
| the camera is `looks_unpassed` (the check above: exactly one host node with its `vendorid` + `productid` + `serial`, unchanged across two samples, not held live by QEMU, QEMU older than 300 s) | not a candidate |
| it was `looks_unpassed` in the **previous run too**, 60 s to 7.5 min earlier on the monotonic clock (1.5 timer intervals; a stepped wall clock does not count), with the same QEMU process (pid **and** start time, so a new QEMU after a host reboot never counts) and the same host node (remembered in `auto.json`); a timer run in between that recorded no sighting (check mode, a latched run, a run blocked by pending records or a busy lock, a host reboot) leaves a gap too long to count, and a run that judged differently replaces the sighting, so the count starts again. A manual `--check` run records nothing and does not break the count | `usb_repass_auto_waiting` |
| no leftover pending record of the 2026-11-08 version, and its `state.json` readable ("Leftover pending records" below) | `reason=pending_records`: nothing acted on |
| QEMU holds at least one fd on a **deleted** `/dev/bus/usb` node (the signature of the re-enumeration this repairs). This counts the whole QEMU process, not this camera: a deleted node cannot be mapped back to a camera, so another camera's leftover fd also satisfies it, and the guest check is what decides | `reason=no_deleted_fd` |
| **guest check** (independent of the host signal): the guest's USB sysfs (`/sys/bus/usb/devices`) is read through LXD's file API (GET requests only, answered by the LXD agent in the VM; nothing runs in the guest for it and nothing is written on the host); every read must succeed within 30 s, the listing fit in 64 KiB and each attribute in 256 bytes (as the host reads them; the answers are held in memory under the unit's `MemoryMax`), the listing must hold at least one device, no device (an interface such as `1-1:1.0` is not one) may have an unreadable vendor or product (for example while the guest re-enumerates it), and **no** device may have the camera's vendor, product and serial | `reason=guest_unreadable` / `reason=guest_has_camera` |
| right after the guest check, the host node and QEMU's fds are unchanged | `reason=host_changed` |
| the guest's listing is comparable: every camera the host judges `held` is in it with the same vendor, product and serial, and no guest device of a candidate's vendor and product has a serial that matches no configured camera (an empty or unreadable serial; this also covers the case with no camera held, as on 2026-11-08). Otherwise a camera missing from it proves nothing | `reason=guest_inconsistent`: nothing acted on |
| rate cap, only for the one camera every guard above let through (a capped camera the guest still lists does not latch): no re-pass of this camera in the last hour, fewer than 6 re-passes (all cameras) in the last 24 h; a remove refused before anything was sent (a `412`) does not count; one that repeats costs a GET and a refused PUT per attempt and writes no new backup (an identical backup is not written again) | **latch** `reason=rate_cap` |

The guest check is the protection against the 2026-11-08 incident: there the
host signal was wrong while the guest had both cameras, so the guest guard
would have stopped it. A guest that still lists a camera that delivers
nothing (seen once, 2026-10-19) is therefore also left to the manual
procedure. The guest's answer is read strictly on purpose: a device that cannot be
read could be the camera itself, so skipping it would let the guard pass;
any such device makes the check `guest_unreadable`. On the real VM
(2026-12-08, read-only file API reads, 0.24 s) the guest listed both C960
with exactly the vendor, product and serial the host reads. On 2026-12-07
and 2026-12-08 the guest had lost the camera on every drop, so the guard
would have let the re-pass through. The guest check needs the LXD agent in
the VM (as `lxc exec` and `lxc file` do). An earlier version of this pull
request ran a shell script through LXD exec with `record-output`; it was
replaced because that exec cannot be cancelled in LXD 5.21 and its output
file is written on the host, so a guest that never ends could fill the
host's disk (PR #442 review). The file API reads each answer into memory
(at most 1 MiB) and writes nothing.

The re-pass, in this order (each step durable before the next):

1. the instance's device list (`GET /1.0/instances/<vm>`, the same as
   `lxc config device show <vm>`) is saved to
   `devices-<UTC time>-<camN>.json` in the state directory (0600; holds
   serials, keep it out of GitHub);
2. the latch is written with `reason=in_progress` (a run that dies from here
   on leaves it);
3. the time is added to the rate cap's history (`auto.json`);
4. remove: `PUT /1.0/instances/<vm>` without the device, with the ETag of a
   fresh GET and only while the device is still exactly as judged (what
   `lxc config device remove` sends); `usb_repass_auto_removing`;
5. add: the same with the device added back with **every key it had**
   (e.g. `required=false` too); `usb_repass_auto_adding`. An add that
   reached LXD and failed is **never retried**; only an add LXD never got (a
   `412`, or its fresh GET failed) is sent once more with a fresh GET;
6. verify within 60 s: exactly one host node, QEMU holds it live, and the
   guest check lists the camera (at most 5 guest checks, at least 12 s
   apart, so a guest that enumerates the camera late is still seen); then the latch is removed and
   `usb_repass_repassed device=<camN>` is printed, and the run does not fail
   for that camera.

A remove refused before anything changed (the device changed, no ETag, or
LXD answered `412` because the ETag no longer matched) removes the run's own
`in_progress` latch again and changes nothing (`reason=remove_not_sent`).
Any other `4xx` refusal without an operation (LXD refuses the body itself,
and will again) latches `remove_refused`: nothing changed, the device is
still there.
An LXD operation longer than one wait (LXD 5.21 answers an expired wait
with an error body after its `200`) is read again and waited for up to its
limit; a failed read during the verification counts as `verify_failed`.
Every latch also forgets the previous sightings, so after the Owner clears it
two new consecutive sightings are needed. Any other failure from step 4 on leaves the
latch with a reason: `remove_failed` (the remove's outcome is not known),
`add_not_sent` (LXD refused the add before it reached QEMU: a `4xx`, or a
`412` / failed GET twice; the device is **missing** from the instance),
`add_present` (the device was back in the instance before the add, someone
added it in between; it is **not** missing: verify it as in "Manual
re-pass" step 3),
`add_failed` (as on 2026-11-08: the device is very likely **missing** from
the instance), `verify_failed`, or `in_progress` (the run died or timed
out). A latched run prints `usb_repass_auto_latch reason=<word>` once, then
on every run `usb_repass_latched see=infra/lxd/README.md#clearing-the-latch`
and `usb_repass_attention`, and exits 1. The latch is shown in check mode and
under `--check` too.

State directory `/var/lib/server-sentinel-usb-repass` (the unit's
`StateDirectory`, root, 0700): `auto.json` (previous sightings: label, QEMU
pid, host node, time; re-pass times), `latch.json`, `devices-*.json`, `lock`
(one run at a time; a second prints `usb_repass_busy`). An `auto.json` that
cannot be read is kept as it is and nothing is acted on
(`usb_repass_auto_state_unreadable`). A clock stepped back counts against the
rate cap (a re-pass time up to a day in the future counts as recent; one
further ahead, written while the clock was far off, is dropped). The backups are
not pruned; move old ones to `/root` by hand when the Owner decides.

Manual runs: use `--check`. A run without it in auto mode counts as a timer
run (two such runs less than 60 s apart do not count as consecutive).

## Clearing the latch

Only the Owner clears the latch, after the cameras are verified; never in a
loop and never by a script.

1. Read why (root-only; the device label and a fixed reason):
   ```sh
   sudo cat /var/lib/server-sentinel-usb-repass/latch.json
   sudo journalctl -u server-sentinel-usb-repass.service -n 50
   sudo lxc config device show <vm>
   ```
2. Restore the cameras by hand. For `add_failed`, `add_not_sent`, `remove_failed` or
   `in_progress`, compare `lxc config device show <vm>` with the newest
   `devices-*.json`:
   ```sh
   sudo ls -l /var/lib/server-sentinel-usb-repass/
   sudo python3 -I -c 'import json,sys; print(json.dumps(json.load(open(sys.argv[1]))["devices"], indent=1))' \
     /var/lib/server-sentinel-usb-repass/devices-<time>-<camN>.json
   ```
   If the device is missing, add it as saved, with every key except `type`
   ("Manual re-pass" step 2, only the `add` line); if that `add` fails with
   `/dev/fdset`, follow "Manual re-pass" step 4 (stop the VM, add, start;
   needs the Owner's approval). For `remove_refused` the device is still
   there and nothing changed: read the refusal in the LXD log
   (`sudo snap logs lxd -n 50`) before clearing. For `verify_failed` and `rate_cap`, verify the
   camera as in "Manual re-pass" step 1 / step 3 and find out why it keeps
   re-enumerating (cable, hub, power) before re-enabling.
3. Check that the cameras are back (`--check` prints `usb_repass_held` for
   each, the sources are `online`), then move the latch away (not delete it,
   so the record stays):
   ```sh
   sudo mv /var/lib/server-sentinel-usb-repass/latch.json /root/usb-repass-latch-$(date +%Y%m%dT%H%M%S).json
   ```
   To stop the automatic re-pass instead, set `"mode": "check"` first.

## How the Owner is told

- **The notification is ServerSentinel's own `camera_offline`** (inside the
  VM, Slack, `camera_offline_notification.after_seconds`, default 5 minutes;
  or the Owner's dashboard notice without Slack;
  `REMOTE_LIVE_VIEW_SETUP.md`). A camera that is really not passed delivers no
  frames, so its source goes `offline` and that notice is sent. It does not
  say why.
- **The host check is the diagnosis**, on the LXD host only. A run that asks
  for attention prints `usb_repass_attention see=infra/lxd/README.md#manual-re-pass`
  and exits 1, so the unit shows in `systemctl --failed` until a later run
  finds nothing (the timer runs it every 5 minutes):
  ```sh
  systemctl --failed
  sudo journalctl -u server-sentinel-usb-repass.service -n 20
  ```
- **Auto mode**: a verified re-pass ends the run without failing
  (`usb_repass_repassed`); the source returns to `online` and the
  `camera_offline` notice (if it was sent) is followed by ServerSentinel's
  own recovery. A latch keeps the unit in `systemctl --failed` on every run
  until the Owner clears it ("Clearing the latch"); the camera stays out of
  the VM meanwhile, so the `camera_offline` notice is the Owner's signal.
- The host sends nothing itself: no network, no Slack webhook or other
  secret on the host. A suspicion that ServerSentinel does not share (the
  source stays `online`) is therefore visible on the host only; it is most
  likely the wrong judgement above.

Journal lines are fixed words plus the configured device label and counts;
no serial, vendor/product id, bus or device number is printed.

## Manual re-pass

Only for cameras passed by `vendorid` + `productid` + `serial`
(`REMOTE_LIVE_VIEW_SETUP.md` Step 2). Changing an LXD device on the
production host needs the Owner. One camera at a time; keep serials and
bus/device numbers in the private record, not in GitHub. `<vm>` is the VM
(`ss-main`), `<camN>` the LXD device.

1. **Verify before anything is removed.** All five must agree; if one does
   not, do not remove the device (record what was seen in Issue #405).
   Step 1.4 reads the same signal the check uses (`/proc/<qemu pid>/fd`),
   which reported healthy cameras on 2026-11-08, so it cannot confirm the
   check by itself; the independent guard is step 1.1 (ServerSentinel itself
   sees the source `offline`), with step 1.5 from the guest:
   1. [Web] the source of that camera is `offline` (or a `camera_offline`
      notice arrived).
   2. [host] the instance has the device with the three values:
      ```sh
      sudo lxc config device show <vm>
      ```
   3. [host] exactly one host node has that `vendorid`, `productid` and
      `serial`, as the check matches them (prints one line, e.g.
      `/dev/bus/usb/001/019`; none or more than one: stop):
      ```sh
      for d in /sys/bus/usb/devices/*; do \
        [ "$(cat "$d/idVendor" 2>/dev/null)" = '<vvvv>' ] && \
        [ "$(cat "$d/idProduct" 2>/dev/null)" = '<pppp>' ] && \
        [ "$(cat "$d/serial" 2>/dev/null)" = '<serial N>' ] && \
        printf '/dev/bus/usb/%03d/%03d\n' "$(cat "$d/busnum")" "$(cat "$d/devnum")"; done
      ```
      (`<vvvv>` / `<pppp>` in lower case, as sysfs prints them.)
   4. [host] QEMU does **not** hold that node (only `(deleted)` entries, or
      other numbers):
      ```sh
      pid=$(sudo lxc info <vm> | awk '/^PID:/ {print $2}')
      sudo ls -l /proc/"$pid"/fd | grep /dev/bus/usb
      ```
      The node of step 3 listed without `(deleted)` means the camera **is**
      passed: stop here.
   5. [guest] the guest lacks the camera, or lists it while the source is
      `offline`:
      ```sh
      sudo lxc exec <vm> -- v4l2-ctl --list-devices
      sudo lxc exec <vm> -- ls -l /dev/v4l/by-id/
      ```
2. **Save the configuration**, then remove and add again **in one command**,
   with every key `lxc config device show` printed for that device except
   `type` (for example `required=false` too):
   ```sh
   sudo lxc config device show <vm> | sudo tee /root/<vm>-devices-$(date +%Y%m%dT%H%M%S).yaml >/dev/null
   sudo lxc config device remove <vm> <camN> && \
     sudo lxc config device add <vm> <camN> usb vendorid=<vvvv> productid=<pppp> serial=<serial N>
   ```
3. **Verify** within about a minute: step 1.4 lists the new node without
   `(deleted)`, step 1.5 lists the camera, the source is `online` again (no VM
   or service restart needed; ServerSentinel rebinds the serial-identified
   camera), and `--check` (below) prints `usb_repass_held` for it. Only then
   re-pass another camera.
4. **If the `add` fails** (e.g. `Failed to add device: GenericError: failed to
   open host usb device /dev/fdset/N`), do not run it in a loop and do not
   re-pass any other camera: in that state QEMU refuses every hot-plug until
   the VM restarts (Issue #405). With the Owner's approval (every camera
   stops recording during the restart), add the device while the VM is
   stopped:
   ```sh
   sudo lxc stop <vm>
   sudo lxc config device add <vm> <camN> usb vendorid=<vvvv> productid=<pppp> serial=<serial N>
   sudo lxc config device show <vm>    # every camera device is there, as in the saved copy
   sudo lxc start <vm>
   ```
   Then follow "After a host or VM reboot" in `REMOTE_LIVE_VIEW_SETUP.md`
   (the passed disk may be numbered differently) and verify every camera as
   in step 3.
5. If the source does not return to `online`, or shows
   `manual_intervention_required`, the reconnect was not unambiguous and
   needs the Owner's re-approval (`DEPLOYMENT.md`). Never pass a camera by
   vendor/product only or by bus/device number to get it back.

## Leftover pending records (2026-11-08)

Restoring a record is a manual `lxc config device add`, not a flag of the
tool (the auto mode never restores these records either): the add is the
very operation that failed on 2026-11-08 and needs the judgement of step 4
above when it fails again, and only the records of that one incident exist.

1. `--check` (below). For each `usb_repass_pending_device_missing device=<camN>`:
   read the record (root-only; it holds the serial, keep it out of GitHub):
   ```sh
   sudo python3 -I -c 'import json; print(json.dumps(json.load(open("/var/lib/server-sentinel-usb-repass/state.json"))["pending"], indent=1))'
   ```
   and add it as recorded, with every key except `type`, as in "Manual
   re-pass" step 2 (only the `add` line) and step 4 if it fails.
2. For `usb_repass_pending_device_differs`, compare the record with
   `sudo lxc config device show <vm>` and keep whichever is right by hand.
3. (Done on the production host on 2026-11-17.) When `--check` prints no
   `usb_repass_pending_device_missing` any more, and before any auto mode is
   enabled, move the whole directory away (not delete it: a `state.json.tmp` left by
   a save that died midway may hold a newer record), so it is no longer
   reported:
   ```sh
   sudo mv /var/lib/server-sentinel-usb-repass /root/usb-repass-state-20261108
   sudo ls -l /root/usb-repass-state-20261108   # state.json, lock, maybe state.json.tmp
   ```
   Keep it until the Owner decides it is no longer needed.

## Install or update (Owner, on the LXD host, as root; not executed)

On the production host the read-only version (PR #423) is installed and its
timer enabled since 2026-11-17; the udev rule of PR #399 was removed then.
An update keeps the configuration as it is: without `"mode"` it stays in
check mode, so installing this version changes nothing on the VM. From a
checkout of this repository, step by step with the Owner's confirmation:

```sh
# 1. no udev rule may start it (only the timer); prints nothing
ls /etc/udev/rules.d/ | grep usb-repass
# 2. the script and the units (same paths as before)
sudo install -d -m 0755 /usr/local/lib/server-sentinel-usb-repass
sudo install -m 0644 infra/lxd/usb_repass.py /usr/local/lib/server-sentinel-usb-repass/usb_repass.py
sudo install -m 0644 infra/lxd/server-sentinel-usb-repass.service infra/lxd/server-sentinel-usb-repass.timer /etc/systemd/system/
sudo systemctl daemon-reload
# 3. the configuration, only on a new host: the VM and the LXD usb device
#    names of the cameras, no serials; check mode
sudo install -m 0600 /dev/null /etc/server-sentinel-usb-repass.json
sudoedit /etc/server-sentinel-usb-repass.json   # {"instance": "<vm>", "devices": ["cam1", "cam2"], "mode": "check"}
```

Check (changes nothing in any mode; prints one line per device). It exits 0
whatever it judged, including `usb_repass_attention`; it exits 1 only when it
cannot judge at all (a fixed word such as `usb_repass_config_unsafe`,
`usb_repass_lxd_unreachable` or `usb_repass_qemu_unreadable`):

```sh
sudo /usr/bin/python3 -I -S /usr/local/lib/server-sentinel-usb-repass/usb_repass.py \
  --config /etc/server-sentinel-usb-repass.json --check
```

`usb_repass_held` for every device is the normal state. Handle any pending
record first ("Leftover pending records"). A `usb_repass_looks_unpassed` is
verified by hand ("Manual re-pass" step 1) before anything is changed. Then
enable the timer (already enabled on the production host) and run it once:

```sh
sudo systemctl enable --now server-sentinel-usb-repass.timer && \
  sudo systemctl start server-sentinel-usb-repass.service; \
  sudo journalctl -u server-sentinel-usb-repass.service -n 20
sudo ls -ld /var/lib/server-sentinel-usb-repass   # created by systemd, drwx------ root, empty in check mode
```

(`systemctl start` returns non-zero when the run asks for attention; that is
the signal, not an install failure.)

Triggers: `server-sentinel-usb-repass.timer` only, 10 minutes after boot and
every 5 minutes after each start. There is no udev rule: the check does not
need to react to a USB add within seconds (the `camera_offline` notice comes
after 5 minutes anyway), the auto mode needs two consecutive timer runs
anyway, and the old rule started runs on the VM start's own USB resets
(Issue #405, 19:56). A run that starts within 180 s of the host's boot (a
manual one) waits up to 60 s for LXD and ends without failing
(`usb_repass_lxd_not_ready`) if it still does not answer; a later run fails
on `usb_repass_lxd_unreachable`.

The configuration must be a regular file owned by root and writable by
nobody else (`usb_repass_config_unsafe` otherwise). Keys: `instance`,
`devices` (1 to 4 LXD device names), optional `mode` (`check`, the default,
or `auto`) and optional `socket` (the LXD unix socket, default
`/var/snap/lxd/common/lxd/unix.socket`).

## Switching to auto mode (Owner's confirmation required)

Roll out in check mode first and switch only after the Owner confirms:

1. Run the updated version in check mode for a while (at least one real
   loss of a camera, if one happens, and a VM restart): every timer run with
   the cameras passed prints `usb_repass_held`, and each real loss shows
   `usb_repass_looks_unpassed` (as on 2026-11-17, 11-19, 11-23, 11-26).
2. With the cameras passed, confirm the guest check can work: the LXD agent
   answers in the VM and the guest lists both cameras' serials as the host
   does (compare by eye; keep the serials out of GitHub):
   ```sh
   sudo lxc exec <vm> -- sh -c 'for d in /sys/bus/usb/devices/*; do [ -r "$d/serial" ] && echo "$(cat "$d/idVendor") $(cat "$d/idProduct") $(cat "$d/serial")"; done'
   for d in /sys/bus/usb/devices/*; do [ -r "$d/serial" ] && echo "$(cat "$d/idVendor") $(cat "$d/idProduct") $(cat "$d/serial")"; done
   ```
   If the guest does not list a passed camera with the same three values,
   do not switch: the guest guard would never let the re-pass act (safe,
   but useless), or the values differ in a way the guard does not expect.
3. With the Owner's confirmation, set `"mode": "auto"` (`sudoedit
   /etc/server-sentinel-usb-repass.json`); the next timer run uses it. No
   restart is needed. Check the journal of the next runs: `usb_repass_held`
   as before, nothing else.
4. Back to check mode at any time: set `"mode": "check"` (or remove the
   key). The state directory is then only read; a latch stays shown until it
   is cleared.

## Remove

```sh
sudo systemctl disable --now server-sentinel-usb-repass.timer
sudo rm /etc/systemd/system/server-sentinel-usb-repass.service \
  /etc/systemd/system/server-sentinel-usb-repass.timer
sudo systemctl daemon-reload
sudo rm -r /usr/local/lib/server-sentinel-usb-repass /etc/server-sentinel-usb-repass.json
```

Check mode never changed the instance. A
`/var/lib/server-sentinel-usb-repass` (auto mode's backups and latch, or a
`state.json` of the old version) is moved to `/root`, not deleted, as in
"Leftover pending records"; the backups hold serials.

Tests: `tests/unit/test_lxd_usb_repass.py` (synthetic sysfs, `/proc` and LXD,
a local unix-socket HTTP server for the REST client; no host is touched).
