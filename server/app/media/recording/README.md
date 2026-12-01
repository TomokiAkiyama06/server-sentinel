# Durable compressed recording — Issue #18

`RecordingStore` persists trusted, independently decodable video segments and
SQLite manifests. It introduces no human HTTP route, recording download/export,
codec implementation, network client, automatic retention or decoded-frame
history. The application must leave this worker unavailable until the storage
policy, audited codec validator/muxer and authorization prerequisites are wired.

## Integration contract

- Supply a caller-owned SQLite connection, with no open transaction and at least
  `synchronous=FULL` plus a durable journal mode (in-memory/off are rejected).
  The application migration aggregator assigns `recording_migration(4)` after
  the existing v1–v3 history without forking or renumbering it. The runtime
  recording worker and its lifecycle integration remain unavailable.
- Supply an already existing, private (`0700`), service-owned media directory
  outside a checkout and its deployment-approved `RootIdentity(device, inode)`.
  The constructor never creates that directory. It verifies every path component
  without symlinks and holds a directory descriptor and exclusive writer lock.
  Every filesystem operation rechecks that the visible path still names the
  approved directory. Unmount/substitution blocks writes; no fallback is created.
- Supply `StoragePolicy.admit(media_bytes, critical=...)`, `admit_control()` and
  `release()`. Admission
  is a reservation held through publication, fsync and spool cleanup. It must
  coordinate concurrent filesystem users, include SQLite/journal/container
  overhead and existing interrupted artifacts, enforce the configured hard
  reserve and reject ordinary/manual work during `STORAGE_PRESSURE`. Critical
  evidence receives only the allowance supplied by that policy and never bypasses
  `STORAGE_HARD_STOP`. This module invents no numeric reserve or retention rule.
  The control reservation is mandatory for every SQLite mutation and for cleanup
  through directory fsync, including constructor recovery before the inventory is
  bound. It must validate the expected filesystem and overhead without invoking
  retention recursively. Existing media/control reservations are reused inside
  nested transactions. Configured overhead must cover the largest operation at
  the configured spool/active/link row limits and actual database/index size,
  including journal/WAL/page and directory metadata growth; it is not merely a
  per-file header estimate. This must be validated before enabling the deployment.
- Supply a `SegmentValidator`. This is a mandatory trusted codec boundary, not
  a boolean supplied by a network peer. The adapter validates video-only content,
  allowed formats/configuration, bounded decode dimensions and independent
  decodability before storage. No production validator is shipped here. Tests
  use generated deflate bytes only and do **not** claim playable video.
  `fmp4_h264.py` (Issue #313, D13) provides the structural half for H.264
  fragmented MP4. `StructuralH264Fmp4` accepts exactly the layout of the
  project's own writer (`agent/media_capture_agent/fmp4.py`): one video
  track with the writer's track ID, no audio or metadata, one empty
  self-contained data reference, an empty sample table, samples that fill
  `mdat`, an IDR first, an SPS within the profile allowlist whose displayed
  and coded (macroblock-rounded) size are within the bound and match the track, and a duration within one frame of the
  segment's interval. Any deviation gets a fixed `RecordingError` code.
  `ValidatedH264Segments` adds the full-frame decoder.
  `h264_decoder.OpenH264FrameDecoder` decodes every picture in a child started
  for that segment only: an operator-installed `gst-launch-1.0` with exactly
  four root-controlled plugins (coreelements, videoparsersbad, openh264,
  videoconvertscale) and no registry. It runs under `h264_sandbox`, which
  allows reading only the read-only system paths, denies TCP, and sets memory,
  core and file-size limits and a parent-death signal. The child has a time
  limit, and its whole process group is killed afterwards. Each decoded
  picture leaves as a 16x16 thumbnail, so a segment passes only when the child
  exits 0 with exactly `sample_count` x 384 bytes. Without Landlock or the
  packages, the decoder cannot be constructed. Main keeps
  `RefuseUnvalidatedSegments` until the decoder is wired into the deployment;
  that needs the packages on the production VM.
- Call all methods on one owning worker thread; a competing store/process is
  rejected before recovery can alter the first worker's active recordings.
  Upstream must use its bounded media queue and surface every rejected append as
  degraded recording health. A required periodic `advance(now_ms)` closes record
  deadlines even when the source stops producing frames.

Issue #17 emits compressed packets with a source UUID, stream-generation UUID,
sequence, PTS/DTS and rational time base. An audited muxer implementing its
`PacketAdapter` must turn those packets into `Segment` objects, preserving source
and generation identity. It must convert timestamps through the upstream clock
mapping to UTC milliseconds, supply video-only codec/container identifiers and
start new independently decodable segments after a reset/discontinuity. Raw packet
concatenation or treating synthetic test bytes as a playable container does not
satisfy this contract. Registry/node authentication occurs before this adapter.

## Evidence and limits

Each media file has a generated UUID name, byte length and SHA-256 in SQLite.
Source/node UUIDs, stream generation/sequence and codec/container metadata remain
attached to each segment. No source role becomes a filename or schema column.
An event UUID links separate recordings for one through four sources; node health
does not substitute for source coverage.

The compressed pre-roll spool is bounded independently by duration, total bytes
and segment count. Each append is bounded in bytes and duration; active recording
count and segment count per recording are also admission limits. Callers supply
those operational budgets. A spool eviction unlinks only unreferenced files;
segments already linked to evidence survive. The last admitted stream cursor is
persistent even when the entire spool is evicted, so old packets cannot be
accepted as new evidence. `release_source()` releases a disabled source's spool
and active-source slot while preserving all recording links.

Event defaults are 30 seconds pre / 120 seconds post. The combined requested event
window and manual duration are capped at 20 minutes. Whole compressed segments
may overlap window boundaries; the manifest provides explicit clipped playback
intervals. A future playback adapter must obey those intervals, rather than
claiming that this storage layer performed frame-accurate trimming. Short buffers,
missing timestamps, generation/sequence discontinuities and missing/corrupt files
are reported. Future coverage for an active recording is `pending`; after its
deadline it becomes a gap. `complete` means the requested storage coverage and
byte integrity passed, not that a browser successfully decoded the media.

## Retention service boundary

Issue #21 uses these domain methods synchronously on the same owning worker:

- `usage_bytes(starred_only=False, critical_only=False)` counts unique journaled
  bytes, including pending publications conservatively; filters intersect.
  Critical pending reservations carry a durable marker, so restarting or sequential
  writes cannot reset the storage service's accounting of emergency usage.
  Metadata, unknown files and other filesystem use still require `statvfs` and
  the common admission policy's separate overhead accounting.
- `retention_candidates(before_ms=None, limit=...)` returns eligible unstarred,
  inactive recordings in `ended_ms` / ID order, optionally restricted to an expiry
  cutoff. `list_recordings(limit=..., offset=...)` returns local metadata summaries.
  Both pages are bounded to 1–1000 records.
- `set_starred(recording_id, bool)` and
  `delete_recording(recording_id, owner_requested=False)` are internal domain
  methods. Their calling service must first enforce Owner authorization for
  manual changes. The flag is not an authentication credential. Automatic deletion
  always refuses starred recordings; every deletion refuses an active recording.
  Deletion returns actual unique media bytes reclaimed, preserves other recordings
  and spool references, and journals `deleting` until filesystem cleanup succeeds.

There is no automatic retention loop or public mutation route in this module.
The storage service owns expiry/pressure order, configured thresholds, audit
events and authorization. The one-worker boundary prevents an Owner star operation
from racing a retention decision. On cleanup failure the writer blocks further
mutation; startup retries the identified cleanup before discarding its journal.

## Crash and integrity behavior

A pending SQLite journal row is committed before creating a media file. The
writer uses an exclusive generated `.part` file, fsyncs its contents, publishes a
generated `.seg` name without overwriting an existing file, fsyncs the directory,
then atomically marks the segment ready and links it to active recordings.
Failures and cancellation poison that writer until reopening; the reservation is
always released. Read-only byte accounting remains available after a publication
failure while the approved filesystem is still accessible.

Startup removes only pending artifacts identified by this journal. Arbitrary
untracked files are never deleted. Failed cleanup blocks startup and leaves the
pending row for accounting/retry. Active recordings become `interrupted`; ready
segments survive and missing requested coverage remains visible. There is no
silent resumption of an old recording after restart. Manifests re-open bounded
regular files without following symlinks, reject extra hard links, compare hashes
  and persist observed integrity degradation. They return metadata only, never
filesystem paths or file contents.

When hard-stop admission rejects an integrity metadata update, manifest reads
still report freshly verified bytes/gaps without writing SQLite and explicitly
return `integrity_persisted=false`. This does not turn a denied write into success;
the storage service retains its hard-stop state.

The owning service must treat the metadata database and media directory as one
deployment binding, use durable SQLite settings and supply its private database
location through the backend configuration. Sharing one media directory between
databases, replacing the database, migrations or manual file edits while a writer
is live are unsupported. The main application aggregator is integrated; the
worker lifecycle integration remains pending the upstream issue merges.

## Verification

`python -m unittest tests.test_recording -v` covers generated compressed bytes,
multi-source manifests, time/byte/row limits, early stop, explicit critical
admission, mount substitution, symlink/hardlink attacks, independent writer/thread
rejection, reserve denial, short writes, crash recovery, failed cleanup,
corruption, missing segments and restart interruption. These are storage contract
tests on a temporary filesystem. Real codec playback, hardware performance and
phone/browser recording playback remain the separate acceptance work in
`MANUAL_TEST.md` K/R and Issues #19/#28.
