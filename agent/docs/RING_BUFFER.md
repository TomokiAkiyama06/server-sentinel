# Agent disk ring core (Issue #16)

`media_capture_agent.ring.DiskRing` stores immutable compressed segment bytes on
the Agent's approved media filesystem and a private SQLite ledger under the
configured runtime root. It supports one to four source UUIDs, duration/capacity
limits, shared incident references, autonomous loss transitions, critical
preserve requests and 60-day media expiry. No third-party runtime dependency,
decoded-frame history, HTTP route or credential type is introduced.

This is an independently testable core. The production CLI remains unpaired and
capture-unconfigured. Real segmenter/camera integration, authenticated transport
callbacks, Owner authorization and dashboard rendering remain the acceptance
dependencies in #11/#13/#15/#17 and #8/#10. Issue #16 stays open until those and
the physical Capture Node/Main/UVC tests pass. Calling this core directly from
the synthetic harness is not a claim that production capture is operational.

## Segment format (Issue #16 PR A)

The Owner decided on 2026-11-26 (`docs/decisions/2026-11-26-agent-ring-h264.md`)
that the ring stores H.264 encoded by OpenH264. Three standard-library modules
prepare the bytes that `append` receives; none of them is wired into the service
yet (PR C):

- `frame_pacer.FramePacer` maps camera frames onto a fixed slot grid. Each slot
  gets the newest frame captured at or before it: a late frame repeats the
  previous one and surplus frames are dropped, both counted. A slot whose newest
  frame is older than the hold limit is a gap, and consecutive gap slots are one
  range. A segment therefore always has exactly `fps × duration` pictures, so its
  duration is fixed and a GOP size that divides it puts an IDR picture at every
  segment start.
- `h264_annexb` splits the encoder's Annex B byte stream into bounded NAL units
  and access units and parses the SPS (profile, level, chroma format, bit depth,
  cropped size). `validate_segment` refuses a segment unless:
  - it has exactly the expected access unit count;
  - each access unit has a slice;
  - the first access unit carries SPS, PPS and only IDR slices;
  - every parameter set equals the first;
  - only NAL types 1, 5, 6, 7, 8 and 9 appear.
- `fmp4.write_segment` writes one self-contained fragmented MP4 per segment
  (`ftyp`, `moov` with the `avcC` parameter sets, `moof`, `mdat`). It has a
  single video track, a fixed sample duration, a sync flag per sample, and no
  dates or identifying metadata.

These checks establish structure only. Decodability is checked by an
`openh264dec` child (D13), which PR B adds together with the encoder child.

## In the service (Issue #16 PR C1)

With a `ring` deployment section (agent/README.md), the service opens the
`DiskRing` at start. `--check` never opens it, because the ledger is the
service's own state. If the ring cannot be opened, the service fails with
`ring_state_unavailable`, so the node goes offline and the Main's node-health
notices report it.

After every heartbeat attempt, `ring_service.RingMonitor` does two things:

- It tells the ring whether the authenticated session is up. A session that
  was up and is now down starts the 10 + 10 minute incident. Owner decision
  2026-11-26: a Main that stops or restarts on purpose counts too.
- It then runs `tick` (completion, 60-day expiry, trimming).

`ClockTrust` trusts the Agent's clock while the last exchange with the Main
was within limits. After that it stays trusted for `clock_holdover_seconds`,
as long as wall time keeps pace with the monotonic clock. That is how the
post-loss 10 minutes get trusted times without the Main.

Known limits:

- The ring keeps "connected" in memory. A Main outage that begins while the
  Agent itself is restarting is therefore not a detected loss.
- Until the Owner configures the ring with
  `python -m media_capture_agent.ring_admin configure` (PR D; agent/README.md),
  it reports `not_configured` and no loss can be protected.
- While the ledger's committed profiles differ from the deployment's, it
  reports `ring_reconfiguration_required`.
- The ring state appears in the local status line (`"ring"`). Issue #440:
  `STORAGE_PRESSURE` and `STORAGE_HARD_STOP` also go to the Main in the next
  heartbeat, as the fixed node reasons `ring_storage_pressure` (storage state
  at least `degraded`) and `ring_hard_stop` (storage state `failed`). A ring
  that reports `ring_reconfiguration_required` records nothing, so it is sent
  as `ring_reconfiguration_required` (storage state `failed`) too, beside a
  ring storage state rather than hiding it. The ring
  advances after each heartbeat, so the Main sees the state one heartbeat
  interval late. The detail reason (for example `ordinary_capacity_exhausted`
  or `segment_write_refused_at_reserve`) and the other ring states (not
  configured, integrity gaps, clock) stay local. Only existing heartbeat
  fields are used: a Main that does not know the words (0.4.0) keeps them as
  `other`, accepts the heartbeat and shows the node degraded, but never
  notifies `other`: update the Main before the Agents.
- Until PR C2, nothing was appended to the ring.

## Recording (Issue #16 PR C2)

`recorder.SegmentRecorder` (one per source) receives every capture frame from
`PreviewTap` through a bounded, non-blocking queue. When the queue is full it
drops the oldest frame and counts the drop.

- **Segment grid.** Boundaries are multiples of `segment_seconds` in UTC. The
  monotonic clock is mapped to UTC at start, after an interruption, and
  whenever the wall clock departs from the mapping by more than
  `clock_step_limit_seconds`; a remap drops the current interval. Each
  segment's `fps × segment_seconds` slots start exactly at its boundary
  (`frame_pacer`). A camera that delivers too slowly repeats frames; one that
  delivers too fast has frames dropped; a frame older than 1 s is never
  stretched over a slot, so the segment has a gap instead.
- **Encoding.** Each segment has its own sandboxed OpenH264 child, so every
  segment starts with an IDR picture. The next segment's child is started one
  segment early.
- **Finishing.** After the last picture, a finisher thread reads the Annex B
  output (bounded by the profile's segment bytes) and checks it
  (`validate_segment`). It writes one fMP4 (90 kHz timescale; the capture rate
  must divide 90000) and appends it with the segment's UTC interval and
  `RingMonitor.clock_trusted`.
- **Dropped segments.** A segment is dropped, and counted under a fixed reason
  word, when any of these happen:
  - a gap
  - an encoder that fails, stalls or is unavailable
  - an invalid stream
  - output beyond the bound
  - a ring refusal

  Only that interval is lost, and the ring reports it as a gap.
- **Idle states.** No encoder runs while the ring is unconfigured or its
  profiles differ from the deployment.
- **Status.** The local status line's `"recording"` object sums these
  counters over the sources.

The real-encoder path (sandboxed OpenH264 into a temporary-filesystem
`DiskRing`, on a `videotestsrc` pattern) is tested in the Ubuntu 24.04 apt CI
job. CPU load and real-scene bitrate on the capture host are measured on the
real host.

## Inputs and control boundary

`SegmentProfile` takes a source UUID, bounded/expected bitrate in bits per second,
fixed segment duration in integer microseconds, and an explicit per-segment
container/segment overhead bound. There is no guessed bitrate, reserve or
overhead default. `DiskRing` also requires an explicit `ledger_maximum_bytes`
limit for the SQLite main database; it has no deployment default. Each complete input segment must match that duration and stay
within its compressed byte bound. Different sources may have different profiles.
Overlapping/out-of-order segments, unconfigured sources and violations of the
profile bound are refused. The segment duration is at least one second (the
supported cadence) and at most `PRE`; a shorter profile is refused
(`segment_duration_below_supported_cadence`). Real segmenters must provide this
bounded cadence contract; a maximum duration alone does not bound segment
count/overhead.

`append(source_id, start_us, end_us, bytes, now_us=..., clock_trusted=...)` receives
already encoded video-only data. The capture adapter is responsible for codec,
container, audio exclusion and decodability validation; the ring does not pretend
that inspecting arbitrary bytes establishes those facts. Tests generate compressed
patterns and do not claim video playback/codec acceptance.

The default `ControlAuthority` denies configuration and early incident deletion.
An integration must supply `require_owner(operation)` using approved application
authorization. Critical preservation separately calls `require_preserve()` from
the authenticated, narrowly scoped Agent control path. These injectable contracts
are not identity/session implementations, and no human API is enabled.

`observe_connection` receives observations from an authenticated transport
adapter. Only a previously authenticated connected state followed by an
unexpected loss of either authentication or connectivity creates a loss incident; repeated offline observations do not
create new incidents. Initial unpaired/offline startup creates none. A reconnect
does not remove or shorten existing protection. Future transport integration
must distinguish deliberate revocation/shutdown from unexpected loss and enforce
its command resource/rate bounds; the core does not establish remote trust itself.

Loss at T0 protects the requested interval `[T0-600s, T0+600s]`. Existing segment
references are pinned in one durable transaction, and subsequent local appends
whose intervals overlap the incident are protected without a Main connection.
An untrusted wall-clock observation cannot apply an expiry cutoff to a late
overlapping append; retained incidents keep their protection until trusted time
can establish expiry.
Loss observations with an untrusted or rolled-back clock use the last accepted
trusted timestamp and any fixed-cadence capture that continuously extends trusted
capture as their window anchor, never the jumped wall time or disconnected legacy
future segments. Timing
uncertainty remains visible while the incident is active and after completion.
If no trusted timestamp has ever been accepted, a durable pending-loss marker
holds the current ring against FIFO and reconfiguration. The first trusted
capture/maintenance observation creates an uncertain incident covering the held
ring and POST after that observation before releasing the hold. Status-only
reads do not release it; without enough ledger/disk budget, the hold remains and
the refusal is explicit. The hold is released in the same durable transition
that creates its incident, so an interrupted release cannot leave a durable
incident beside a marker that would admit a duplicate loss on recovery. Such protection never claims exact loss-time coverage.
Critical `server_movement`/`camera_tamper` preservation uses an explicit interval.
Profile changes are refused while post-loss protection is active so a new profile
cannot invalidate an in-progress capacity estimate.

## Disk admission and accounting

All media operations use #12's descriptor-pinned `MediaStore`, its current mount
identity checks, dedicated account and explicit hard reserve. Available bytes
already exclude every protected, ordinary and unrelated file on that filesystem.
Physical allocation uses `st_blocks * 512`, not a sparse file's logical length.
Estimated segments round up to the filesystem allocation unit. Window estimates
include two possible boundary segments per source as well as container overhead.

For a candidate configuration:

- `P` is the unique allocated size of usable segments intersecting the required
  pre-loss interval. A segment shared by multiple incidents is counted once.
- `R` contains only closed ordinary segments wholly outside that interval.
  Runtime credit additionally requires current selected-FIFO eligibility and
  trusted time. Future aging during POST provides no advance credit, avoiding
  assumptions about when released bytes become available. Protected, writing,
  unknown/orphan and required pre-loss files provide no reclaim credit.
- `B20` and `Bpost` are bounded aggregate estimates for 20 and 10 minutes.
- `L` is the conservative ledger completion headroom when runtime/media share a filesystem; otherwise it is zero on the media filesystem.
- Admission requires `free + R - reserve >= max(Bpost, B20 - P) + L`.

The shared-filesystem decision compares the verified pinned directory devices,
so a transient pathname substitution cannot cache a zero ledger reservation.
The runtime headroom estimate is conservative: later FIFO expiry becomes credit
at a subsequent trusted status check, and can clear an earlier pressure warning.

The pre-loss setting must itself hold at least ten minutes: duration is at least
600 seconds, and capacity is at least the bounded ten-minute estimate. The
selected whole duration/capacity target must also fit `free + existing ordinary
allocations - reserve - L`. This separate conservative setting check prevents choosing
a known impossible buffer size; existing ordinary allocations are part of that
target, not a claim that required pre-loss media can immediately be deleted.

When admission needs `R`, eligible files are deleted first and actual free space
is rechecked before configuration is committed. An unlinked file whose blocks
are still held by another process cannot provide fictional free space. Existing
protected incidents and other processes' disk usage can therefore cause a new
configuration to be rejected even when the ordinary limit alone appears valid.
During reconfiguration, pre-commit reclaim credit includes only files already
eligible for FIFO under the current setting as well as the proposed setting.
Current duration coverage and the current capacity allocation remain owned until
the new setting commits. A failed shrink therefore preserves the active ring;
it may require free space to be restored before the shorter setting can apply.
Capacity transitions must also fit the new pre-window envelope plus incompatible
legacy carryover (changed source/cadence/allocation bound or uncertain data),
and room for the next full source batch. A one-batch-only check is insufficient:
larger old segments may remain until several smaller new batches have arrived.
Unknown time credits no timestamp reclamation. Rejection leaves configuration,
profiles and currently owned media unchanged; existing over-limit capacity is
reported as pressure, including on restart.
Duration transitions likewise reserve the new full-duration envelope while
incompatible legacy rows remain allocated. Only trusted, retained, same-source
and same-cadence segments within the new allocation bound count toward that
envelope. Removed sources, uncertain data and larger old segments stay additional
carryover. This prevents a longer, lower-bitrate setting from fitting its final
target but exhausting space while the older high-bitrate media still belongs to
the new duration. The check runs before mutation and again after any permitted
reclamation; expired blocks are not credited before actual deletion.

Every media write retains `L` in addition to the hard reserve, and uses the store's exclusive
allocation/write/fsync path. Runtime status recomputes full protection headroom;
later external disk consumption yields explicit `STORAGE_PRESSURE` or
`STORAGE_HARD_STOP`, coverage/gaps and refused unsafe writes.
Because a write is refused *before* it would cross the reserve, free space
alone never falls below the reserve while capture is being refused. Status
therefore predicts refusal by simulating the sources' next appends.

- **Next appends.** Each source's next append is dated by its own capture
  phase, `max(now, last_trusted_end + cadence)` (a source with no trusted
  segment yet, or an overdue one, may append at `now`), not by a cadence
  restarted at `now`; otherwise a sample taken mid-interval would credit
  another source's media that expires only after that append. Sources do not
  get independent budgets: appends are simulated chronologically up to the
  latest source's next append, including same-instant appends of synchronized
  sources and repeated appends of a shorter-cadence source.
- **Reclaim credit `R(t)`.** Ordinary media each append would itself reclaim
  first: selected-FIFO eligible at that time `t`, outside the pre-loss window,
  trusted time only, each segment credited once. Evaluating reclaim at `now`
  would miss the segment that ages out exactly at the next append and report
  a steady full ring that keeps accepting writes as refused. A simulated
  segment is credited once it ages out only for a source whose next interval
  is known (not overdue) and outside any retained incident.
- **Recent real allocations.** For each source the last eight stored
  segments' real allocations, each rounded up to whole allocation units
  (`f_frsize`), give a mean `m` and a sample variance `v`; the unrounded
  allocations give a minimum and a maximum `c` in whole allocation units (`c` never above
  `round_up(max_segment)`, where `max_segment` is the source's largest
  bounded segment). With fewer than four stored segments `m = c` and `v = 0`
  (a spread from so few samples is not trusted); without history
  `m = c = round_up(max_segment)`. A simulated append that ages out is
  credited the source's smallest recent allocation (unrounded, so reclaim is
  never over-credited). Rounding each sample before `m` and `v` matters only
  where `st_blocks * 512` is not a multiple of `f_frsize`: free space is
  consumed in whole units, and rounding only the batch total could charge up
  to about `n - 1` units less than `n` appends consume (Claude review of
  PR #143). Where every allocation is already whole units (ext4) it changes
  nothing. The last sixteen stored segments of each source, each rounded up
  to whole units, also form the source's batch history for the measured
  charge below. Only segments stored after the source's current profile was
  configured count: configuring a new or changed profile (another bitrate
  bound, overhead or cadence) records the source's latest segment end with
  the configuration, and earlier allocations no longer estimate its appends,
  so until new segments exist the charge is the bound (Codex review of
  PR #272). An unchanged profile keeps its history.
- **Charge `C(t)`** (Issue #130). All simulated appends at or before `t`,
  `n_s` of each source `s`, are charged together:
  `C(t) = min(sum(n_s * c_s), round_up(ceil(sum(n_s * m_s)) + sum(ceil(2 * n_s * sqrt(v_s)))))`,
  the mean of their total plus two standard deviations of that total, never
  above every append at its source's recent maximum. Rounding never lowers
  `C(t)` below the exact value: the summed mean is rounded up to whole bytes
  once, each source's deviation term is rounded up to whole bytes on its own
  (exactly, by integer square root), and their sum is rounded up to whole
  allocation units (pinned by
  `test_batch_charge_rounding_is_pinned_and_never_below_the_exact_charge`).
  The deviation of the
  total is bounded as if every append were perfectly correlated
  (`sum(n_s * sqrt(v_s))`, deviations add): synchronized sources filming the
  same scene and temporally correlated VBR within one source make the
  independent-appends figure `sqrt(sum(n_s * v_s))` undercharge the batch
  (Codex review of PR #143: two sources with recent history 30, ..., 30, 50
  units need 94 units at two deviations, not 85). The factor 2 is an Owner
  decision (2026-10-05) to be tuned with real section Q data. Charging every
  append the recent maximum, as before Issue #130, charges a source whose
  recent history has one outlier the outlier on every append, which the
  two-deviation bound need not. Each source's appends form
  an arithmetic sequence, so the counts through any instant are computed
  directly and only the latest append between two credit changes needs
  checking: the work is bounded by stored rows and sources, not by cadence
  ratios.
- **Measured charge for synchronized sources** (Issue #130). With at least
  two configured sources whose batch histories align (the `j`-th most recent
  trusted segments of every configured source overlap in time and have one
  duration, for at least ten consecutive `j` from the most recent; another
  cadence, a segment whose duration is not its profile's current cadence
  (for example from before a reconfiguration), a clock-uncertain segment, or
  a gap in any source's stored segments, even one every source shares,
  ends the alignment; so does the source's latest refused (`missing`) or
  unverified segment, even when it is the most recent row and no stored
  segment after it shows the gap), the sources'
  means `m'_s` and sample covariances `cov_st` are measured over the
  `k <= 16` aligned past batches, and
  `C(t) = min(sum(n_s * c_s), round_up(ceil(sum(n_s * m'_s)) + ceil(2 * sqrt(V * (1 + 1/k) * (k - 1) / (k - 3)))))`
  with `V = sum_s sum_t n_s * n_t * max(0, cov_st)`: a prediction bound for
  one further batch, widened for the mean (`1 + 1/k`) and the deviation
  (the Student t to normal variance ratio `(k - 1) / (k - 3)`) both being
  estimated from `k` samples. Correlated sources are still charged as
  such; independent sources are no longer charged as if perfectly
  correlated; chained appends of one source are still taken as perfectly
  correlated (`n_s * n_s * var_s`). A negative covariance is never
  credited and the alignment covers every configured source, whether or not
  it appends through `t`, so `C(t)` never decreases as appends are added,
  which the check of only the latest append between credit changes relies
  on (Codex review of PR #272). `C(t)` stays at most the pre-#130 charge.
  Otherwise (one source, too short or misaligned histories, `at_bound`) the
  perfectly correlated charge above applies unchanged.
- **`STORAGE_HARD_STOP / segment_write_refused_at_reserve`** (writes refused
  at the recent real bitrate). Appends at the same instant form one batch that
  must fit as a whole, so the result never depends on profile order. Status
  reports this hard stop when, at any simulated batch time `t`,
  `free + R(t) - C(t) < reserve + round_up(L)`. Charging every chained
  append the bound here would make two or more sources writing ordinary VBR
  below the bound read as refused in a steady FIFO that accepts every write.
  While the predicted next appends are refused at the recent bitrate it is
  never reported as pressure or healthy, and it clears without Owner action
  as soon as space returns. Appends whose real total through `t` is at most
  `C(t)` are refused only after status read this hard stop. Two known gaps: right after
  a refusal the refused segment's `missing` row counts as that source's last
  write, so until the next refusal is imminent again status may read
  `STORAGE_PRESSURE`; and a batch larger than `C(t)` (a bitrate spike above
  the recent estimate) can be refused while status read only the at-risk
  pressure below. In both cases the append itself is refused, never written
  past the reserve, and status is never healthy beforehand.
- **Measured trade-off** (seeded synthetic sizes, mock filesystem quota,
  `agent/tests/test_ring_variable_sizes.py`; not a real-disk measurement).
  Segments vary around half their bound (normal, standard deviation 8 % of
  the bound) in a 600 s duration FIFO near the reserve. False hard stops
  (hard stop read before a step whose every write succeeded), pre-#130 →
  perfectly correlated two-deviation charge → measured charge: two 60 s
  sources 47 → 47 → 45 of 400 samples, four 60 s sources 26 → 26 → 23 of
  120, a 10 s and a 60 s source 96 → 96 → 96 of 360 (never aligned); with
  10 % spikes up to the bound 47 → 46 → 46. For normally distributed sizes
  the mean plus two perfectly correlated deviations of eight samples is
  almost always at or above their maximum, so that charge equals the
  pre-#130 recent maximum; the measured charge gains only where it no
  longer assumes independent sources to be perfectly correlated. (An
  earlier revision that added variances, valid only for independent
  appends, measured 47 → 41, 26 → 8 and 96 → 55; it undercharged
  correlated batches and was replaced.) With the measured charge every
  refusal of those runs (9, 1 and 5) was preceded by a hard stop; with
  spikes, 1 of 17 refusals followed only pressure, as with every charge.
  Two sources writing the same size at every instant (seed 133) are charged
  as by the perfectly correlated bound: 2 of 4 refusals there followed
  pressure under every charge, including the pre-#130 one. No refusal
  followed a healthy status. Over long runs every estimate below the bound
  misses some tails: in a simple model of this FIFO (independent normal
  sizes, 20 000 steps per source count) the perfectly correlated charge let
  4.5 % (two sources), 0.9 % (three) and 0.9 % (four) of refusals follow
  pressure rather than a hard stop, and the measured charge 4.5 %, 1.0 % and
  1.0 %, while reading 1 %, 2 % and 4 % fewer false hard stops; with a
  90-segment FIFO 3.5 % / 3.6 % / 1.0 % against 3.5 % / 4.4 % / 1.5 %, with
  4 %, 9 % and 12 % fewer false hard stops. The deviation factor (2)
  remains the Owner decision to be tuned with real section Q data.
- **Premise of "no more hard stops than before Issue #130".** `C(t)` is never
  above the pre-#130 charge `sum(n_s * c_s)` (measured or not), and the credits `R(t)` do not
  depend on which charge is used, so the hard stop can only be read in fewer
  states than before. The simulated-append credit path is, in addition,
  practically unused: the FIFO window is at least `PRE` (duration mode accepts
  only `>= 600 s`; capacity mode ages out at `PRE`) and every cadence is at
  most `PRE` (`SegmentProfile` refuses a longer one), so the simulation ends
  at `latest <= now + max cadence <= now + PRE <= now + window`. A simulated
  append ages out within it only when it is written at exactly `now`, the
  window equals `PRE`, and another source's next append is a full `PRE`
  cadence away. Its credit is the source's smallest recent allocation, never
  more than that append's share of the charge. The comparison with the
  pre-#130 charge and the measured trade-off above rely on these bounds; a
  change that allows a window below `PRE` or a cadence above `PRE` must
  revisit the simulated credit before relying on them.
- **`STORAGE_PRESSURE / segment_write_at_risk_at_maximum_bitrate`** (writes
  would be refused only if the bitrate rose to the bound). The same
  simulation with every append charged `round_up(max_segment)`, that is
  `free + R(t) - sum(n_s * round_up(max_segment_s)) < reserve + round_up(L)`,
  is not a hard stop. It is reported as this pressure reason unless an
  earlier pressure reason such as `post_loss_headroom_reduced` already
  applies, and never as healthy.

`safety_reserve_unavailable`
remains the separate hard stop for another consumer breaching the reserve. Capacity limits use
physical ordinary allocations and exclude shared protected bytes. A provisional
write exceeding its actual allocation budget is rejected/cleaned before it is
admitted to the ring. The core never overwrites an unexpired protected segment to
make its status look healthy. Unrelated external filesystem writers remain a
deployment concurrency limitation; the storage layer verifies admission and
allocation outcomes, rather than claiming to control those writers.

## Ledger filesystem budget

Before creating the database, SQLite startup/hot-journal recovery, or any
transaction, the ledger checks available runtime-filesystem blocks against the
same explicitly configured safety reserve plus bounded metadata headroom. An
independent runtime filesystem gets its own check; a shared filesystem also
retains this headroom in every media admission and write. Pressure refuses new
mutations and reports `ledger_reserve_unavailable`; it does not delete protected
media. Recovery can require the operator to restore free space first.

The main database uses 4096-byte pages and an enforced `max_page_count` derived
from `ledger_maximum_bytes`. Oversized/unsupported existing databases and unsafe
journal/WAL sidecars are rejected before SQLite may perform recovery. The
retained headroom is

```text
pages   = floor(ledger_maximum_bytes / 4096)
journal = pages * (4096 + 8) + 2 * 65536
L_meta  = round_up(pages * 4096, u) + round_up(journal, u) + 2u     (u = f_frsize)
```

i.e. the full maximum database, every possible original page once in the
rollback journal with its eight record bytes, one worst-case sector header plus
one further sector, and two allocation units for directory updates — about
twice the cap. It conservatively retains the full bound even when current
metadata already occupies blocks; it never credits those occupied blocks as free.

The derivation follows SQLite's [rollback-journal format](https://www.sqlite.org/fileformat2.html#the_rollback_journal)
(each original page appears at most once, with an eight-byte record overhead)
and its [pager sector limit](https://github.com/sqlite/sqlite/blob/master/src/pager.c)
of 65536 bytes. A single header per transaction holds because the connection
sets `PRAGMA cache_spill = OFF` and refuses to open the ledger if the setting
does not read back as off: a mid-transaction cache spill syncs the journal and
starts another sector-aligned header, which the former per-page header
allowance (~33x the cap) existed to cover. With spilling off, dirty pages stay
in memory until commit; ledger transactions are small and the database itself
is capped. A hot journal left by an older build that exceeds this bound is
refused rather than replayed (`ledger_sidecar_refused`); to recover, start the
older build once on the same media root so SQLite rolls that journal back, stop
it cleanly, then start this build. Never delete the journal by hand: that can
leave the ledger inconsistent. The page-size/cap and DELETE-journal assumptions are enforced;
SQLite temporary stores stay in memory. The bound does not purport to reserve
exclusive disk capacity against unrelated processes or a filesystem failure.
DB-cap exhaustion is an explicit failure; schema history and incidents are never
reset to make capacity available. Interrupted transactions roll back even for
`KeyboardInterrupt` / `SystemExit`.

Configuration also checks that this page cap can hold the selected ordinary
ring and a complete new T-10/T+10 incident at every configured segment cadence.
Row counts include boundary segments per source over the ordinary horizon `H`:
duration mode uses the selected duration; capacity mode uses the *capacity
horizon*, the longest `H >= 600 s` with

```text
sum over sources (ceil(H / cadence) + 2) * expected_segment_bytes <= capacity
expected_segment_bytes = ceil(expected_bitrate * cadence / 8) + overhead   (unrounded)
```

Capacity-mode FIFO enforces that horizon as well as the byte limit: an ordinary
segment older than `now - H` is trimmed even while ordinary bytes are below the
capacity. Rows therefore stay bounded by cadence and source count, however small
actual segments are. Maximum bitrate is never treated as a minimum payload: a
source recording below its expected bitrate retains `H` of history using less
than the capacity, never more rows. `H` is never below the ten-minute
pre-loss window because admission already requires the capacity to hold that
window at the maximum bitrate. (The former model counted one row per 512-byte
`st_blocks` unit of capacity, which needed a ledger about 48 times the media
capacity and made capacity mode unusable at realistic sizes.) New
zero-allocation media is still refused before admission; such existing media is
uncertain at inventory/recovery. Existing protected segments, incident tombstones and every
protection reference consume metadata capacity, including separate references
when incidents share one media file. Protection membership is keyed by
segment and indexed by incident, so both the per-segment lookup used for every
retained row and the per-incident listing are index searches at dense one-second
cadences; keeping that table `WITHOUT ROWID` holds it to the same two B-trees
the reservation already budgets. Admission, trimming and status read that
membership once per pass rather than per retained row, so the statements one
captured second costs stay constant as an incident grows; deletion paths still
re-read membership per segment because they mutate it. Missing, untrusted or incompatible ordinary
rows consume additional capacity; they cannot replace future selected-ring rows.
New preservation requests must fit before any incident is created; active
incidents keep room for their remaining segment and reference rows across append
and restart. Overlapping requested windows share future segment-row reservations
per source, including distinct trusted coverage and boundary allowance for each
connected interval. Each incident still reserves its own protection references.
Untrusted timestamps never spend the reserved slots for corrected
trusted capture; admitting such segments requires additional row/reference room
before writing. Status exposes insufficient room
for the next incident as `STORAGE_PRESSURE / insufficient_ledger_capacity`.
Late media that reactivates a completed/partial incident must also fit that
incident's segment/reference reservation before reactivation or media writes.
A request that recovers trusted time also materializes any held pending loss
before its own incident is inserted, so admission is rechecked against the
combined incident set instead of the requested interval alone.

The admission bound deliberately does not assume average SQLite page packing.
Schema-v1 bounded UUID/numeric records and indexes need no overflow pages. The
[SQLite B-tree format](https://www.sqlite.org/fileformat2.html#b_tree_pages)
allows a conservative two pages per entry per tree, covering leaf and interior
pages: six pages per segment (table and two indexes), four per incident and four
per protection edge (table and primary-key index). Ten root pages and 64 pages
of transient split headroom are added; 4096-byte pages, no reserved page bytes
and no auto-vacuum pointer maps are required. This intentionally generous bound
can reject a cap that happens to fit one insertion order. The Owner must size
the explicit ledger cap and its filesystem reserve together.

### Sizing the ledger cap

For a fresh ring the admission bound is

```text
S = sum over sources (ceil(H / cadence) + 2)      ordinary rows
F = sum over sources (ceil(1200 s / cadence) + 2) rows of one new T-10/T+10 incident
required = 4096 * (74 + 6 * (S + F) + 4 * 1 + 4 * F)
```

plus existing protected/incident/protection rows. `status()` reports
`ledger_required_bytes` next to `ledger_maximum_bytes`, including when the cap
is insufficient (`STORAGE_PRESSURE / insufficient_ledger_capacity`), so the
Owner can choose a cap of at least that size; the runtime filesystem
needs `L_meta` (about 2x the cap) above the safety reserve. Examples computed
with this code (fresh ring, 4096-byte allocation unit):

| Profile | Capacity | `H` | Ledger cap needed | Runtime headroom |
| --- | --- | --- | --- | --- |
| 2 sources, 4 Mbit/s bound = expected, 10 s segments | 700 MiB | 710 s | 13.3 MiB | 26.7 MiB |
| 1 source 1080p, 8 Mbit/s bound, 4 Mbit/s expected, 2 s segments | 1.8 GB (1 h expected) | 3596 s | 66.0 MiB | 132.3 MiB |
| same, 1 s segments | 1.8 GB | 3598 s | 131.6 MiB | 263.7 MiB |
| 4 such sources, 2 s segments | 7.2 GB | 3596 s | 263.1 MiB | 526.9 MiB |

Under the former 512-byte model the first row needed a ~32.8 GiB ledger and
~1.1 TiB of journal headroom, so capacity mode was always refused. Continued incident
growth can still exhaust a finite cap; expiry does not silently erase tombstones
or promise unlimited incident storage.

## Durable recovery, time and deletion

The runtime directory must already exist, be private to the service account and
remain the same directory. A lifetime directory lock permits only one ledger
owner. SQLite uses foreign keys, FULL synchronization, explicit transactions and
a checked schema version; it is not recreated when an incompatible/corrupt
ledger is found. New ledger files use mode 0600 and symlinks/special files are
refused. The instance serializes operations and verifies directory/file identity.

Every open runs the full `PRAGMA integrity_check` and refuses the ledger with
`ledger_integrity_failure` unless the only result row is `ok`. `quick_check` is
not used: it skips the index-versus-table comparison, and SQLite 3.40.x
(Debian 12 / Raspberry Pi OS bookworm ship 3.40.1) falsely reports
`NULL value in protection.incident` for every row of the WITHOUT ROWID
`protection` table, whose `PRIMARY KEY(segment, incident)` order differs from its
column order (Issue #191). The ledger and its tests are verified on SQLite
3.40.1 (Debian 12), 3.45.1 (Ubuntu 24.04, CI) and 3.46.1; CI runs the Agent
ring ledger tests (`tests.test_ring`) in the Debian 12 `Dockerfile.ci` image
as well as the full Agent suite on Ubuntu 24.04.
Older SQLite releases are unverified.

A segment's interval, SHA-256 and `writing` state are committed before its media
write. Only after the store fsyncs it does the ledger mark it `stored`. On restart,
owned segment size/hash verification distinguishes a complete interrupted write
from a full-size but zeroed/partial allocation. Missing or uncertain files remain
gaps; uncertain protected files are retained for explicit expiry/deletion.
Unknown UUID files are reported as orphan allocation and are not automatically
deleted or treated as coverage/reclaimable space. Presence/size loss is also
reconciled when reporting status. The startup hash check is not a continuous
full-content integrity scan of every historical segment on every tick.

Per-source interval unions expose actual coverage and exact gaps. A completed
incident whose media later disappears reports `partial`. Multiple sources
finalizing their last segment separately cannot leave a stale partial/complete
result; late finalization re-evaluates coverage without extending the protected
interval's completion or expiry. Clock-uncertain segments never count as
trustworthy coverage.
An unexpired partial incident keeps overall status degraded even when every
existing file is intact and current pre-roll has recovered. Historical absent
intervals and clock uncertainty cannot disappear from health merely because
they have no missing-file row; expiry or authorized deletion ends that warning.

The integration supplies trustworthy **local capture time**, independently of
whether Main is reachable; Main loss alone does not mean the local monotonic
capture interval is unknown. Integer UTC microseconds describe intervals, and
the persisted highest trusted clock observation also detects backward movement across
restart. Explicit clock uncertainty or rollback degrades protection and suspends
automatic expiry until time is trusted. The future timing adapter must compare
wall/monotonic changes and assess forward jumps under the approved clock policy.
Rejected forward jumps never advance that persisted watermark. Corrected trusted
time can resume completion and expiry, including after restart, while affected
incidents retain their explicit clock-uncertainty flag.
An untrusted segment may only continue an existing contiguous per-source
chronology. It cannot establish an initial timeline or jump over a gap; those
appends are refused as `clock_uncertain` and active incidents stay visibly
uncertain. Trusted capture ordering uses only trusted segment endpoints, so a
legacy untrusted future endpoint cannot block corrected capture after restart.

Completion uses the protected interval's end, establishing
`completed_at = ended_at` and `expires_at = ended_at + 60 days`. A delayed trusted
tick immediately expires an incident whose deadline has already passed; restart,
clock recovery and late finalization do not start another 60-day period.
Owner-authorized early deletion does not need the clock to become
trusted. Deletion intent is durable before unlink, shared references keep media
needed by other incidents, and an interrupted delete resumes at restart/tick.
Media-root loss never creates a fallback directory. Deleted-incident tombstones
contain deletion state for the future UI; there is no deleted media export or
playback endpoint. Audit/tombstone presentation/retention integration is separate
from this media-expiry core and must follow the application's retention contract.

## Status DTOs and validation

`status()` provides selected mode/value/unit, projected maximum/expected bytes,
estimated capacity-mode duration (at the maximum bitrate), the capacity horizon
`capacity_horizon_us` (at the expected bitrate; `None` in duration mode),
`ledger_maximum_bytes`/`ledger_required_bytes`, physical ordinary/protected/orphan usage,
filesystem free, reserve, required future bytes, pressure state and per-source
pre-loss intervals/gaps. Duration estimates use each profile's allocated segment
size and cadence; capacity bytes are never treated as elapsed seconds. Search
probes above capacity do not overflow the persisted numeric range.
`incident()` includes trigger, target interval,
completion, expiry, logical/allocated bytes, integrity/time gaps and deletion
state. Known damaged protected evidence keeps overall status degraded even after
its interval leaves the current pre-loss window. On unavailable storage, free space is `None` and the state is a hard stop;
the UI must not turn unknown capacity into a healthy zero/default.

Tests use temporary Linux filesystems, generated compressed patterns, a fake
quota that accounts for actual allocated files and controlled clock samples.
They cover one/four-source protection, both modes, pre-only quota rejection,
existing protected/other usage, actual reclaimed-block verification, shared
references, missing/corrupt recovery, clock rollback, partial post-loss capture,
60-day expiry and interrupted deletion, a 700 MiB two-source capacity ring under
a 32 MiB ledger cap, capacity-horizon row bounding with undersized segments, the
spill-free journal bound, and hard-stop reporting while writes are refused at
the reserve and its recovery once space returns. CI normal/error smoke executes actual
ring/SQLite writes under an accelerated synthetic timeline with no socket or
subprocess attempts, in a non-root/read-only/network-isolated container.

Run from `agent/`: `python -m unittest discover -s tests -p 'test_*.py' -v`.
Physical throughput, camera codecs, real 20-minute outage continuity, systemd,
mount behavior under deployment privileges, authenticated commands, UI permissions
and real browser rendering remain unchecked in `MANUAL_TEST.md`.


Incident deletion removes that incident's protection references. A segment is
physically unlinked only after every other incident and the current ordinary
ring have released it. In particular, deleting a recent incident never erases
the independent T-10 pre-roll. Duration/capacity FIFO then applies normally, so
unreferenced media outside the selected ring does not accumulate indefinitely.
`delete_incident` requires the current timestamp and explicit clock trust;
uncertain time/recovery conservatively retains ordinary ownership until a trusted
tick can apply the cutoff. No API promises secure erasure of other references.

Missing ordinary segments still within the selected duration/capacity window
keep status degraded even when the most recent ten minutes are complete.
Untrusted forward clock jumps do not authorize ordinary FIFO deletion.
