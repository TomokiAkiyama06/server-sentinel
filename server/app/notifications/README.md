# Optional deployment notifications

This internal module introduces no listener, session or public route. Python
stdlib only: no new package or license obligations. Slack is disabled when no
`SlackEndpoint` is injected. The Owner configures a secret incoming webhook at
deployment time; never place its value in repository files, diagnostics or UI.
The current adapter supports Slack's documented `hooks.slack.com` HTTPS incoming
webhooks, posts directly with certificate verification, disables environment
proxies and redirects, limits response reads and timeout, and never returns or
logs the URL, response body or exception. HTTP error streams are explicitly closed.
See [Slack's incoming webhook contract](https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks/).

`NotificationService(local_sink, slack=None).record(kind, at=aware_datetime,
confirmed=False)` first delivers a fixed-category local event. Confirmed server
movement/camera tamper and hardware-integrity/recording-health failures also enqueue
an immediate fixed-category Slack message, independently of presence. So do the
human-access kinds `human_access_fault`, `credential_finding` and
`human_access_recovered` (Issue #232 item 4; the last one is worded as a
recovery notice, not a critical alert); `../monitoring/access.py` decides
when they are sent. `recording_device_numbers_changed` (Issue #321) is
immediate too, worded as an attention notice: the recorded filesystem device
numbers are stale while the UUID and mount were verified, and recording
continues. Ordinary
person/motion/entry/camera-offline observations stay local until the summary;
a `camera_offline` recorded `confirmed=True` (the source stayed offline for the
deployment threshold, Issue #301 item 2, `../monitoring/cameras.py`, which
caps it per hour) is immediate like a confirmed server movement. Its
`recovered=True` (Issue #349, only for `camera_offline`) appends the fixed
` (already recovered)` to the text for an alert sent after the outage ended;
the stored row is unchanged.
`scene_reference_reacquired` and `scene_calibration_required` (Issue #205,
Owner decision 2026-10-22, option A) are immediate as well: after a Main
restart a stored scene calibration's reference was taken again from the
camera without the Owner, or could not be; `app.main` submits them on the
monitoring worker, at most one of each per source and process, with no
source, image or reason in the text.
The capture-node kinds (Issue #14, Owner decision 2026-11-12,
`../monitoring/capture_nodes.py`) are immediate: `capture_node_storage_failure`
(the Agent's media root refused, or its ring in `STORAGE_HARD_STOP` or
needing reconfiguration; ring `STORAGE_PRESSURE` alone after 5 min, Issue
#440) and `capture_ingest_unavailable` as critical alerts,
`capture_node_device_numbers_changed` and `capture_node_clock_degraded` as
attention notices. `capture_node_heartbeat_lost` (Issue #397) is a critical
alert: a node with an active pairing credential sent no heartbeat for 5 min.
`capture_node_credential_contention` (Issue #407) is a critical alert: sessions
presenting one node's credential replaced each other 3 times within 10 min, so
more than one connection uses it (for example a cloned SD card or a restored
backup); it names no host and claims no intent.
The credential expiry kinds (Issue #426, Owner decision 2026-11-19) are
immediate too: `capture_credential_warning` is an attention notice (14 days
or less left on an active node's current certificate),
`capture_credential_critical` a critical alert (3 days or less, or expired)
and `capture_credential_recovered` a recovery notice (renewed after one of
them was sent). They share the per-node hourly cap and never name a node,
serial or expiry.
The five node kinds accept `recovered=True` for a notice
the per-node hourly cap held past the episode's end. No node, address or
reason is in the text.
Such a local-only event returns `suppressed` when it was written or retained for
the `poll()` retry, and `failed` when the write was refused with the retry
buffer full (the event is dropped), so callers can retry with the same
`event_id`.
`local_delivery_failed`, `delivery_failed` and `last_delivery` expose failures
without sensitive exception content. Production must supply a durable local sink
that upserts `NotificationEvent` by its generated `event_id`. Initial `pending`
and completed `sent`/`failed` events share that ID. This module does not substitute
Slack delivery for authoritative local state.

Both critical and daily calls return without network IO on the recorder thread.
One lazy daemon delivery thread owns network IO only; `poll()` on the owning
worker performs local persistence/completion callbacks. Queue capacity (default
16, configurable 1–1024) includes deliveries still awaiting local acknowledgement,
so neither work nor completion results grow without bound. A full/closed queue
produces a local failed event and visible sticky failure, never silent success.
One capacity budget covers a delivery from submission until the owner drains its
completion, so the completion queue always has room and a finished delivery is
handed back rather than dropped, including after `close()`. Its wake-up flag is
lowered only after the owner has observed that queue empty, so no completion is
lost or left unsignalled and the delivery thread does not exit on backpressure.
If a full disk prevents local persistence, critical delivery may still proceed;
the visible failure remains and completion is retained for local persistence retry
without resending. A `record()` event whose delivery is already final (Slack
disabled, full or closed queue) but whose local write was refused is retained in
a separate buffer bounded by the same capacity and retried on every `poll()` (or
by resubmitting its `event_id`) until the durable sink accepts it, so a mandatory
alert raised while the verified filesystem is unavailable is recorded once
storage recovers; overflow stays the visible `local_delivery_failed`. This buffer
is in memory only: after a restart the startup checks re-detect a persisting
fault. Call `poll()` on each worker timer tick, not just at 23:00.
Critical `record` also accepts an upstream `event_id: UUID` and an optional
`on_complete(result)` callback. Repeated submissions of that ID coalesce while
pending, and every submitter's callback is told the joined delivery's outcome
(an Owner requeue starts a new presence claim generation that must complete
too); callbacks run on `poll`'s owning thread, and one that raises is retried on
the next poll without repeating the others. The upstream durable outbox
must reconcile already-persisted IDs after restart and must not treat `pending`
as confirmed delivery. `can_accept(event_id)` tells such an outbox before it
submits whether the event fits: the ID is already pending or retained, the
queue has room, or (Slack disabled) the bounded local-retry buffer has room.
A full or closed queue or a full retry buffer then leaves its work queued
instead of becoming a final `failed`. `retained(event_id)` reports a `failed`
result that is only a refused local write being retried (nothing was sent, and
resubmitting the ID retries it). The presence critical dispatcher uses both
(Issue #26, `../presence/README.md`). `in_flight(event_id)` reports a submitted
delivery whose outcome is not yet persisted (still running, or finished while
its local write is refused), `join(event_id, kind, on_complete)` attaches a
callback to such a delivery without comparing its time, and `capacity` is the
queue bound: a scene critical alert attempted while its timeline record was
refused (Issue #318) is joined, not resent, once that record exists. This in-memory queue does not promise exactly-once Slack
delivery across a crash; retrying an uncertain external POST may duplicate it.
`close()` stops new submissions without waiting for a blocked transport/DNS call;
in-flight/queued events remain durably pending or locally failed as recorded.
After a process crash, the integration outbox owns reconciliation; the service
does not automatically resend uncertain deliveries. (The monitoring runtime
resubmits some `pending` rows at its next start under their own IDs, e.g.
`recording_health_failure` within a day of its event and at most once per
row, Issue #351; a notice lost by a crash in the middle of that resend is an
accepted loss, and new unclean-exit notices are capped at 4 per rolling
hour, each posted at most twice (its resend is not counted; a 60-minute
interval can hold more than 8 posts with a slow Slack), Owner decision
2026-10-29; see
`../monitoring/README.md`.) No worker thread touches
SQLite, calls the local sink or logs transport exceptions.

`DailySummary` permits only validated aggregate counts/durations/bytes and storage
state, never arbitrary text, source names, host details, credentials or media.
`DailySummaryScheduler(db, ZoneInfo(...), service, reservation=policy.control)`
defaults to 23:00 deployment local time. Call `tick` from the owning worker timer.
Its injected metadata reservation covers claim/result writes; network delivery
runs asynchronously outside that reservation, with completion persisted by
`poll()` on the same owning thread. The caller supplies an autocommit SQLite
connection and assigns the provisional `notification_migration(version)` a
nonconflicting version after other installed migrations.

The persisted local-date claim prevents duplicate sends after process restart,
DST folds and backward clock movement. A skipped wall time sends on the first
tick later that date. Dates missed while offline are not replayed. Failed delivery
is recorded once; no automatic network retries can flood the channel. A crash after the
claim leaves `pending` (uncertain delivery), never a false success. Production
scheduler, health/presence outbox integration and configured Slack acceptance
remain pending; transport and DST tests use generated fixtures and no network.
`../monitoring/` now supplies the durable local sink, the owner-thread timer and
the integrity/recording-health bridges; configured Slack acceptance remains
pending. `DailySummary(pipeline_available=False)` renders monitored duration,
source and observation counts as unavailable instead of zero or uptime;
service uptime is labeled separately. The agent counts follow
`agents_available` instead (Issue #410): capture-node connection counts,
labeled `(capture-node connections only)` while no pipeline reports, or
`Agents: unavailable` when they could not be read.
