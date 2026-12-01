"""Dependency-injected outbound agent loop; unconfigured production fails closed."""

from dataclasses import asdict
import os
import time
from typing import Protocol

from .health import ClockExchange, SourceHealth, assess_clock
from .pairing import NodeCredentialStore, PairingRefused
from .storage import DEVICE_NUMBERS_STALE, StorageRefused, open_directory


class Capture(Protocol):
    """Adapters must validate UVC identity and capture video only before online."""

    def poll(self) -> tuple[SourceHealth, ...]: ...
    def close(self) -> None: ...


class OutboundSession(Protocol):
    """Issue #13 supplies an already authenticated, revocable node-only session.

    Implementations initiate the Main connection; this process never listens or
    accesses human/admin API routes. Missing identity never falls back to plaintext.
    ``unavailable_reason`` is the node reason while ``authenticated`` is False
    (``pairing_required`` when absent). ``exchange_clock`` returns the latest
    exchange, which the production session (``ingest_session``) takes from the
    previous heartbeat's acknowledgement.
    """

    @property
    def authenticated(self) -> bool: ...
    def exchange_clock(self) -> ClockExchange | None: ...
    def send_heartbeat(self, heartbeat: dict) -> None: ...
    def close(self) -> None: ...


class UnconfiguredCapture:
    def poll(self):
        return ()

    def close(self):
        pass


class UnpairedSession:
    authenticated = False
    unavailable_reason = "pairing_required"

    def exchange_clock(self):
        return None

    def send_heartbeat(self, heartbeat):
        raise ConnectionError("pairing_required")

    def close(self):
        pass


class UnconfiguredIngestSession(UnpairedSession):
    """No ``main_ingest`` endpoint is configured: no session is opened (Issue #14).

    With ``store`` (a ``NodeCredentialStore``), an unpaired node still reports
    ``pairing_required``, the step the Owner takes first (PR #406 review).
    """

    def __init__(self, store=None):
        self._store = store

    @property
    def unavailable_reason(self):
        if self._store is not None:
            try:
                if not self._store.installed():
                    return "pairing_required"
            except PairingRefused:
                pass
        return "main_ingest_unconfigured"

    def send_heartbeat(self, heartbeat):
        raise ConnectionError("main_ingest_unconfigured")


# Issue #440: the ring states the heartbeat reports, with the fixed node
# reason and the storage state each one sets at least. Only existing heartbeat
# fields carry them (a node reason word and the storage state), so a Main that
# does not know the word yet keeps it as ``other`` and still accepts the
# heartbeat. The ring's own detail reason stays in the local status line.
RING_NODE_REASONS = {
    "STORAGE_PRESSURE": ("ring_storage_pressure", "degraded"),
    "STORAGE_HARD_STOP": ("ring_hard_stop", "failed"),
}
# A ring whose committed profiles differ from the deployment's: nothing is
# recorded until the Owner reconfigures it (``ring_service``, ``recorder``).
RING_RECONFIGURATION = ("ring_reconfiguration_required", "failed")
_STORAGE_SEVERITY = {"online": 0, "degraded": 1, "failed": 2}


class Agent:
    # Issue #16: an optional ``ring_service.RingMonitor``; its state after
    # each tick is ``ring_status`` (the local status line). Issue #440: the
    # next heartbeat reports its ``STORAGE_PRESSURE`` / ``STORAGE_HARD_STOP``
    # (``RING_NODE_REASONS``). Class defaults keep instances built without ``__init__`` (the server's
    # heartbeat contract test) valid.
    ring = None
    ring_status = None
    _seen_losses = None

    def __init__(self, settings, store, *, capture=None, session=None, ring=None,
                 utc=time.time, monotonic=time.monotonic):
        if os.geteuid() == 0 or os.geteuid() != settings.service_uid:
            raise StorageRefused("dedicated_nonroot_account_required")
        runtime = open_directory(settings.runtime_root)
        try:
            info = os.fstat(runtime)
            if info.st_uid != settings.service_uid or info.st_mode & 0o077:
                raise StorageRefused("runtime_root_ownership")
            if not info.st_mode & 0o200 or not info.st_mode & 0o100:
                raise StorageRefused("runtime_root_not_writable")
        finally:
            os.close(runtime)
        # Fail closed before any capture or session (#116): after re-pairing a
        # revoked node, the Owner updates ``node_id`` by hand; until it names
        # the installed credential's node the Agent does not start. A damaged
        # credential is never treated as unpaired.
        try:
            installed = NodeCredentialStore(settings.runtime_root,
                                            owner_uid=settings.service_uid).installed_node_id()
        except PairingRefused:
            raise StorageRefused("node_credential_unavailable") from None
        if installed is not None and installed != settings.node_id:
            raise StorageRefused("node_identity_mismatch")
        self.settings = settings
        self.store = store
        self.capture = capture or UnconfiguredCapture()
        self.session = session or UnpairedSession()
        self.ring = ring
        self.utc = utc
        self.monotonic = monotonic
        self.sequence = 0
        self.clock_refresh_due = False

    def tick(self):
        """Build one heartbeat and send it.

        ``clock_refresh_due`` is set when this heartbeat had no clock exchange
        yet (a new session) and its acknowledgement now gives one: the caller
        then sends the next heartbeat at once, so a fresh session does not
        report ``clock_unavailable`` for a whole interval.
        """
        self.clock_refresh_due = False
        self.sequence += 1
        reasons = []
        try:
            free = self.store.check()
            storage = {"state": "online", "available_bytes": free,
                       "safety_reserve_bytes": self.settings.safety_reserve_bytes}
            if self.store.device_numbers_stale:
                # Issue #324: the approved filesystem (UUID + mount) is mounted
                # under renumbered device numbers. Writes continue; the node is
                # degraded until the Owner re-approves the configuration.
                storage.update(state="degraded", reason=DEVICE_NUMBERS_STALE)
                reasons.append("storage_" + DEVICE_NUMBERS_STALE)
        except StorageRefused as exc:
            reasons.append("storage_unavailable")
            storage = {"state": "failed", "reason": str(exc)}
        # Issue #440: the ring state after the previous heartbeat (the ring
        # advances after each send, ``RingMonitor.after_heartbeat``), so it
        # reaches the Main one interval late. Other ring states (not
        # configured, integrity gaps, clock) stay local.
        ring = self.ring_status if isinstance(self.ring_status, dict) else {}
        ring_reasons = []
        if ring.get("state") in RING_NODE_REASONS:
            ring_reasons.append(RING_NODE_REASONS[ring["state"]])
        if ring.get("reconfiguration_required") is True:
            # PR #441 review: the recorders do not record until the Owner
            # reconfigures the ring: a recording stop, reported beside any
            # ring storage state.
            ring_reasons.append(RING_RECONFIGURATION)
        for ring_reason, ring_storage in ring_reasons:
            reasons.append(ring_reason)
            if _STORAGE_SEVERITY[storage["state"]] < _STORAGE_SEVERITY[ring_storage]:
                storage["state"], storage["reason"] = ring_storage, ring_reason
        # Capture adapters report individual source failures; a programming error
        # is not swallowed and must reach the service supervisor as a failure.
        sources = self.capture.poll()
        if not isinstance(sources, tuple) or any(not isinstance(source, SourceHealth)
                                                 for source in sources):
            raise ValueError("invalid source health collection")
        if len({source.source_id for source in sources}) != len(sources):
            raise ValueError("duplicate source health identity")
        if isinstance(self.capture, UnconfiguredCapture):
            reasons.append("capture_unconfigured")
        exchange = None
        if not self.session.authenticated:
            reasons.append(getattr(self.session, "unavailable_reason", "pairing_required"))
        else:
            try:
                exchange = self.session.exchange_clock()
            except (ConnectionError, TimeoutError, OSError):
                reasons.append("main_unavailable")
        clock = assess_clock(exchange, self.settings)
        if clock.state != "online":
            reasons.append(clock.reason)
        heartbeat = {
            "schema_version": 1, "node_id": str(self.settings.node_id),
            "sequence": self.sequence, "utc_seconds": self.utc(),
            "monotonic_seconds": self.monotonic(),
            "node_state": "degraded" if reasons else "online",
            "node_reasons": reasons, "clock": asdict(clock), "storage": storage,
            "sources": [source.public() for source in sources],
        }
        connected = False
        if self.session.authenticated:
            try:
                self.session.send_heartbeat(heartbeat)
            except (ConnectionError, TimeoutError, OSError):
                heartbeat["node_state"] = "degraded"
                if "main_unavailable" not in reasons:
                    reasons.append("main_unavailable")
            else:
                connected = True
                if exchange is None:
                    try:
                        self.clock_refresh_due = self.session.exchange_clock() is not None
                    except (ConnectionError, TimeoutError, OSError):
                        pass
        # Established connections the session lost so far, if it counts them
        # (``ingest_session.IngestSession``).
        losses = getattr(self.session, "connection_losses", None)
        lost = (type(losses) is int and type(self._seen_losses) is int
                and losses != self._seen_losses)
        self._seen_losses = losses
        if self.ring is not None:
            # Issue #16: a session that was up and is now down is the loss
            # (T0) that protects 10 minutes on each side of it.
            sample = ((exchange.local_receive_utc, exchange.local_receive_monotonic)
                      if clock.state == "online" else None)
            self.ring_status = self.ring.after_heartbeat(
                clock_sample=sample, authenticated=bool(self.session.authenticated),
                connected=connected, lost=lost, utc=self.utc, monotonic=self.monotonic)
        return heartbeat

    def close(self):
        try:
            self.capture.close()
        finally:
            try:
                self.session.close()
            finally:
                try:
                    if self.ring is not None:
                        self.ring.ring.close()
                finally:
                    self.store.close()
