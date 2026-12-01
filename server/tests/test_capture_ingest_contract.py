"""Issue #14 (PR #401 review): the Main parses what the real Agent sends.

Every heartbeat here is produced by the Agent's own ``Agent.tick`` (the code
that builds the schema-1 heartbeat), with synthetic storage, capture and
session stand-ins, and is then parsed by the Main's ``parse_heartbeat``. A
change on either side that breaks the contract fails here. The Agent's
constructor (which checks a real runtime root) is skipped; ``tick`` is not.
"""
import json
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from uuid import UUID

from app.cameras.remote_agent.ingest_config import CaptureIngestLimits
from app.cameras.remote_agent.ingest_wire import parse_heartbeat


AGENT = str(Path(__file__).resolve().parents[2] / "agent")
NODE = UUID("00000000-0000-4000-8000-000000000001")
SOURCE = UUID("00000000-0000-4000-8000-000000000002")
agent = None


def setUpModule():
    # Issue #284: a module adds a path only while its tests run.
    global agent
    sys.path.insert(0, AGENT)
    unittest.addModuleCleanup(lambda: sys.path.remove(AGENT))
    from media_capture_agent import config, health, runtime, storage
    agent = SimpleNamespace(config=config, health=health, runtime=runtime, storage=storage)


class Store:
    def __init__(self, failure=None, stale=False):
        self.failure = failure
        self.device_numbers_stale = stale

    def check(self):
        if self.failure is not None:
            raise agent.storage.StorageRefused(self.failure)
        return 10 ** 9


class Capture:
    def __init__(self, *sources):
        self.sources = sources

    def poll(self):
        return self.sources


class Session:
    authenticated = True

    def __init__(self, exchange=None, unreachable=False):
        self.exchange = exchange
        self.unreachable = unreachable
        self.sent = []

    def exchange_clock(self):
        if self.unreachable:
            raise ConnectionError("synthetic")
        return self.exchange

    def send_heartbeat(self, heartbeat):
        self.sent.append(json.loads(json.dumps(heartbeat)))


def real_heartbeat(*, store=None, capture=None, session=None, ring_status=None):
    instance = agent.runtime.Agent.__new__(agent.runtime.Agent)
    if ring_status is not None:
        # Issue #440: the ring's state after the previous heartbeat.
        instance.ring_status = ring_status
    instance.settings = SimpleNamespace(
        node_id=NODE, safety_reserve_bytes=4096, clock_offset_limit_seconds=2,
        clock_uncertainty_limit_seconds=0.5, clock_step_limit_seconds=0.1)
    instance.store = store or Store()
    instance.capture = capture or Capture()
    instance.session = session or Session(agent.health.ClockExchange(
        1000.0, 5.0, 1000.01, 1000.011, 1000.02, 5.02))
    instance.utc = lambda: 1_800_000_000.0
    instance.monotonic = lambda: 12.5
    instance.sequence = 0
    heartbeat = instance.tick()
    # What the session client would send (the Agent's own JSON).
    return json.dumps(heartbeat).encode()


class AgentHeartbeatContractTests(unittest.TestCase):
    def test_a_healthy_node_with_a_camera(self):
        source = agent.health.SourceHealth(SOURCE, "online", "video_ready")
        parsed = parse_heartbeat(real_heartbeat(capture=Capture(source)))
        self.assertEqual((parsed.node_id, parsed.node_state, parsed.storage_state,
                          parsed.source_count), (NODE, "online", "online", 1))

    def test_storage_hard_stop_and_other_refusal_codes(self):
        for code in ("STORAGE_HARD_STOP", "media_root_readonly", "mount_identity_mismatch"):
            with self.subTest(code=code):
                parsed = parse_heartbeat(real_heartbeat(store=Store(failure=code)))
                self.assertEqual((parsed.node_state, parsed.storage_state, parsed.reasons),
                                 ("degraded", "failed", ("storage_unavailable",)))

    def test_renumbered_media_disk(self):
        parsed = parse_heartbeat(real_heartbeat(store=Store(stale=True)))
        self.assertEqual(parsed.storage_state, "degraded")
        self.assertIn("storage_device_numbers_stale", parsed.reasons)

    def test_ring_storage_pressure_and_hard_stop(self):
        # Issue #440: the Agent ring's storage states as fixed node reasons.
        for ring_status, reason, storage in (
                ({"state": "STORAGE_PRESSURE", "reason": "ordinary_capacity_exhausted",
                  "clock_trusted": True}, "ring_storage_pressure", "degraded"),
                ({"state": "STORAGE_HARD_STOP", "reason": "segment_write_refused_at_reserve",
                  "clock_trusted": True}, "ring_hard_stop", "failed"),
                ({"state": "STORAGE_HARD_STOP", "reason": "safety_reserve_unavailable",
                  "clock_trusted": False}, "ring_hard_stop", "failed")):
            with self.subTest(ring_status=ring_status):
                parsed = parse_heartbeat(real_heartbeat(ring_status=ring_status))
                self.assertEqual((parsed.node_state, parsed.storage_state, parsed.reasons),
                                 ("degraded", storage, (reason,)))
        # PR #441 review: a ring needing reconfiguration records nothing; it
        # is reported beside a ring storage state, never instead of it.
        parsed = parse_heartbeat(real_heartbeat(ring_status={
            "state": "STORAGE_HARD_STOP", "reason": "safety_reserve_unavailable",
            "reconfiguration_required": True, "clock_trusted": True}))
        self.assertEqual((parsed.node_state, parsed.storage_state, parsed.reasons),
                         ("degraded", "failed", ("ring_hard_stop", "ring_reconfiguration_required")))
        parsed = parse_heartbeat(real_heartbeat(ring_status={
            "state": "degraded", "reason": "ring_reconfiguration_required",
            "reconfiguration_required": True, "clock_trusted": True}))
        self.assertEqual((parsed.storage_state, parsed.reasons),
                         ("failed", ("ring_reconfiguration_required",)))
        healthy = parse_heartbeat(real_heartbeat(
            ring_status={"state": "healthy", "reason": "protection_ready", "clock_trusted": True}))
        self.assertEqual((healthy.node_state, healthy.storage_state), ("online", "online"))

    def test_a_main_without_the_ring_words_still_accepts_the_heartbeat(self):
        # Issue #440 compatibility: Main 0.4.0 (production) has the same
        # schema check but not the ring words. With its vocabulary the new
        # heartbeat is accepted, the words are kept as `other` and the node
        # and its storage are degraded; nothing is refused.
        from unittest import mock
        from app.cameras.remote_agent import ingest_wire
        main_0_4_0 = frozenset({
            "storage_unavailable", "storage_device_numbers_stale", "capture_unconfigured",
            "pairing_required", "main_unavailable", "clock_unavailable", "clock_invalid",
            "clock_step", "clock_uncertain", "clock_offset",
        })
        with mock.patch.object(ingest_wire, "KNOWN_NODE_REASONS", main_0_4_0):
            for state, storage in (("STORAGE_PRESSURE", "degraded"), ("STORAGE_HARD_STOP", "failed")):
                with self.subTest(state=state):
                    parsed = parse_heartbeat(real_heartbeat(
                        ring_status={"state": state, "reason": "synthetic", "clock_trusted": True}))
                    self.assertEqual((parsed.node_state, parsed.storage_state, parsed.reasons),
                                     ("degraded", storage, ("other",)))

    def test_unconfigured_capture_unreachable_main_and_clock_reasons(self):
        parsed = parse_heartbeat(real_heartbeat(
            capture=agent.runtime.UnconfiguredCapture(), session=Session(unreachable=True)))
        self.assertEqual(parsed.node_state, "degraded")
        self.assertTrue({"capture_unconfigured", "main_unavailable", "clock_unavailable"}
                        <= set(parsed.reasons))
        skewed = agent.health.ClockExchange(1000.0, 5.0, 1010.0, 1010.001, 1000.02, 5.02)
        self.assertIn("clock_offset",
                      parse_heartbeat(real_heartbeat(session=Session(skewed))).reasons)

    def test_every_source_state_and_reason(self):
        for state in sorted(agent.health.SOURCE_STATES):
            for reason in sorted(agent.health.SOURCE_REASONS):
                with self.subTest(state=state, reason=reason):
                    source = agent.health.SourceHealth(SOURCE, state, reason)
                    parse_heartbeat(real_heartbeat(capture=Capture(source)))

    def test_the_main_idle_timeout_covers_the_longest_agent_interval(self):
        # The heartbeat contract: Main closes a session after its idle timeout
        # without a frame, so it must allow several of the longest Agent
        # intervals plus time for a slow tick (storage check, clock exchange).
        longest = agent.config.MAXIMUM_HEARTBEAT_SECONDS
        idle = CaptureIngestLimits().idle_timeout_seconds
        self.assertGreaterEqual(idle, 3 * longest + 15)


if __name__ == "__main__":
    unittest.main()
