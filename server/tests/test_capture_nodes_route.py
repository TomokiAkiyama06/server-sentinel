"""Issue #440: the Owner's capture node view.

``GET /api/monitoring/capture-nodes`` (``OWNER_READ``) shows the capture
ingest listener's state and every known node's state and fixed reason words,
among them the Agent ring's ``ring_storage_pressure`` / ``ring_hard_stop``.
Synthetic only: software authenticators, a temporary SQLite database, the
in-process ASGI driver of ``test_human_surface`` and synthetic node UUIDs.
Mock only: no camera, Agent, browser, proxy, Tailscale or real authenticator
is involved.
"""

from unittest import TestCase
from uuid import UUID

from app.auth.human_surface import (
    ADMIN_PRINCIPALS_PATH, CAPTURE_NODES_PATH, NOTIFICATION_NOTICE_PATH, SESSION_PATH,
    HumanAccessUnavailable, match_route,
)
from app.auth.model import Permission
from app.auth.store import Requirement
from app.cameras.remote_agent.ingest_wire import KNOWN_NODE_REASONS, OTHER_REASON
from app.monitoring.capture_nodes import (
    CAPTURE_LISTENER_STATES, MAXIMUM_OVERVIEW_NODES, CaptureNodeOverview, capture_node_overview,
)

from tests.test_camera_offline_notice_route import Reader
from tests.test_human_admin_routes import AdminRouteFixture
from tests.test_human_gated_authorization import GENERIC
from tests.test_human_surface import payload, status


NODE_A = UUID("00000000-0000-4000-8000-0000000000a1")
NODE_B = UUID("00000000-0000-4000-8000-0000000000b2")
NODE_C = UUID("00000000-0000-4000-8000-0000000000c3")


def overview(listener="running", nodes=()):
    return capture_node_overview(listener, nodes)


class CaptureNodesRouteTests(AdminRouteFixture):
    async def asyncSetUp(self):
        await super().asyncSetUp()
        self.reader = Reader(overview())
        self.access.attach_capture_nodes(self.reader)

    async def read(self, **options):
        return await self.admin("GET", CAPTURE_NODES_PATH, csrf=None, **options)

    async def test_route_table_entry(self):
        path = CAPTURE_NODES_PATH
        self.assertEqual("/api/monitoring/capture-nodes", path)
        route = match_route({"method": "GET", "path": path, "raw_path": path.encode()})
        self.assertEqual((Requirement.OWNER_READ, False, False, 0),
                         (route.requirement, route.mutating, route.csrf, route.body_limit))
        for method in ("POST", "PUT", "DELETE"):
            self.assertIsNone(match_route({"method": method, "path": path, "raw_path": path.encode()}))
        for other in (path + "/", path + f"/{NODE_A}", "/api/monitoring/capture-node"):
            self.assertIsNone(match_route({"method": "GET", "path": other, "raw_path": other.encode()}))

    async def test_the_owner_reads_states_and_fixed_reasons_without_node_ids(self):
        self.reader.value = overview("running", (
            (NODE_A, "online", ()),
            (NODE_B, "degraded", ("ring_storage_pressure",)),
            (NODE_C, "degraded", ("storage_unavailable", "ring_hard_stop")),
        ))
        result = await self.read()
        self.assertEqual(200, status(result))
        self.assertEqual({"listener": "running", "nodes": [
            {"state": "degraded", "reasons": ["ring_storage_pressure"]},
            {"state": "degraded", "reasons": ["storage_unavailable", "ring_hard_stop"]},
            {"state": "online", "reasons": []},
        ]}, payload(result))
        body = str(payload(result))
        for node in (NODE_A, NODE_B, NODE_C):
            self.assertNotIn(str(node), body)

    async def test_a_deployment_without_capture_ingest_reads_disabled(self):
        self.reader.value = overview("disabled")
        self.assertEqual({"listener": "disabled", "nodes": []}, payload(await self.read()))

    async def test_non_owner_sessions_are_refused_before_the_reader(self):
        cookies = {"live:view only": self.target_cookie, "no session": None}
        for name, permissions in (("recordings:view only", (Permission.RECORDINGS_VIEW,)),
                                  ("both permissions", (Permission.LIVE_VIEW, Permission.RECORDINGS_VIEW))):
            _, key, _ = self.enroll(permissions)
            cookies[name] = await self.sign_in(key)
        revoked, revoked_key, _ = self.enroll((Permission.LIVE_VIEW, Permission.RECORDINGS_VIEW))
        cookies["revoked"] = await self.sign_in(revoked_key)
        self.assertEqual(204, status(await self.admin(
            "POST", f"{ADMIN_PRINCIPALS_PATH}/{revoked.id}/revoke", {})))
        for name, cookie in cookies.items():
            with self.subTest(name):
                self.assertEqual(GENERIC, await self.read(cookie=cookie))
        self.assertEqual(0, self.reader.calls)
        self.assertEqual(200, status(await self.admin("GET", SESSION_PATH, csrf=None,
                                                      cookie=cookies["both permissions"])))

    async def test_a_stale_owner_is_still_served(self):
        # OWNER_READ: no fresh user verification is required to see it.
        self.elapse(minutes=6)
        self.assertEqual(200, status(await self.read()))

    async def test_closed_access_is_refused_before_the_reader(self):
        self.close_access()
        self.assertEqual(GENERIC, await self.read())
        self.assertEqual(0, self.reader.calls)

    async def test_a_failing_or_invalid_reader_answer_is_never_a_guessed_one(self):
        forged = object.__new__(CaptureNodeOverview)
        object.__setattr__(forged, "listener", "running")
        object.__setattr__(forged, "nodes", (("degraded", ("free text from a node",)),))
        bad_state = object.__new__(CaptureNodeOverview)
        object.__setattr__(bad_state, "listener", "running")
        object.__setattr__(bad_state, "nodes", (("healthy", ()),))
        bad_listener = object.__new__(CaptureNodeOverview)
        object.__setattr__(bad_listener, "listener", "listening")
        object.__setattr__(bad_listener, "nodes", ())
        for value in (RuntimeError("synthetic"), None, "running", {"listener": "running", "nodes": []},
                      forged, bad_state, bad_listener):
            with self.subTest(value=value):
                self.reader.value = value
                self.assertEqual(GENERIC, await self.read())

    async def test_the_route_takes_no_query(self):
        self.assertEqual(GENERIC, await self.read(query=b"node=1"))
        self.assertEqual(0, self.reader.calls)

    async def test_the_notices_stay_separate(self):
        self.assertIsNone(self.access.notification_notice)
        self.assertEqual(GENERIC, await self.admin("GET", NOTIFICATION_NOTICE_PATH, csrf=None))

    async def test_attach_refuses_anything_but_one_reader(self):
        with self.assertRaises(HumanAccessUnavailable):
            self.access.attach_capture_nodes(object())
        with self.assertRaises(HumanAccessUnavailable):
            self.access.attach_capture_nodes(Reader())
        self.access.attach_capture_nodes(self.reader)
        self.assertIs(self.reader, self.access.capture_nodes)


class WithoutReaderTests(AdminRouteFixture):
    async def test_without_a_reader_the_route_is_the_generic_denial(self):
        self.assertIsNone(self.access.capture_nodes)
        self.assertEqual(GENERIC, await self.admin("GET", CAPTURE_NODES_PATH, csrf=None))


class CaptureNodeOverviewTests(TestCase):
    def test_every_listener_state_and_known_reason_is_accepted(self):
        for listener in sorted(CAPTURE_LISTENER_STATES):
            self.assertEqual(listener, overview(listener).listener)
        reasons = tuple(sorted(KNOWN_NODE_REASONS | {OTHER_REASON}))
        self.assertIn("ring_storage_pressure", reasons)
        self.assertIn("ring_hard_stop", reasons)
        self.assertEqual(overview(nodes=((NODE_A, "degraded", reasons),)).nodes,
                         (("degraded", reasons),))

    def test_nodes_are_sorted_degraded_offline_online_and_lose_their_id(self):
        result = overview(nodes=((NODE_A, "online", ()), (NODE_B, "offline", ("main_unavailable",)),
                                 (NODE_C, "degraded", ("ring_hard_stop",))))
        self.assertEqual(result.nodes, (("degraded", ("ring_hard_stop",)),
                                        ("offline", ("main_unavailable",)), ("online", ())))
        self.assertNotIn(str(NODE_A), repr(result))

    def test_anything_outside_the_vocabulary_is_refused(self):
        for listener, nodes in (
                ("listening", ()), (None, ()),
                ("running", ((NODE_A, "healthy", ()),)),
                ("running", ((NODE_A, "degraded", ("ordinary_capacity_exhausted",)),)),
                ("running", ((NODE_A, "degraded", ("ring_hard_stop", "ring_hard_stop")),)),
                ("running", ((NODE_A, "degraded", (1,)),)),
                ("running", tuple((NODE_A, "online", ()) for _ in range(MAXIMUM_OVERVIEW_NODES + 1)))):
            with self.subTest(listener=listener, nodes=nodes[:1]):
                with self.assertRaises(ValueError):
                    capture_node_overview(listener, nodes)
