import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { compile } from './compile.mjs';

await compile('src/i18n.ts', 'build/i18n.mjs');
await compile('tests/nodes_entry.ts', 'build/nodes.mjs');
const { messages } = await import('../build/i18n.mjs');
const {
  ApiError, CAPTURE_NODES_PATH, NodesBody, captureListenerStates, captureNodeReasons, createDashboardServices,
  parseCaptureNodes,
} = await import('../build/nodes.mjs');

// Issue #440. Synthetic only: no deployment, node or person value.
const origin = 'https://server-sentinel.test';
const csrf = 'A'.repeat(42) + 'b';
const json = (value, status = 200) => new Response(JSON.stringify(value), { status, headers: { 'Content-Type': 'application/json' } });
const signal = () => new AbortController().signal;
const render = (element) => renderToStaticMarkup(element).replaceAll('&#x27;', "'").replaceAll('&quot;', '"');

function fake(routes) {
  const calls = [];
  const request = async (url, init) => {
    const parsed = new URL(url);
    const key = `${init.method} ${parsed.pathname}`;
    calls.push({ key, url: parsed, init });
    const answer = routes[key];
    if (!answer) return new Response('synthetic private detail', { status: 404 });
    return answer instanceof Response ? answer.clone() : answer;
  };
  return { calls, request };
}

async function signedIn(routes = {}) {
  const transport = fake({ 'GET /api/session': json({ csrf, role: 'owner', permissions: [] }), ...routes });
  const services = createDashboardServices(origin, transport.request);
  await services.loadSession(signal());
  return { services, calls: transport.calls };
}

const rejectsWith = (promise, code) => assert.rejects(promise, error => error instanceof ApiError && error.code === code);

test('the reason vocabulary matches the server', () => {
  // `server/app/cameras/remote_agent/ingest_wire.py` KNOWN_NODE_REASONS plus `other`.
  const source = readFileSync(new URL('../../server/app/cameras/remote_agent/ingest_wire.py', import.meta.url), 'utf8');
  const block = source.match(/KNOWN_NODE_REASONS = frozenset\(\{([^}]*)\}\)/);
  assert.ok(block);
  const server = [...block[1].matchAll(/"([a-z_]+)"/g)].map(match => match[1]);
  assert.deepEqual([...captureNodeReasons].sort(), [...server, 'other'].sort());
  assert.ok(captureNodeReasons.includes('ring_storage_pressure'));
  assert.ok(captureNodeReasons.includes('ring_hard_stop'));
  const monitoring = readFileSync(new URL('../../server/app/monitoring/capture_nodes.py', import.meta.url), 'utf8');
  const listeners = monitoring.match(/CAPTURE_LISTENER_STATES = frozenset\(\{([^}]*)\}\)/);
  assert.deepEqual([...captureListenerStates].sort(),
    [...listeners[1].matchAll(/"([a-z_]+)"/g)].map(match => match[1]).sort());
});

test('the view decodes fixed words only and fails closed on anything else', () => {
  const body = { listener: 'running', nodes: [
    { state: 'degraded', reasons: ['ring_hard_stop', 'storage_unavailable'] },
    { state: 'online', reasons: [] },
  ] };
  assert.deepEqual(parseCaptureNodes(body), body);
  // Only the documented fields are copied.
  assert.deepEqual(parseCaptureNodes({ listener: 'disabled', nodes: [], node_id: 'x' }),
    { listener: 'disabled', nodes: [] });
  assert.deepEqual(parseCaptureNodes({ listener: 'running', nodes: [{ state: 'online', reasons: [], node_id: 'x' }] }),
    { listener: 'running', nodes: [{ state: 'online', reasons: [] }] });
  const many = Array.from({ length: 65 }, () => ({ state: 'online', reasons: [] }));
  for (const value of [null, [], 'running', {}, { listener: 'running' }, { nodes: [] },
    { listener: 'listening', nodes: [] }, { listener: 'running', nodes: {} },
    { listener: 'running', nodes: [{ state: 'healthy', reasons: [] }] },
    { listener: 'running', nodes: [{ state: 'online' }] },
    { listener: 'running', nodes: [{ state: 'degraded', reasons: ['ordinary_capacity_exhausted'] }] },
    { listener: 'running', nodes: [{ state: 'degraded', reasons: ['ring_hard_stop', 'ring_hard_stop'] }] },
    { listener: 'running', nodes: [{ state: 'degraded', reasons: [1] }] },
    { listener: 'running', nodes: [null] }, { listener: 'running', nodes: many }]) {
    assert.throws(() => parseCaptureNodes(value),
      error => error instanceof ApiError && error.code === 'invalid_response', JSON.stringify(value)?.slice(0, 80));
  }
});

test('the provider reads the Owner route same-origin without CSRF and maps refusals', async () => {
  const route = `GET ${CAPTURE_NODES_PATH}`;
  assert.equal(CAPTURE_NODES_PATH, '/api/monitoring/capture-nodes');
  const { services, calls } = await signedIn({ [route]: json({ listener: 'running', nodes: [] }) });
  assert.deepEqual(await services.loadCaptureNodes(signal()), { listener: 'running', nodes: [] });
  const call = calls.find(item => item.key === route);
  assert.equal(call.url.search, '');
  assert.equal(call.init.credentials, 'same-origin');
  assert.equal(call.init.mode, 'same-origin');
  assert.equal(call.init.cache, 'no-store');
  assert.equal(call.init.redirect, 'error');
  assert.equal(call.init.headers['X-CSRF-Token'], undefined);
  assert.equal(call.init.body, undefined);
  await rejectsWith((await signedIn()).services.loadCaptureNodes(signal()), 'unauthorized');
  await rejectsWith((await signedIn({ [route]: json({}, 500) })).services.loadCaptureNodes(signal()), 'unavailable');
  await rejectsWith((await signedIn({ [route]: json({ listener: 'running', nodes: [{ state: 'x', reasons: [] }] }) }))
    .services.loadCaptureNodes(signal()), 'invalid_response');
});

test('ring pressure and hard stop are shown as recording capacity short and recording stopped', () => {
  for (const locale of ['ja', 'en']) {
    const t = messages[locale];
    const shown = render(createElement(NodesBody, { t, view: { listener: 'running', nodes: [
      { state: 'degraded', reasons: ['ring_hard_stop'] },
      { state: 'degraded', reasons: ['ring_storage_pressure', 'clock_offset'] },
      { state: 'online', reasons: [] },
    ] } }));
    assert.match(shown, /role="alert"/);
    assert.match(shown, /data-node-ring-alert="true"/);
    assert.ok(shown.includes(t.nodesRingAlertTitle), locale);
    assert.ok(shown.includes(t.nodeReason_ring_hard_stop), locale);
    assert.ok(shown.includes(t.nodeReason_ring_storage_pressure), locale);
    assert.ok(shown.includes(t.nodeReason_clock_offset), locale);
    assert.ok(shown.includes(t.nodesListener_running), locale);
    assert.match(shown, /data-node-reason="ring_hard_stop" class="node-reason-ring"/);
    assert.match(shown, /data-node-reason="clock_offset">/);
    assert.equal((shown.match(/data-node-state=/g) || []).length, 3);
    assert.ok(shown.includes(`${t.nodeLabel} 3`));
    assert.ok(shown.includes(t.nodeNoReasons));
  }
  assert.match(messages.ja.nodeReason_ring_storage_pressure, /^録画容量不足/);
  assert.match(messages.ja.nodeReason_ring_hard_stop, /^録画停止/);
  assert.match(messages.ja.nodeReason_ring_reconfiguration_required, /^録画停止/);
  assert.match(messages.en.nodeReason_ring_reconfiguration_required, /^Recording stopped/);
  for (const locale of ['ja', 'en']) {
    const t = messages[locale];
    const shown = render(createElement(NodesBody, { t, view: { listener: 'running', nodes: [
      { state: 'degraded', reasons: ['ring_reconfiguration_required'] }] } }));
    assert.match(shown, /data-node-ring-alert="true"/);
    assert.match(shown, /data-node-reason="ring_reconfiguration_required" class="node-reason-ring"/);
  }
  assert.match(messages.en.nodeReason_ring_storage_pressure, /^Recording capacity short/);
  assert.match(messages.en.nodeReason_ring_hard_stop, /^Recording stopped/);
});

test('no ring alert without a ring reason, and an empty or disabled listener is said so', () => {
  for (const locale of ['ja', 'en']) {
    const t = messages[locale];
    const quiet = render(createElement(NodesBody, { t, view: { listener: 'running', nodes: [
      { state: 'degraded', reasons: ['storage_unavailable'] }, { state: 'offline', reasons: ['main_unavailable'] },
    ] } }));
    assert.doesNotMatch(quiet, /role="alert"/);
    assert.ok(quiet.includes(t.nodeReason_storage_unavailable));
    assert.ok(quiet.includes(t.nodeOfflineNote));
    const none = render(createElement(NodesBody, { t, view: { listener: 'running', nodes: [] } }));
    assert.ok(none.includes(t.nodesNone));
    const disabled = render(createElement(NodesBody, { t, view: { listener: 'disabled', nodes: [] } }));
    assert.ok(disabled.includes(t.nodesListener_disabled));
    assert.ok(disabled.includes(t.nodesNotConfigured));
    assert.match(disabled, /data-capture-listener="disabled"/);
  }
});

test('every node text exists in both locales and states facts only', () => {
  const keys = ['nodesRingAlertTitle', 'nodesNone', 'nodesNotConfigured', 'nodesSinceStart', 'nodesUnavailable',
    'nodesRefresh', 'nodeLabel', 'nodeNoReasons', 'nodeOfflineNote',
    ...captureListenerStates.map(state => `nodesListener_${state}`),
    ...['online', 'degraded', 'offline'].map(state => `nodeState_${state}`),
    ...captureNodeReasons.map(reason => `nodeReason_${reason}`)];
  for (const locale of ['ja', 'en']) {
    for (const key of keys) {
      const text = messages[locale][key];
      assert.equal(typeof text, 'string', `${locale} ${key}`);
      assert.ok(text.length > 0);
      assert.doesNotMatch(text, /侵入|犯人|攻撃|盗難|intru|attack|culprit|theft/i);
      assert.doesNotMatch(text, /管理者|\bOwner\b/);
    }
  }
});
