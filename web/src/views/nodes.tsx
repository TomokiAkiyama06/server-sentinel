/**
 * The Owner's capture node view (Issue #440).
 *
 * The server answers `GET /api/monitoring/capture-nodes` (`OWNER_READ`) with
 * the capture ingest listener's state and every node known since this Main
 * Server start: its state and the fixed reason words of its latest heartbeat.
 * The Agent ring's `ring_storage_pressure` (recording capacity short) and
 * `ring_hard_stop` / `ring_reconfiguration_required` (recording stopped) are
 * called out above the list. There
 * is no node id, address, byte count or time to show, so nodes are numbered
 * in the server's order (degraded first). Loaded when the view opens and on
 * the refresh button only: no background sampling.
 */
import { useEffect, useState } from 'react';
import type { CaptureNodeHealth, CaptureNodesView, DashboardServices } from '../domain';
import type { Messages } from '../i18n';

const RING_REASONS = ['ring_hard_stop', 'ring_reconfiguration_required', 'ring_storage_pressure'] as const;

export function NodesBody({ view, t }: { view: CaptureNodesView; t: Messages }) {
  const ring = RING_REASONS.filter(reason => view.nodes.some(node => node.reasons.includes(reason)));
  return <section className="nodes-screen">
    <p className="muted" data-capture-listener={view.listener}>{t[`nodesListener_${view.listener}`]}</p>
    {ring.length > 0 && <section className="notice-inline notice-offline" role="alert" data-node-ring-alert="true">
      <strong>{t.nodesRingAlertTitle}</strong>
      {ring.map(reason => <p key={reason}>{t[`nodeReason_${reason}`]}</p>)}
    </section>}
    {view.nodes.length === 0 ? <p>{view.listener === 'disabled' ? t.nodesNotConfigured : t.nodesNone}</p>
      : <div className="source-grid">{view.nodes.map((node, index) => <NodeCard key={index} node={node}
          index={index} t={t} />)}</div>}
    <p className="muted">{t.nodesSinceStart}</p>
  </section>;
}

function NodeCard({ node, index, t }: { node: CaptureNodeHealth; index: number; t: Messages }) {
  return <article className="source-card" data-node-state={node.state}>
    <h2>{t.nodeLabel} {index + 1}</h2>
    <span className={`health health-${node.state}`}>{t[`nodeState_${node.state}`]}</span>
    {node.reasons.length > 0 ? <ul className="node-reasons">
      {node.reasons.map(reason => <li key={reason} data-node-reason={reason}
        className={RING_REASONS.some(item => item === reason) ? 'node-reason-ring' : undefined}>
        {t[`nodeReason_${reason}`]}</li>)}
    </ul> : node.state !== 'offline' && <p>{t.nodeNoReasons}</p>}
    {node.state === 'offline' && <p>{t.nodeOfflineNote}</p>}
  </article>;
}

type State = { state: 'loading' } | { state: 'ready'; view: CaptureNodesView } | { state: 'failed' };

export function NodesScreen({ services, t }: { services: DashboardServices; t: Messages }) {
  const [data, setData] = useState<State>({ state: 'loading' });
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    const load = services.loadCaptureNodes?.bind(services);
    if (!load) return;
    const controller = new AbortController();
    setData({ state: 'loading' });
    void (async () => {
      try {
        const view = await load(controller.signal);
        if (!controller.signal.aborted) setData({ state: 'ready', view });
      } catch {
        // Could not be checked: said so, never shown as "no nodes".
        if (!controller.signal.aborted) setData({ state: 'failed' });
      }
    })();
    return () => controller.abort();
  }, [services, attempt]);

  if (data.state === 'failed') return <section className="notice">
    <p role="alert">{t.nodesUnavailable}</p>
    <button type="button" className="primary" onClick={() => setAttempt(value => value + 1)}>{t.retry}</button>
  </section>;
  if (data.state === 'loading') return <p role="status">{t.checking}</p>;
  return <>
    <NodesBody view={data.view} t={t} />
    <button type="button" onClick={() => setAttempt(value => value + 1)}>{t.nodesRefresh}</button>
  </>;
}
