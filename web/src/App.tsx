import { Component, useEffect, useState, type ReactNode } from 'react';
import { flushSync } from 'react-dom';
import { canVisit, deniedServices, parseWizard, views, type CameraSourceSummary, type DashboardServices, type RecordingSummary, type Session, type StorageSummary, type View, type WizardSnapshot, type WizardStatus, type WizardStepState } from './domain';
import { ApiError } from './api';
import { AccessScreen } from './access/screen';
import { CalibrationScreen } from './calibration/screen';
import { LiveScreen } from './dashboard/live';
import { CameraOfflineNotice, startOfflineNoticeSampling, type OfflineNoticeState } from './dashboard/offline_notice';
import { NotificationNotice, type NotificationNoticeState } from './dashboard/notification_notice';
import { messages, type Locale } from './i18n';
import { RecordingsView } from './recordings/view';
import { StorageView } from './setup/storage';
import { WizardView } from './setup/wizard';
import { MutationQueue } from './shared/mutations';
import { NodesScreen } from './views/nodes';
import { PresenceScreen } from './views/presence';
import { TimelineScreen } from './views/timeline';

type Access = { state: 'loading' | 'failed' } | Session;
export type Sources = { state: 'loading' | 'failed' | 'pending' } | { state: 'ready'; items: readonly CameraSourceSummary[] };
type Recordings = { state: 'loading' | 'failed' | 'pending' } | { state: 'ready'; items: readonly RecordingSummary[] };
/** One write whose server-side result is unknown.
 *
 *  A rejected write may still be applied by the server afterwards, and
 *  `DashboardServices` offers no operation id and no causal ordering between a
 *  write and a later read, so no list snapshot can prove what became of it.
 *  The marker therefore survives reloads and is only resolved by a terminal
 *  outcome the client actually observed — a later successful write to the same
 *  recording — or by the owner acknowledging that they checked. */
type WriteFailure = { id: string };
/** Drop a loaded snapshot so a pending reload cannot keep painting the old answer. */
const stale = <T extends { state: string }>(current: T) =>
  current.state === 'ready' ? { state: 'loading' as const } : current;
type Storage = { state: 'loading' | 'failed' | 'pending' } | { state: 'ready'; item: StorageSummary };
type Wizard = { state: 'loading' | 'failed' | 'pending' } | { state: 'ready'; item: WizardSnapshot };
/** Mutation subject for wizard transitions: one in flight at a time. */
const WIZARD_MUTATION = 'setup-wizard';

/** Deliberately no external reporter, error details, or automatic retry loop. */
class LocalBoundary extends Component<{ children: ReactNode; message: string }, { failed: boolean }> {
  state = { failed: false };
  static getDerivedStateFromError() { return { failed: true }; }
  render() {
    return this.state.failed ? <p role="alert">{this.props.message}</p> : this.props.children;
  }
}

function SourceCards({ t, items }: { t: typeof messages[Locale]; items: readonly CameraSourceSummary[] }) {
  return <>
    <p className="source-count">{t.sourceCount}: {items.length}</p>
    <div className="source-grid">{items.map(source => <article className="source-card" key={source.id} data-source-id={source.id}>
      <div className="source-icon" aria-hidden="true">▣</div><h2>{source.name}</h2><p>{t[source.source_type]}</p>
      <dl><dt>{t.role}</dt><dd>{source.role || t.unassigned}</dd></dl>
      <span className={`health health-${source.health}`}>{t[source.health]}</span>
      {!source.enabled && <span className="badge">{t.disabled}</span>}
    </article>)}</div>
    {items.length === 0 && <p>{t.noSources}</p>}
  </>;
}

/** The Owner's source inventory beside the calibration section: never
 *  silently absent while it loads or after it failed (PR #330 review). */
export function SourceInventory({ t, sources }: { t: typeof messages[Locale]; sources: Sources }) {
  return sources.state === 'ready' ? <SourceCards t={t} items={sources.items} />
    : sources.state === 'failed' ? <p role="alert">{t.sourcesUnavailable}</p>
    : <p role="status">{t.checking}</p>;
}

export function App({ services = deniedServices }: { services?: DashboardServices }) {
  const [locale, setLocale] = useState<Locale>('ja');
  const [access, setAccess] = useState<Access>({ state: 'loading' });
  const [sources, setSources] = useState<Sources>({ state: 'pending' });
  const [recordings, setRecordings] = useState<Recordings>({ state: 'pending' });
  const [storage, setStorage] = useState<Storage>({ state: 'pending' });
  const [wizard, setWizard] = useState<Wizard>({ state: 'pending' });
  const [offlineNotice, setOfflineNotice] = useState<OfflineNoticeState>({ state: 'pending' });
  const [notificationNotice, setNotificationNotice] = useState<NotificationNoticeState>({ state: 'pending' });
  const [wizardBusy, setWizardBusy] = useState(false);
  const [wizardFailed, setWizardFailed] = useState(false);
  const [view, setView] = useState<View>('overview');
  const [attempt, setAttempt] = useState(0);
  const [refresh, setRefresh] = useState(0);
  const [busy, setBusy] = useState<readonly string[]>([]);
  const [failures, setFailures] = useState<readonly WriteFailure[]>([]);
  const [mutations] = useState(() => new MutationQueue());
  const [loadedFor, setLoadedFor] = useState({ services, attempt });
  const [openedView, setOpenedView] = useState<View>('overview');
  const [signOut, setSignOut] = useState<'idle' | 'busy' | 'failed'>('idle');
  const t = messages[locale];

  // Replacing the provider or retrying must not paint the previous session's
  // data for even one commit, so the reset happens during render rather than in
  // a passive effect that runs after the browser already has the old rows.
  if (loadedFor.services !== services || loadedFor.attempt !== attempt) {
    setLoadedFor({ services, attempt });
    setAccess({ state: 'loading' });
    setSources({ state: 'pending' });
    setRecordings({ state: 'pending' });
    setStorage({ state: 'pending' });
    setWizard({ state: 'pending' });
    setOfflineNotice({ state: 'pending' });
    setNotificationNotice({ state: 'pending' });
    setWizardBusy(false);
    setWizardFailed(false);
    setView('overview');
    setBusy([]);
    setFailures([]);
    setSignOut('idle');
  }

  // Re-opening a screen must not paint the snapshot loaded last time while the
  // reload is still in flight, so the cached data is dropped during render
  // rather than in the passive effect that requests the new one.
  if (openedView !== view) {
    setOpenedView(view);
    if (view === 'recordings') setRecordings(stale);
    if (view === 'storage') setStorage(stale);
    if (view === 'setup') setWizard(stale);
  }

  useEffect(() => { document.documentElement.lang = locale; }, [locale]);
  useEffect(() => {
    const controller = new AbortController();
    setAccess({ state: 'loading' });
    setSources({ state: 'pending' });
    setRecordings({ state: 'pending' });
    setStorage({ state: 'pending' });
    setWizard({ state: 'pending' });
    setView('overview');
    void (async () => {
      try {
        const session = await services.loadSession(controller.signal);
        if (controller.signal.aborted) return;
        setAccess(session);
        // Owner-only metadata until the separate human authorization contract
        // defines which projections are available to invited viewers.
        if (session.state === 'allowed' && session.role === 'owner' && services.loadSources) {
          setSources({ state: 'loading' });
          try {
            const items = await services.loadSources(controller.signal);
            if (!controller.signal.aborted) setSources({ state: 'ready', items });
          } catch {
            if (!controller.signal.aborted) setSources({ state: 'failed' });
          }
        }
      } catch {
        if (!controller.signal.aborted) setAccess({ state: 'failed' });
      }
    })();
    return () => controller.abort();
  }, [services, attempt]);

  // Historical recording metadata follows `recordings:view`; the server repeats
  // the check and no client state can widen it.
  useEffect(() => {
    const loader = services.loadRecordings;
    // Recording coverage can change from active to gapped or interrupted after
    // sign-in. Re-opening the list must obtain the current server snapshot.
    if (!loader || access.state !== 'allowed' || !canVisit(access, 'recordings') || view !== 'recordings') return;
    const controller = new AbortController();
    setRecordings({ state: 'loading' });
    void (async () => {
      try {
        const items = await loader(controller.signal);
        // A snapshot is not an answer about a write whose outcome is unknown,
        // so loading the list never resolves a marker.
        if (!controller.signal.aborted) setRecordings({ state: 'ready', items });
      } catch {
        if (!controller.signal.aborted) setRecordings({ state: 'failed' });
      }
    })();
    return () => controller.abort();
  }, [services, access, refresh, view]);

  useEffect(() => {
    const loader = services.loadStorage;
    // This is operational state, not an immutable setup record. Load it only
    // for an owner actively opening Storage so re-entry samples current policy
    // and sticky backend faults instead of retaining an old healthy snapshot.
    if (!loader || access.state !== 'allowed' || access.role !== 'owner' || view !== 'storage') return;
    const controller = new AbortController();
    setStorage({ state: 'loading' });
    void (async () => {
      try {
        const item = await loader(controller.signal);
        if (!controller.signal.aborted) setStorage({ state: 'ready', item });
      } catch {
        if (!controller.signal.aborted) setStorage({ state: 'failed' });
      }
    })();
    return () => controller.abort();
  }, [services, access, refresh, view]);

  useEffect(() => {
    // Issue #301: whether a camera offline reaches the Owner is Owner-only
    // (the server refuses everyone else). Sampled once the session is loaded
    // and every CAMERA_OFFLINE_NOTICE_REFRESH_MS after each answer, shown on
    // every screen, so the notice does not depend on which screen the Owner
    // left open. Changing screens neither restarts nor abandons a sample. The
    // server reads it without an idle touch (Codex PR #388), so this
    // background poll never keeps an unattended session alive. A refresh
    // keeps the last answer until the next one arrives; a failed one replaces
    // it with the "could not be checked" line.
    const loader = services.loadCameraOfflineNotice;
    if (!loader || access.state !== 'allowed' || access.role !== 'owner') return;
    setOfflineNotice({ state: 'loading' });
    return startOfflineNoticeSampling(loader, setOfflineNotice);
  }, [services, access]);

  useEffect(() => {
    // Issue #301 follow-up: whether any Owner notification leaves the Main
    // Server (no Slack configured, or a delivery of this start failed).
    // Owner-only like the camera offline notice (the server refuses everyone
    // else), sampled the same way: once the session is loaded and every
    // CAMERA_OFFLINE_NOTICE_REFRESH_MS after each answer, without an idle
    // touch on the server, shown on every screen.
    const loader = services.loadNotificationNotice;
    if (!loader || access.state !== 'allowed' || access.role !== 'owner') return;
    setNotificationNotice({ state: 'loading' });
    return startOfflineNoticeSampling(loader, setNotificationNotice);
  }, [services, access]);

  useEffect(() => {
    // Wizard progress is Owner-only and loaded fresh whenever Setup opens, so a
    // resumed wizard shows the committed server state, not an earlier snapshot.
    if (!services.loadWizard || access.state !== 'allowed' || access.role !== 'owner' || view !== 'setup') return;
    const controller = new AbortController();
    setWizard({ state: 'loading' });
    void (async () => {
      try {
        const item = parseWizard(await services.loadWizard!(controller.signal));
        if (!controller.signal.aborted) setWizard({ state: 'ready', item });
      } catch {
        if (!controller.signal.aborted) setWizard({ state: 'failed' });
      }
    })();
    return () => controller.abort();
  }, [services, access, refresh, view]);

  useEffect(() => {
    setWizardBusy(false);
    setWizardFailed(false);
    setBusy(current => current.length ? [] : current);
    setFailures(current => current.length ? [] : current);
    return () => mutations.abortAll();
  }, [services, access, attempt, mutations]);

  const session: Session = access.state === 'allowed' ? access : { state: 'denied' };
  const endSession = services.signOut;
  // Ends only the caller's own session; the sign-in shell is the next step.
  const signOutAction = access.state === 'allowed' && endSession ? () => {
    if (signOut === 'busy') return;
    setSignOut('busy');
    void (async () => {
      try {
        await endSession(new AbortController().signal);
        window.location.replace('/');
      } catch (error) {
        // A refusal means this session is already gone: sign-in is next too.
        if (error instanceof ApiError && error.code === 'unauthorized') window.location.replace('/');
        else setSignOut('failed');
      }
    })();
  } : undefined;
  const selected = canVisit(session, view) ? view : 'overview';
  const hint = `${selected}Hint` as const;
  const star = services.starRecording;
  const remove = services.deleteRecording;
  const mutate = (id: string, run: (signal: AbortSignal) => Promise<void>) => {
    if (!mutations.start(id, run, outcome => {
      setBusy(mutations.pending);
      // A failed write is not a failed read: keep the loaded list and report
      // the write separately. An aborted mutation belongs to a replaced
      // session and is neither a result nor an error.
      // Per recording: one write succeeding never clears another's unknown
      // result, and an aborted write belongs to a replaced session.
      if (outcome === 'done') {
        // Drop the list in the same commit: a deleted row must not stay
        // interactive, and a star must not keep showing its previous state,
        // while the reload this triggers is still in flight.
        setRecordings(stale);
        setFailures(current => current.filter(failure => failure.id !== id));
        setRefresh(value => value + 1);
      } else if (outcome === 'failed') {
        setFailures(current => current.some(failure => failure.id === id) ? current : [...current, { id }]);
      }
    })) return;
    setBusy(mutations.pending);
  };
  // Owner-only star/delete; rendered only when the authorized provider exists.
  const actions = session.state === 'allowed' && session.role === 'owner' && star && remove ? {
    star: (recording: RecordingSummary) =>
      mutate(recording.id, signal => star(recording.id, !recording.starred, signal)),
    remove: (recording: RecordingSummary) => mutate(recording.id, signal => remove(recording.id, signal)),
  } : undefined;

  // Owner-only; rendered only when the authorized transition provider exists.
  // The server authorizes, audits and may refuse every transition. A refused
  // or unconfirmed write may still have been applied (or the revision was
  // stale), so the snapshot is reloaded rather than guessed.
  const wizardAction = session.state === 'allowed' && session.role === 'owner' && services.transitionWizard
    ? (state: WizardStepState, status: WizardStatus) => {
        let result: WizardSnapshot | undefined;
        const started = mutations.start(WIZARD_MUTATION, async signal => {
          result = parseWizard(await services.transitionWizard!(state.step, status, state.revision, signal));
        }, outcome => {
          setWizardBusy(mutations.has(WIZARD_MUTATION));
          if (outcome === 'done' && result) {
            const item = result;
            setWizardFailed(false);
            setWizard({ state: 'ready', item });
          } else if (outcome === 'failed') {
            setWizardFailed(true);
            setWizard(stale);
            setRefresh(value => value + 1);
          }
        });
        if (started) setWizardBusy(true);
      }
    : undefined;

  return <div className="shell">
    <a className="skip-link" href="#main">{t.skip}</a>
    <header className="header">
      <div className="brand"><span className="brand-symbol" aria-hidden="true">S</span><div><strong>ServerSentinel</strong><p>{t.tagline}</p></div></div>
      <label className="language">{t.language}<select value={locale} onChange={event => setLocale(event.target.value as Locale)}>
        <option value="ja">日本語</option><option value="en">English</option>
      </select></label>
      {signOutAction && <button type="button" className="sign-out" disabled={signOut === 'busy'} onClick={signOutAction}>{t.signOut}</button>}
    </header>
    <div className="workspace">
      <nav aria-label={t.navigation} className="navigation">
        {views.map(item => <button key={item} type="button" disabled={!canVisit(session, item)}
          aria-current={selected === item && session.state === 'allowed' ? 'page' : undefined}
          onClick={() => setView(item)}>{t[item]}</button>)}
      </nav>
      <main id="main" tabIndex={-1}>
        <LocalBoundary message={t.failed}>
          {access.state === 'loading' && <section className="notice" role="status"><h1>{t.checking}</h1></section>}
          {access.state === 'denied' && <section className="notice"><span className="eyebrow">ServerSentinel</span><h1>{t.deniedTitle}</h1><p>{t.denied}</p><p className="muted">{t.privateGate}</p>{services.signOut && <p><a href="/">{t.signInAgain}</a></p>}</section>}
          {access.state === 'failed' && <section className="notice" role="alert"><h1>{t.failedTitle}</h1><p>{t.failed}</p><button className="primary" onClick={() => setAttempt(value => value + 1)}>{t.retry}</button></section>}
          {access.state === 'allowed' && <>
            {signOut === 'failed' && <p role="alert" className="notice-inline">{t.signOutFailed}</p>}
            {access.role === 'owner' && <NotificationNotice t={t} notice={notificationNotice} />}
            {access.role === 'owner' && <CameraOfflineNotice t={t} notice={offlineNotice} />}
            <div className="page-heading"><div><span className="eyebrow">{t[access.role]}</span><h1>{t[selected]}</h1><p>{t[hint]}</p></div><span className="badge">{t.pending}</span></div>
            {selected === 'live' && canVisit(session, 'live') ? <LiveScreen services={services} t={t} />
              : selected === 'timeline' && canVisit(session, 'timeline') ? <TimelineScreen services={services} t={t} />
              : selected === 'presence' && access.role === 'owner' ? <PresenceScreen services={services} t={t} />
              : selected === 'access' && access.role === 'owner' ? <AccessScreen services={services} t={t} />
              : selected === 'nodes' && access.role === 'owner' && services.loadCaptureNodes
                ? <NodesScreen services={services} t={t} />
                : selected === 'sources' && access.role === 'owner' && services.loadSceneCalibration ? <>
              {/* Issue #205: the Owner's scene calibration lives with the sources. */}
              {/* The inventory keeps its own loading and failure states (Codex P2). */}
              {services.loadSources && <SourceInventory t={t} sources={sources} />}
              <CalibrationScreen services={services} t={t} />
            </> : selected === 'sources' && access.role === 'owner' && sources.state === 'ready'
              ? <SourceCards t={t} items={sources.items} />
              : selected === 'sources' && sources.state === 'failed' ? <p role="alert">{t.sourcesUnavailable}</p>
              : selected === 'sources' && sources.state === 'loading' ? <p role="status">{t.checking}</p>
              : selected === 'recordings' && recordings.state === 'ready'
                ? <RecordingsView t={t} recordings={recordings.items} owner={access.role === 'owner'} actions={actions} busy={busy}
                    failedWrites={failures.map(failure => failure.id)}
                    onReload={() => { setRecordings(stale); setRefresh(value => value + 1); }}
                    onDismiss={() => setFailures([])} />
                : selected === 'recordings' && recordings.state === 'failed'
                  ? <section className="notice" role="alert"><p>{t.recordingsUnavailable}</p>
                    {failures.length > 0 && <p data-write-failed="true">{t.actionFailed}</p>}
                    <button className="primary" onClick={() => setRefresh(value => value + 1)}>{t.retry}</button></section>
                  : selected === 'recordings' && recordings.state === 'loading' ? <p role="status">{t.checking}</p>
                    : selected === 'setup' && access.role === 'owner' && wizard.state === 'ready'
                      ? <WizardView t={t} snapshot={wizard.item} onTransition={wizardAction} busy={wizardBusy} failed={wizardFailed} />
                    : selected === 'setup' && wizard.state === 'failed'
                      ? <section className="notice" role="alert"><p>{t.wizardUnavailable}</p>
                        {wizardFailed && <p data-wizard-failed="true">{t.wizardActionFailed}</p>}
                        <button className="primary" onClick={() => setRefresh(value => value + 1)}>{t.retry}</button></section>
                    : selected === 'setup' && wizard.state === 'loading' ? <p role="status">{t.checking}</p>
                    : selected === 'storage' && access.role === 'owner' && storage.state === 'ready'
                      ? <StorageView t={t} storage={storage.item} onRefresh={() => {
                          flushSync(() => setStorage(stale));
                          setRefresh(value => value + 1);
                        }} />
                      : selected === 'storage' && storage.state === 'failed'
                        ? <section className="notice" role="alert"><p>{t.storageUnavailable}</p><button className="primary" onClick={() => setRefresh(value => value + 1)}>{t.retry}</button></section>
                        : selected === 'storage' && storage.state === 'loading' ? <p role="status">{t.checking}</p>
                          : <section className="placeholder"><span className="placeholder-mark" aria-hidden="true">◇</span><h2>{t[selected]}</h2><p>{t.foundation}</p></section>}
          </>}
        </LocalBoundary>
      </main>
    </div>
  </div>;
}
