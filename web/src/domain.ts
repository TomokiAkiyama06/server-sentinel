/** UI projections only: authoritative identity/permissions remain server-side. */
export type Permission = 'live:view' | 'recordings:view';
export type Session =
  | { state: 'denied' }
  | { state: 'allowed'; role: 'owner' | 'viewer'; permissions: readonly Permission[] };

export type CameraHealth = 'online' | 'degraded' | 'offline' | 'manual_intervention_required';
export interface CameraSourceSummary {
  id: string;
  name: string;
  source_type: 'local_uvc' | 'remote_agent';
  role: string | null;
  enabled: boolean;
  health: CameraHealth;
}

/** `manual` has no event_id in RecordingStore; ordinary/critical event rows do. */
// These are UI projections, not a mirror of a backend payload: no route serves
// them yet (#10). Fields marked "derived" have no column or attribute of that
// name; an adapter must compute or join them. See web/README.md for the audit.
export type RecordingKind = 'event' | 'manual' | 'critical';
export type RecordingStatus = 'active' | 'complete' | 'gapped' | 'interrupted';
export interface RecordingSummary {
  id: string;
  source_id: string;
  /** Derived: joined from the camera registry, not a `recordings` column. */
  source_name: string;
  /** Derived: no `event_id` is manual, the `critical` flag is critical evidence. */
  kind: RecordingKind;
  /** Store coverage state; `gapped` and `interrupted` are never presented as complete. */
  status: RecordingStatus;
  start_ms: number;
  /** Derived from `start_ms` and `ended_ms`; the store keeps no duration. */
  duration_ms: number;
  /** Derived: summed from the linked `recording_segments.byte_length`. */
  size_bytes: number;
  starred: boolean;
  /** Derived from `ended_ms` and `RetentionPeriods.recording_days`. `null`
   *  means the owner starred it and it never auto-deletes. */
  retention_days_left: number | null;
}

export const storageStates = ['NORMAL', 'STORAGE_PRESSURE', 'STORAGE_HARD_STOP'] as const;
export type StorageState = typeof storageStates[number];

export interface StorageSummary {
  state: StorageState;
  recording_bytes: number;
  starred_bytes: number;
  /** Bytes reserved by in-flight recording writes; unavailable until released. */
  reserved_bytes: number;
  available_bytes: number;
  hard_reserve_bytes: number;
  recording_limit_bytes: number;
  critical_allowance_bytes: number;
  /** `RetentionPeriods.recording_days` (renamed). */
  recording_retention_days: number;
  /** `RetentionPeriods.audit_days` (renamed). */
  audit_retention_days: number;
  /** Agent-owned protected incidents; a separate lifecycle Main retention never
   *  shortens. No Main-server field supplies this today: the 60-day default is
   *  documented policy (agent/storage/README.md) and Plan 9A owns it. */
  agent_incident_retention_days: number;
  /** `SlackDelivery.configured` (renamed). */
  slack_configured: boolean;
  /** Derived: formatted from the daily scheduler's hour, minute and zone. */
  daily_summary_local_time: string;
  // Sticky backend faults. A recovered state never hides a lost audit record,
  // an unfinished cleanup, or a notification that was never delivered.
  /** `StorageStatus.audit_delivery_failed`. */
  audit_delivery_failed: boolean;
  /** `StorageStatus.cleanup_failed`. */
  cleanup_failed: boolean;
  /** `NotificationService.delivery_failed` (renamed for this payload). */
  notification_delivery_failed: boolean;
  /** `NotificationService.local_delivery_failed` (renamed for this payload). */
  notification_log_failed: boolean;
}

/** A Camera Source a `live:view` principal may watch (`GET /api/live/sources`).
 *  Current state only: no history, device path, serial or node detail. */
export interface LiveSource {
  id: string;
  name: string;
  /** Absent when the server does not report it; never guessed as online. */
  health: CameraHealth | null;
}

/** One frame of the interim frame-pull transport (#205 CP-4/CP-5). */
export interface LiveFrame {
  /** Strictly increasing per viewer session (`X-Frame-Sequence`). */
  sequence: number;
  /** A JPEG body; decoded only into a canvas, never offered as a file. */
  data: Blob;
}

/** A granted viewer session (`POST /api/live/sessions`). */
export interface LiveGrant {
  sessionId: string;
  /** The server's minimum frame spacing, or `null` when absent or implausible. */
  frameIntervalMs: number | null;
}

/** One credential in the Owner's access inventory (A1). Credential-scoped: a
 *  synced passkey is one credential that may live on several of its owner's
 *  devices, so nothing here names or counts a device. */
export interface AccessCredential {
  /** Random server handle (never the WebAuthn credential id); used only to
   *  address a revocation, never rendered. */
  handle: string;
  /** The hint entered at registration, not a device name. */
  label: string | null;
  status: 'active' | 'revoked' | 'inconsistent';
  inconsistency_reason: 'backup_eligibility_changed' | null;
  backup_eligible: boolean;
  /** As of the latest sign-in; it can change after registration. */
  backup_state: boolean;
  /** ISO 8601 UTC strings, as the server sent them. */
  created_at: string;
  last_used_at: string | null;
  revoked_at: string | null;
}

/** One person in the Owner's access inventory (A1, `GET /api/admin/principals`).
 *  The server sends no proxy (Tailscale) identity (Owner decision D14), and
 *  the parser copies only these fields, so none can reach the screen. */
export interface AccessPrincipal {
  id: string;
  display_name: string;
  role: 'owner' | 'invited_user';
  status: 'invited' | 'active' | 'revoked';
  created_at: string;
  revoked_at: string | null;
  permissions: readonly Permission[];
  invitation: { pending: boolean; expires_at: string | null };
  credentials: readonly AccessCredential[];
}

/** A freshly issued invitation code (A2 / A3). The response is the only place
 *  the server ever shows it; the client holds it in memory only. */
export interface IssuedInvitation {
  code: string;
  expires_at: string;
}

/** Where the scene calibration in use came from (Issue #205). `restart_reacquired`:
 *  taken again from the camera after a Main restart without the Owner (Owner
 *  decision 2026-10-22, option A), so not confirmed by the Owner. */
export type CalibrationOrigin = 'none' | 'owner' | 'restart_reacquired';
export type CalibrationPhase = 'idle' | 'acquiring' | 'reacquire_pending';
/** The server's fixed refusals (`CalibrationRefused.REASONS`). */
export const calibrationReasons = ['busy', 'unavailable', 'geometry_unsupported', 'no_frame', 'quality_insufficient',
  'cancelled', 'scene_unsuitable', 'template_unconfigured', 'history_unavailable', 'reader_changed',
  'calibration_missing'] as const;
export type CalibrationReason = typeof calibrationReasons[number];
export type SceneDetectionState = 'active' | 'inactive' | 'degraded';

/** One source in the Owner's scene calibration status (`GET /api/scene/calibration`).
 *  Value-free: no image, digest, polygon or policy reaches the browser. */
export interface SceneCalibrationSource {
  source_id: string;
  origin: CalibrationOrigin;
  version: number | null;
  /** ISO 8601 UTC, as the server sent it. */
  calibrated_at: string | null;
  phase: CalibrationPhase;
  failure: CalibrationReason | null;
  /** The deployment configures a calibration template for this source. */
  owner_calibration_available: boolean;
  /** The calibration history could not be read: whether one is stored is unknown (Issue #377). */
  history_unknown: boolean;
  /** None is in use (`origin: none`) but one is known to be stored, also while acquiring (Issue #382). */
  stored_known: boolean;
  detection: SceneDetectionState;
  /** The scene runtime's fixed reason code, shown as a diagnostic only. */
  detection_reason: string;
}

/** The answer to one Owner calibration (`POST /api/scene/sources/<id>/calibration`). */
export type CalibrationResult =
  | { outcome: 'calibrated'; version: number; calibrated_at: string }
  | { outcome: 'refused'; reason: CalibrationReason };

/** Why a current camera offline condition is not notified outside the dashboard
 *  (Issues #301, #394). */
export type CameraOfflineCause = 'not_configured' | 'delivery_failed';

/** Why the Owner's notifications may not leave the Main Server at all (Issue
 *  #301 follow-up): no notification destination (Slack) is configured, or
 *  Slack is configured and a delivery of this Main Server start did not
 *  reach it. */
export type NotificationCause = 'not_configured' | 'delivery_failed';

/** The capture ingest listener's state word (Issue #440): `disabled` without a
 *  `capture_ingest` deployment section. */
export const captureListenerStates = ['disabled', 'starting', 'running', 'unavailable', 'stopped'] as const;
export type CaptureListenerState = typeof captureListenerStates[number];
export const captureNodeStates = ['online', 'degraded', 'offline'] as const;
export type CaptureNodeState = typeof captureNodeStates[number];
/** The Main's fixed node reason vocabulary (`ingest_wire.KNOWN_NODE_REASONS`
 *  plus `other`). `ring_storage_pressure` / `ring_hard_stop` are the Agent
 *  ring's STORAGE_PRESSURE / STORAGE_HARD_STOP and `ring_reconfiguration_required`
 *  a ring that records nothing until it is reconfigured (Issue #440). */
export const captureNodeReasons = ['storage_unavailable', 'storage_device_numbers_stale',
  'ring_storage_pressure', 'ring_hard_stop', 'ring_reconfiguration_required', 'capture_unconfigured', 'pairing_required',
  'main_unavailable', 'clock_unavailable', 'clock_invalid', 'clock_step', 'clock_uncertain',
  'clock_offset', 'other'] as const;
export type CaptureNodeReason = typeof captureNodeReasons[number];
/** One known capture node: no node id, address, byte count or time. */
export interface CaptureNodeHealth {
  state: CaptureNodeState;
  reasons: readonly CaptureNodeReason[];
}
/** `GET /api/monitoring/capture-nodes` (`OWNER_READ`, Issue #440). */
export interface CaptureNodesView {
  listener: CaptureListenerState;
  nodes: readonly CaptureNodeHealth[];
}

export interface DashboardServices {
  loadSession(signal: AbortSignal): Promise<Session>;
  /** Owner access administration (Issue #10 phase 2 S4b routes A1-A6). The
   *  server authorizes every call; a change made with a stale user
   *  verification rejects with `ApiError('step_up_required')` and changed
   *  nothing, every other refusal with `ApiError('unauthorized')`. */
  loadPrincipals?(signal: AbortSignal): Promise<readonly AccessPrincipal[]>;
  invitePrincipal?(displayName: string, permissions: readonly Permission[],
    signal: AbortSignal): Promise<IssuedInvitation & { principal_id: string }>;
  reissueInvitation?(principalId: string, signal: AbortSignal): Promise<IssuedInvitation>;
  changePermission?(principalId: string, permission: Permission, granted: boolean, signal: AbortSignal): Promise<void>;
  revokePrincipal?(principalId: string, signal: AbortSignal): Promise<void>;
  revokeCredential?(principalId: string, handle: string, signal: AbortSignal): Promise<void>;
  /** The Owner's scene calibration (Issue #205), shown on the Sources view.
   *  A calibration made with a stale user verification rejects with
   *  `ApiError('step_up_required')` and changed nothing. */
  loadSceneCalibration?(signal: AbortSignal): Promise<readonly SceneCalibrationSource[]>;
  calibrateSource?(sourceId: string, signal: AbortSignal): Promise<CalibrationResult>;
  /** The Owner's camera offline notice (Issues #301, #394, `GET /api/monitoring/camera-offline`):
   *  while a camera offline condition the Owner would be notified of is
   *  current, why it does not leave the Main Server — `'not_configured'` (no
   *  Slack) or `'delivery_failed'` (Slack configured, the latest alert of a
   *  currently offline camera did not reach it); `null` otherwise. */
  loadCameraOfflineNotice?(signal: AbortSignal): Promise<CameraOfflineCause | null>;
  /** The Owner's notification destination notice (Issue #301 follow-up,
   *  `GET /api/monitoring/notifications`): `'not_configured'` (no Slack: no
   *  Owner notification leaves the Main Server) or `'delivery_failed'` (Slack
   *  configured, a delivery since this Main Server start did not reach it);
   *  `null` otherwise. */
  loadNotificationNotice?(signal: AbortSignal): Promise<NotificationCause | null>;
  /** The Owner's capture node view (Issue #440, `GET /api/monitoring/capture-nodes`):
   *  the ingest listener's state and every node known since this Main Server
   *  start, with its state and fixed reason words. */
  loadCaptureNodes?(signal: AbortSignal): Promise<CaptureNodesView>;
  /** The Owner's step-up ceremony (S3): a fresh user-verified assertion of
   *  this session's own passkey. Resolves only when the server accepted it. */
  stepUp?(signal: AbortSignal): Promise<void>;
  /** End the caller's own session (`POST /api/auth/sign-out`, CSRF). */
  signOut?(signal: AbortSignal): Promise<void>;
  /** Live view (`live:view`; the server repeats every check). A refusal of
   *  any of these rejects with `ApiError('unauthorized')`. */
  loadLiveSources?(signal: AbortSignal): Promise<readonly LiveSource[]>;
  openLiveSession?(sourceId: string, signal: AbortSignal): Promise<LiveGrant>;
  /** True shortly after this page sent a close (an open refusal may be the
   *  server still releasing that slot). */
  liveClosedRecently?(): boolean;
  /** `null`: no frame newer than `after` yet (`204`). */
  readLiveFrame?(sessionId: string, after: number, signal: AbortSignal): Promise<LiveFrame | null>;
  /** Best effort and fire-and-forget: it must also work while the page unloads. */
  closeLiveSession?(sessionId: string): void;
  loadSources?(signal: AbortSignal): Promise<readonly CameraSourceSummary[]>;
  loadTimeline?(signal: AbortSignal, after?: TimelineCursor | null): Promise<TimelinePage>;
  loadPresence?(signal: AbortSignal): Promise<PresenceReport>;
  cancelPresenceOverride?(signal: AbortSignal): Promise<PresenceReport>;
  loadRecordings?(signal: AbortSignal): Promise<readonly RecordingSummary[]>;
  loadStorage?(signal: AbortSignal): Promise<StorageSummary>;
  starRecording?(id: string, starred: boolean, signal: AbortSignal): Promise<void>;
  deleteRecording?(id: string, signal: AbortSignal): Promise<void>;
  /** Owner-only first-run wizard progress (no route serves it yet, #48/#10). */
  loadWizard?(signal: AbortSignal): Promise<WizardSnapshot>;
  /** One compare-and-swap transition; the server audits it and may refuse it. */
  transitionWizard?(step: WizardStep, status: WizardStatus, expectedRevision: number,
    signal: AbortSignal): Promise<WizardSnapshot>;
}

// No URL/query/localStorage switch can grant a production session. #10 must
// supply a server-validated provider before human data is integrated.
export const deniedServices: DashboardServices = {
  async loadSession() { return { state: 'denied' }; },
};

export const views = ['overview', 'setup', 'sources', 'nodes', 'live', 'recordings', 'timeline', 'presence', 'access', 'storage'] as const;
export type View = typeof views[number];

export function canVisit(session: Session, view: View): boolean {
  if (session.state !== 'allowed') return false;
  if (session.role === 'owner') return true;
  if (view === 'overview') return true;
  if (view === 'live') return session.permissions.includes('live:view');
  // Historical timeline/events stay with recordings:view; presence stays owner-only.
  if (view === 'recordings' || view === 'timeline') return session.permissions.includes('recordings:view');
  // Setup, storage, retention and notification settings stay owner-only; no
  // viewer permission grants them, and the server repeats this check.
  return false;
}

export type ObservationKind = 'person' | 'motion' | 'owner_entry' | 'owner_exit' | 'anonymous_entry'
  | 'anonymous_exit' | 'server_movement' | 'camera_tamper' | 'camera_health' | 'entrance_gate' | 'node_health'
  | 'recording' | 'storage' | 'presence' | 'configuration';
// Superset of the presence Value/Quality enums: it also covers the source and
// node health transitions and the detector quality states that reach the
// timeline as those producers are wired, so no reported state renders blank.
export type ObservationValue = 'observed' | 'not_observed' | 'unknown' | 'online' | 'offline'
  | 'degraded' | 'manual_intervention_required' | 'revoked' | 'ready' | 'failed' | 'created'
  | 'deleted' | 'changed';
export type Quality = 'sufficient' | 'degraded' | 'insufficient' | 'unknown';
export type PresenceState = 'PRESENT' | 'PROBABLY_PRESENT' | 'ABSENT' | 'UNKNOWN';
export type PresenceBasis = 'manual_override' | 'owner_observation' | 'hint' | 'unknown';
/** `unknown` is unreported availability; `unavailable` is a known failure. */
export type CriticalPath = 'armed' | 'unavailable' | 'unknown';
export type PresenceAuditAction = 'override_set' | 'override_cancelled' | 'override_expired'
  | 'hint_set' | 'critical_action_requeued' | 'critical_degradation_cleared'
  | 'critical_event_cleared';

/** Neutral observation projection: never a culprit, cause or identity claim. */
export interface Observation {
  id: string;
  kind: ObservationKind;
  value: ObservationValue;
  occurred_at: string;
  received_at: string;
  source_id: string | null;
  node_id: string | null;
  confidence: number | null;
  quality: Quality;
  clock_trusted: boolean;
  uncertainty_us: number;
  confirmed: boolean;
  presence_state: PresenceState | null;
  sequence: number;
}

/** Main-host receipt order with the durable sequence only as a tie-break. */
export interface TimelineCursor {
  received_at: string;
  sequence: number;
}

export interface TimelinePage {
  items: readonly Observation[];
  ordering_basis: 'received_at';
  ordering_degraded: boolean;
  causality: 'not_inferred';
  next_cursor: TimelineCursor | null;
}

export interface PresenceSnapshot {
  state: PresenceState;
  basis: PresenceBasis;
  override_expires_at: string | null;
  /** Timing trust of the marker behind `basis`: Owner control or observation. */
  clock_degraded: boolean;
  /** Timing trust of observation receipt, independent of `clock_degraded`. */
  observation_clock_degraded: boolean;
  suppress_ordinary: boolean;
  critical_detection: CriticalPath;
  critical_persistence: CriticalPath;
  critical_evidence: CriticalPath;
  critical_notifications: CriticalPath;
  critical_paths_degraded: boolean;
  override_expiry_pending: boolean;
  pending_critical_actions: number;
}

/** Audited Owner control history; it carries no biometric or viewer identity.
 *
 * The core also records the acting Owner identity. It is deliberately left out
 * of this projection: the screen is Owner-only and the actor adds no fact the
 * Owner needs here, so the identifier is not carried into the browser.
 */
export interface PresenceAuditEntry {
  sequence: number;
  action: PresenceAuditAction;
  at: string;
  state: PresenceState | null;
  /** Recovery target: `<action>:<observation>`, `<action>`, or an event observation id. */
  target: string | null;
}

export interface PresenceReport {
  snapshot: PresenceSnapshot;
  audit: readonly PresenceAuditEntry[];
}

/** First-run wizard order; mirrors `server/app/setup_wizard/model.py`. */
export const wizardSteps = ['welcome', 'deployment_owner', 'storage', 'hardware_and_recorder',
  'locale_and_time', 'camera_sources', 'detection_profiles', 'owner_verification', 'slack',
  'human_remote_access'] as const;
export type WizardStep = typeof wizardSteps[number];
export const wizardStatuses = ['pending', 'unavailable', 'skipped', 'completed'] as const;
export type WizardStatus = typeof wizardStatuses[number];
/** Only these may be skipped; the server refuses skipping any other step. */
export const optionalWizardSteps: readonly WizardStep[] = ['owner_verification', 'slack', 'human_remote_access'];
/** The shell itself can complete only the explanatory Welcome step. Every other
 *  step is completed by its own integration, never by the shell, so an
 *  unfinished area can be deferred as `unavailable` but never shown as done. */
export const shellCompletableWizardSteps: readonly WizardStep[] = ['welcome'];

/** Progress only: the backend state carries no setting or secret value. */
export interface WizardStepState {
  step: WizardStep;
  status: WizardStatus;
  revision: number;
}
export interface WizardSnapshot {
  states: readonly WizardStepState[];
}

/** Copy only the bounded progress fields, in the documented order, or fail
 *  closed. Any other property a provider returns is dropped, never rendered. */
export function parseWizard(value: unknown): WizardSnapshot {
  if (typeof value !== 'object' || value === null || !('states' in value) || !Array.isArray(value.states)
      || value.states.length !== wizardSteps.length) throw new Error('invalid wizard state');
  const states = value.states.map((item: unknown, index: number): WizardStepState => {
    if (typeof item !== 'object' || item === null || !('step' in item) || !('status' in item) || !('revision' in item)) {
      throw new Error('invalid wizard state');
    }
    const expected = wizardSteps[index];
    const { step, status, revision } = item;
    if (expected === undefined || step !== expected || !wizardStatuses.includes(status as WizardStatus)
        || typeof revision !== 'number' || !Number.isSafeInteger(revision) || revision < 0) {
      throw new Error('invalid wizard state');
    }
    if (status === 'skipped' && !optionalWizardSteps.includes(expected)) throw new Error('invalid wizard state');
    return { step: expected, status: status as WizardStatus, revision };
  });
  return { states };
}

/** First unresolved step, or null once every step is acknowledged. */
export function currentWizardStep(snapshot: WizardSnapshot): WizardStep | null {
  return snapshot.states.find(state => state.status === 'pending')?.step ?? null;
}

/** True only when every required step is actually completed. */
export function wizardDeploymentReady(snapshot: WizardSnapshot): boolean {
  return snapshot.states.every(state => optionalWizardSteps.includes(state.step) || state.status === 'completed');
}
