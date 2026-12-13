export type Visibility = 'OBSERVED' | 'VERIFIED' | 'PARTIALLY_OBSERVED' | 'ACCESS_DENIED' | 'UNAVAILABLE' | 'STALE' | 'UNKNOWN'
export interface Evidence { id: string; source: string; collected_at: string; subject: string; method: string; visibility: Visibility; note: string | null }
export interface Fact { evidence: Evidence; values: Record<string, unknown> }
export interface Entity { id: string; kind: string; name: string; dn: string | null; sid: string | null; evidence: Evidence; attributes: Record<string, unknown> }
export interface Edge { source_id: string; target_id: string; kind: string; evidence_id: string; attributes: Record<string, unknown> }
export interface MembershipFinding { source_id: string; target_id: string; requirement_id: string; path: string[]; evidence_ids: string[] }
export interface GraphContext {
  relationships: Edge[]
  unmapped_acl_entries: number
  principals: Entity[]
  acl_resolution: { total: number; resolved: number; categories: Record<string, number>; unresolved: { kind: string; target: string; entry: number; reason: string; principal_reason: string; evidence_id: string }[] }
  membership_conflicts: { source_id: string; target_id: string; requirement_id: string; evidence_ids: string[] }[]
  prohibited_memberships: MembershipFinding[]
}
export interface MembershipSimulation {
  id: string; version: number; rollback_verified: boolean; access_pairs_not_evaluated: number
  change: { member_id: string; group_id: string }
  evidence_ids: string[]
  access: { principal_id: string; resource_id: string; before: string; after: string; evidence_ids: string[] }[]
  policy_violations_before: MembershipFinding[]
  policy_violations_after: MembershipFinding[]
}
export interface DomainObservation {
  profiles: {
    id: string; label: string; snapshot_id: string | null; observed_at: string | null; domain_sid: string | null
    latest_discovery?: Pick<Task, 'id' | 'status' | 'detail' | 'created_at' | 'finished_at'> | null
  }[]
  reported_forests: Record<string, { members: string[]; membership_sources: { evidence_id: string; visibility: Visibility }[] }>
}
export interface Snapshot { id: string; version: number; profile: string; mode: string; collected_at: string; domain: string | null; base_dn: string | null; expected_sections?: string[]; sections: Record<string, Fact>; entities: Entity[]; relationships: Edge[] }
export interface SnapshotSummary { id: string; version: number; mode: string; collected_at: string; entity_count: number; domain: string | null; visibility: Record<string, number> }
export interface WindowsEnrollment { id: string; family: string; values: (number | boolean | null)[] }
export interface Profile { id: string; label: string; domain: string; scope: string | null; discovery_transport: 'LDAPS' | 'PSRP'; execution: boolean; poll_seconds: number; connectors: string[]; windows_controls: WindowsEnrollment[] }
export interface Task { id: string; kind: string; reference: string | null; status: string; actor: string; detail: string | null; active_operation: string | null; created_at: string; started_at: string | null; finished_at: string | null }
export interface Ref { kind: string; path: string }
export type Intent = { type: 'object'; target: Ref; description?: string | null; disabled?: boolean | null; require_existing?: boolean }
  | { type: 'membership'; member: Ref; group: Ref; present: boolean; require_existing?: boolean }
  | { type: 'design'; category: string; subject: string; specification: string }
  | { type: 'business'; family: string; subject: string; action: string; actors: string[]; resource: string | null; effect: string; modality: string; access_level: string; constraints: string[]; exceptions: string[]; approval_authorities: string[]; verification: string[] }
  | { type: 'windows_control'; control: string; desired: number | boolean | null }
  | { type: 'assertion'; section: string; attribute: string; operator: string; expected: unknown; deployment_gate: boolean }
export interface SourceSpan { document_sha256: string; reference: string; start: number; end: number; language: 'en' | 'fr' | 'mixed' | 'und' }
export interface Requirement { requirement_id: string; source_ref: string; original: string; owner: string | null; state: string; priority: string; scope: string | null; intent: Intent | null; questions: string[]; dependencies: string[]; review_note: string | null; source?: SourceSpan | null; supporting_sources?: SourceSpan[]; interpretation?: { origin: string; intent: Intent; meaning: Extract<Intent, { type: 'business' }> | null } | null }
export interface RequirementKnowledge {
  conflicts: Record<string, string[]>
  links: { id?: string; source_id: string; target_id: string; relation: string; reason?: string; reviewer?: string }[]
  superseded: string[]
  requirements: Pick<Requirement, 'requirement_id' | 'owner' | 'source_ref' | 'state' | 'original'>[]
}
export interface DocumentRecord { id: string; name: string; sha256: string; version: number; format: string; created_at: string; origin: string; purpose: string; truncated: boolean; exceptions: { source: string; issue: string }[] }
export interface ModelSuggestion { id: string; provider: string; source_ref: string; state: string; intent: Intent; clarifications: string[] }
export interface DocumentDetail { document: DocumentRecord & { segments: { reference: string; text: string }[] }; requirements: Requirement[]; suggestions?: ModelSuggestion[] }
export type ProviderStatus = { configured: false } | {
  configured: true; provider: string; mode: 'local' | 'remote'; model: string; daily_tokens: number; daily_cost_micros: number;
  usage: { attempts: number; tokens: number; cost_micros: number; estimated_attempts: number; completed: number; duration_ms: number }
}
export interface Desired { id: string; version: number; name: string; profile: string; approved_by: string; approved_at: string; requirements: { requirement_id: string; intent: Intent }[] }
export interface DesiredChange { target: string; change: string; before: Intent | null; after: Intent | null; requirement_ids: string[] }
export interface Finding { requirement_id: string; target: string; expected: unknown; observed: unknown; status: string; evidence_ids: string[]; detail: string }
export interface Operation { id: string; kind: string; target: Ref; member?: Ref | null; control?: { id: string; target: { kind: string } & Record<string, unknown> }; before: unknown; after: unknown; requirement_id: string; privilege: string; dependencies: string[]; risk: string; verification: string; rollback: string }
export interface Plan { id: string; profile: string; snapshot_id: string; desired_id: string; desired_version: number; requested_by: string; created_at: string; scope_dn: string; scope_id: string; operations: Operation[]; blockers: string[]; digest: string }
export interface AccessDecision { status: string; share: string; ntfs: string; reason: string; evidence_ids: string[] }
export interface GreenfieldPlan { id: string; created_at: string; design: { name: string; forest?: string; domains: { dns_name: string; parent: string | null }[]; sites: { name: string; subnets: string[] }[] }; missing: string[]; status: string; stages: { id: string; description: string; dependencies: string[]; status: string }[] }
export interface Impact { affected_users: string[]; affected_computers: string[]; affected_groups: string[]; affected_policies: string[]; related_resources: string[]; introduced_cycles: string[]; hypotheses: string[]; evidence_ids: string[]; risk: string; risk_factors: string[]; projected_changes?: { operation_id: string; target: string; before: unknown; after: unknown }[]; access_projections?: { principal_id: string; resource_id: string; before: string; after: string; evidence_ids: string[] }[]; access_pairs_not_evaluated?: number }
export interface Approval { approver: string; requester: string; plan_digest: string; expires_at: string }
export interface Receipt { operation_id: string; status: string; evidence_id: string; timestamp: string; code: string | null; observed: unknown }
export interface MembershipReconciliation { id: string; observation: 'PRECONDITION_OBSERVED' | 'POSTCONDITION_OBSERVED' | 'MEMBERSHIP_INCONCLUSIVE'; observed_at: string; membership: boolean | null; source: string; revision: string }
export interface ObjectReconciliation { id: string; observation: string; observed_at: string; operation_kind: 'create' | 'describe' | 'disable'; observed: unknown; source: string; revision: string | null }
export interface PlanDetail { plan: Plan; simulation: Impact; approvals: Partial<Record<'apply' | 'rollback', Approval>>; runs: { task: Task; receipts: Receipt[]; verification: { source?: string; method: string; collected_at?: string; checks: { operation_id: string; status: string; evidence_id: string }[] } | null; preflight?: { findings: Finding[]; observations: Record<string, Fact> } | null; reconciliation?: (MembershipReconciliation | ObjectReconciliation)[] }[] }
export interface Control { id: string; title: string; description: string; status: string; scope: string; source: string; severity: string; expected: unknown; observed: unknown; evidence_id: string | null; recommendation: string; limitation: string }
export interface CompliancePoint { id: string; version: number; collected_at: string; counts: Record<string, number> }
export interface Change { change: string; object: string; target?: string; fields: string[]; evidence: string[] }
export interface Drift { id: string; snapshot_id: string; previous_snapshot_id: string | null; at: string; changes: Change[]; requirements: Finding[]; severity: string; recommendation: string }
export interface AuditEntry { sequence: number; at: string; actor: string; action: string; target: string | null; detail: unknown }
export interface Workspace { snapshot: Snapshot | null; snapshot_unchanged?: boolean; snapshots: SnapshotSummary[]; desired: Desired | null; plans: Plan[]; tasks: Task[]; drift: Drift[]; profiles: Profile[]; active_profile: string | null }
export interface Session { organization: string; username: string; projects: Record<string, string>; capabilities: Record<string, string[]> }
export interface Answer { summary: string; facts: Record<string, unknown>[]; limitations: string[] }

export class ApiError extends Error {
  constructor(message: string, public status: number) { super(message) }
}

export async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(path, { credentials: 'same-origin', signal: AbortSignal.timeout(30_000), ...init })
  if (!response.ok) {
    const value = await response.json().catch(() => ({}))
    throw new ApiError(typeof value.detail === 'string' ? value.detail : 'Request failed', response.status)
  }
  return (response.headers.get('Content-Type')?.includes('json') ? response.json() : response.text()) as Promise<T>
}

export function json(method: string, body?: unknown): RequestInit {
  return { method, ...(body === undefined ? {} : { headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }) }
}

export function projectPath(project: string, path: string) { return '/api/v1/projects/' + encodeURIComponent(project) + path }
export function date(value: string | null, compact = false) {
  if (!value) return '—'
  return new Intl.DateTimeFormat('en-GB', {
    day: '2-digit', month: 'short', ...(compact ? {} : { year: 'numeric' }),
    hour: '2-digit', minute: '2-digit', timeZone: 'UTC',
  }).format(new Date(value))
}
export function human(value: string) { return value.replaceAll('_', ' ').replaceAll('-', ' ').toLowerCase().replace(/^./, x => x.toUpperCase()) }
export function display(value: unknown): string {
  if (value === undefined || value === null) return '—'
  if (typeof value === 'boolean') return value ? 'Yes' : 'No'
  return typeof value === 'object' ? JSON.stringify(value) : String(value)
}
