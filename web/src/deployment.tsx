import { useEffect, useState } from 'react'
import { ArrowRight, CircleCheck, ClipboardCheck, Clock3, FileCode2, GitCompareArrows, GitMerge, Play, RotateCcw, ScanLine, ShieldCheck } from 'lucide-react'
import { date, display, human, json, projectPath, request } from './api'
import type { AuditEntry, Finding, Impact, Intent, Operation, PlanDetail, Task, Workspace } from './api'
import { Badge, Callout, Empty, EvidenceLink, Modal, Panel, problem, Wait } from './ui'
import type { Notify, ShowEvidence } from './ui'

type Capable = (action: string) => boolean

function expectedState(value: unknown) {
  if (value && typeof value === 'object' && 'type' in value && value.type === 'business') {
    const requirement = value as Extract<Intent, { type: 'business' }>
    return <>
      <strong>{human(requirement.effect)} · {requirement.action}</strong>
      {requirement.constraints.length > 0 && <small>{requirement.constraints.join(' · ')}</small>}
    </>
  }
  return display(value)
}

export function Comparison({ workspace, project, show, navigate }: {
  workspace: Workspace; project: string; show: ShowEvidence; navigate: (route: string) => void
}) {
  const [findings, setFindings] = useState<Finding[]>([])
  const [filter, setFilter] = useState('all')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const loaded = workspace.snapshot && workspace.desired
  useEffect(() => {
    if (!workspace.snapshot || !workspace.desired) return
    setBusy(true); setError('')
    void request<Finding[]>(projectPath(project, `/comparison?snapshot_id=${workspace.snapshot.id}&desired_id=${workspace.desired.id}`))
      .then(setFindings).catch(e => setError(problem(e))).finally(() => setBusy(false))
  }, [project, workspace.snapshot?.id, workspace.desired?.id])
  if (!loaded) return <Panel title="Compare directory configuration"><Empty title="A snapshot and desired state are required"
    detail="Run discovery and publish an approved architecture to review differences." action={<button className="secondary" onClick={() => navigate('architecture')}>Architecture designer</button>} /></Panel>
  const rows = findings.filter(item => filter === 'all' || item.status === filter)
  return <div className="stack">
    <div className="compare-strip"><div><span>AS-IS</span><strong>{workspace.snapshot?.domain}</strong><small>Discovery snapshot v{workspace.snapshot?.version}</small></div>
      <GitCompareArrows size={26} /><div><span>TO-BE</span><strong>{workspace.desired?.name}</strong><small>Approved desired state v{workspace.desired?.version}</small></div>
      <button className="secondary" onClick={() => navigate('simulation')}>Simulate changes <ArrowRight size={16} /></button></div>
    <div className="tiles compact-tiles">{['MATCH', 'DIFFERENT', 'MISSING', 'UNKNOWN', 'UNSUPPORTED'].map(state => <button className="tile" key={state}
      onClick={() => setFilter(filter === state ? 'all' : state)}><Badge value={state} /><div className="tile-metric">{findings.filter(item => item.status === state).length}</div></button>)}</div>
    <Panel title="Requirement comparison" caption="Each finding links to its input requirement and observed evidence.">
      <div className="table-toolbar"><span>{rows.length} results</span><select aria-label="Comparison status" value={filter} onChange={e => setFilter(e.target.value)}>
        <option value="all">All findings</option>{['MATCH','DIFFERENT','MISSING','UNKNOWN','UNSUPPORTED'].map(status => <option value={status} key={status}>{human(status)}</option>)}</select></div>
      {busy ? <Wait label="Comparing configurations" /> : error ? <div className="panel-body"><Callout tone="danger">{error}</Callout></div> :
        <div className="table-scroll"><table><thead><tr><th>Target / requirement</th><th>Result</th><th>Expected</th><th>Observed</th><th>Evidence</th></tr></thead>
          <tbody>{rows.map(result => <tr key={result.requirement_id}><td><strong>{result.target}</strong><small>{result.requirement_id}</small></td>
            <td><Badge value={result.status} /></td><td>{expectedState(result.expected)}</td><td>{display(result.observed)}</td>
            <td>{result.evidence_ids.map(id => <EvidenceLink id={id} key={id} show={show} />)}{result.detail && <small>{result.detail}</small>}</td>
          </tr>)}</tbody></table></div>}
    </Panel>
  </div>
}

export function usePlan(project: string, plan: string, updates: string) {
  const [detail, setDetail] = useState<PlanDetail | null>(null)
  const [error, setError] = useState('')
  const [revision, setRevision] = useState(0)
  useEffect(() => {
    let alive = true
    if (!plan) { setDetail(null); return }
    setError('')
    void request<PlanDetail>(projectPath(project, '/plans/' + plan)).then(result => { if (alive) setDetail(result) })
      .catch(e => { if (alive) setError(problem(e)) })
    return () => { alive = false }
  }, [project, plan, updates, revision])
  return { detail: detail?.plan.id === plan ? detail : null, error, reload: () => setRevision(n => n + 1) }
}

function PlanSelect({ workspace, selected, setSelected }: { workspace: Workspace; selected: string; setSelected: (id: string) => void }) {
  return <select aria-label="Select plan" value={selected} onChange={e => setSelected(e.target.value)}>
    <option value="">Select a plan</option>{workspace.plans.map(plan => <option value={plan.id} key={plan.id}>
      {date(plan.created_at, true)} · {plan.operations.length} operations · {plan.digest.slice(0, 8)}
    </option>)}</select>
}

function ImpactPanel({ impact, show }: { impact: Impact; show: ShowEvidence }) {
  const categories: [string, string[]][] = [['Identities', impact.affected_users], ['Computers', impact.affected_computers],
    ['Groups', impact.affected_groups], ['Candidate policies', impact.affected_policies], ['Related resources', impact.related_resources]]
  return <div className="stack"><div className="tiles compact-tiles">{categories.map(([key, list]) => <div className="tile" key={key}>
    <div className="tile-label">{key}</div><div className="tile-metric">{list.length}</div></div>)}</div>
    <div className="columns"><Panel title="Calculated effects" caption="Affected objects from the observed directory graph.">
      <div className="panel-body stack compact">{categories.filter(([, values]) => values.length).map(([key, values]) => <div className="impact-row" key={key}><strong>{key}</strong>
        <div>{values.map(value => <span className="tag" key={value}>{value}</span>)}</div></div>)}
        {!categories.some(([, values]) => values.length) && <Empty title="No supported changes" detail="The selected plan has no simulated operations." />}</div>
    </Panel><Panel title="Impact and compatibility" caption="Risk reflects privileges and change characteristics." action={<Badge value={impact.risk} />}>
      <div className="panel-body stack compact">
        {impact.risk_factors.map(text => <p className="line-item" key={text}>{text}</p>)}
        {impact.introduced_cycles.map(cycle => <Callout key={cycle} tone="danger">Group cycle · {cycle}</Callout>)}
        {impact.hypotheses.map(text => <Callout key={text} tone="warning">{text}</Callout>)}
        {!!impact.evidence_ids.length && <EvidenceLink id={impact.evidence_ids[0]} show={show}>Inspect simulation source</EvidenceLink>}
      </div>
    </Panel></div>
    {!!impact.access_projections?.length && <Panel title="Projected resource access" caption="Candidate permissions from the versioned snapshot">
      <div className="table-scroll"><table><thead><tr><th>Principal</th><th>Resource</th><th>AS-IS</th><th>Projected</th><th>Evidence</th></tr></thead>
        <tbody>{impact.access_projections.map(item => <tr key={`${item.principal_id}/${item.resource_id}`}>
          <td className="compact-mono">{item.principal_id}</td><td>{item.resource_id}</td>
          <td><Badge value={item.before} /></td><td><Badge value={item.after} /></td>
          <td>{item.evidence_ids[0] && <EvidenceLink id={item.evidence_ids[0]} show={show} />}</td>
        </tr>)}</tbody></table></div>
      {Boolean(impact.access_pairs_not_evaluated) && <div className="panel-footer"><Callout>
        {impact.access_pairs_not_evaluated} additional principal and resource pairs have no projection.
      </Callout></div>}
    </Panel>}
  </div>
}

export function Simulator({ workspace, project, capable, selected, setSelected, refresh, notify, show, navigate }: {
  workspace: Workspace; project: string; capable: Capable; selected: string; setSelected: (id: string) => void;
  refresh: () => void; notify: Notify; show: ShowEvidence; navigate: (route: string) => void
}) {
  const {detail,error,reload} = usePlan(project, selected, '')
  const [busy, setBusy] = useState(false)
  async function compile() {
    if (!workspace.active_profile || !workspace.snapshot || !workspace.desired) return
    setBusy(true)
    try {
      const response = await request<PlanDetail>(projectPath(project, '/plans'), json('POST', {
        profile: workspace.active_profile, snapshot_id: workspace.snapshot.id, desired_id: workspace.desired.id,
      }))
      refresh();setSelected(response.plan.id);reload();notify('Simulation and deterministic plan created', 'success')
    } catch (e) { notify(problem(e), 'danger') }
    finally { setBusy(false) }
  }
  return <div className="stack">
    <Panel title="Simulation inputs" caption="Runs against a versioned snapshot and approved architecture without modifying Windows.">
      <div className="panel-body split-toolbar"><div className="inline-actions"><PlanSelect workspace={workspace} selected={selected} setSelected={setSelected} />
        {workspace.desired && <span className="muted">{workspace.desired.name} · v{workspace.desired.version}</span>}</div>
        <button className="primary" disabled={!capable('plan') || !workspace.snapshot || !workspace.desired || busy} onClick={compile}><GitMerge size={17} /> Run simulation</button></div>
    </Panel>
    {error && <Callout tone="danger">{error}</Callout>}
    {detail ? <><ImpactPanel impact={detail.simulation} show={show} />
      <Panel title="Proposed operations" caption={`${detail.plan.operations.length} operations · compiled from the approved requirement set`}
        action={<button className="secondary" onClick={() => navigate('deployment')}>Review deployment plan</button>}>
        <OperationTable operations={detail.plan.operations} /></Panel></> :
      <Panel title="Simulated impact"><Empty title="No simulation selected" detail="Compile a plan to see affected groups, users, policies and evidence." /></Panel>}
  </div>
}

function OperationTable({ operations }: { operations: Operation[] }) {
  const [selected, setSelected] = useState<Operation | null>(null)
  if (!operations.length) return <Empty title="No executable operations" detail="Review the comparison and any plan blockers." />
  return <><div className="table-scroll"><table><thead><tr><th>Operation</th><th>Target</th><th>Change</th><th>Risk</th><th>Source</th></tr></thead><tbody>
    {operations.map(op => <tr key={op.id}><td><button className="text-button" onClick={() => setSelected(op)}>{human(op.control?.target.kind ?? op.kind)}</button></td>
      <td><strong>{op.target.path}</strong>{op.member && <small>{op.member.path}</small>}</td><td>{display(op.after)}</td>
      <td><Badge value={op.risk} /></td><td className="compact-mono">{op.requirement_id}</td></tr>)}
  </tbody></table></div>{selected && <Modal title="Operation review" close={() => setSelected(null)}><div className="stack compact">
    <div className="split-toolbar"><h3>{human(selected.control?.target.kind ?? selected.kind)} · {selected.target.path}</h3><Badge value={selected.risk} /></div>
    <pre>{JSON.stringify({ target: selected.control?.target, before: selected.control ? (selected.before as { value: unknown })?.value : selected.before,
      after: selected.after, dependencies: selected.dependencies }, null, 2)}</pre>
    <p><strong>Required privilege</strong> {selected.privilege}</p><p><strong>Verification</strong> {selected.verification}</p>
    <p><strong>Rollback</strong> {selected.rollback}</p>
  </div></Modal>}</>
}

export function Deployment({ workspace, project, capable, username, selected, setSelected, refresh, notify, show }: {
  workspace: Workspace; project: string; capable: Capable; username: string; selected: string; setSelected: (id: string) => void;
  refresh: () => void; notify: Notify; show: ShowEvidence
}) {
  const [tab, setTab] = useState('plan')
  const [runFilter, setRunFilter] = useState('all')
  const [confirmation, setConfirmation] = useState<{task: 'apply' | 'rollback'; approve: boolean} | null>(null)
  const [acknowledge, setAcknowledge] = useState(false)
  const [busy, setBusy] = useState(false)
  const [audit, setAudit] = useState<AuditEntry[]>([])
  const updates = workspace.tasks.map(task => [task.id, task.status, task.active_operation].join(':')).join('|')
  const {detail,error,reload} = usePlan(project, selected, updates)
  const plan = detail?.plan
  const running = detail?.runs.find(run => run.task.status === 'RUNNING' || run.task.status === 'QUEUED')
  const runApply = detail?.runs.find(run => run.task.kind === 'apply')
  const runRollback = detail?.runs.find(run => run.task.kind === 'rollback')
  const approval = detail?.approvals.apply
  const rollbackApproval = detail?.approvals.rollback
  const writeEnabled = workspace.profiles.some(profile => profile.id === plan?.profile && profile.execution)
  const canApprove = !!(writeEnabled && plan && plan.operations.length && !plan.blockers.length && capable('approve') && plan.requested_by !== username)
  const canExecute = !!(writeEnabled && plan && capable('execute') && plan.requested_by === username)
  const fresh = (expires?: string) => !!expires && Date.now() < new Date(expires).getTime()
  useEffect(() => {
    if (tab !== 'audit') return
    void request<AuditEntry[]>(projectPath(project, '/audit')).then(setAudit).catch(e => notify(problem(e), 'danger'))
  }, [project, tab, updates])
  async function execute() {
    if (!plan || !confirmation || !acknowledge) return
    setBusy(true)
    try {
      const suffix = confirmation.approve ? 'approve' : confirmation.task
      await request(projectPath(project, `/plans/${plan.id}/${suffix}`), json('POST', confirmation.approve ?
        { action: confirmation.task, plan_digest: plan.digest, valid_minutes: 30 } : undefined))
      notify(confirmation.approve ? 'Digest-bound approval recorded' : `${human(confirmation.task)} task queued`, 'success')
      if (!confirmation.approve) {
        setRunFilter(confirmation.task)
        setTab('runs')
      }
      setConfirmation(null);refresh();reload()
    } catch (e) { notify(problem(e), 'danger') }
    finally { setBusy(false) }
  }
  const open = (task: 'apply' | 'rollback', approve: boolean) => { setAcknowledge(false);setConfirmation({ task, approve }) }
  return <div className="stack">
    <Panel title="Deployment governance" caption="Plan scope, digest-bound approval, native execution and independent verification.">
      <div className="panel-body split-toolbar"><PlanSelect workspace={workspace} selected={selected} setSelected={setSelected} />
        {plan && <div className="inline-actions">
          {canApprove && (!fresh(approval?.expires_at)) && !runApply && <button className="primary" onClick={() => open('apply',true)}><ShieldCheck size={17} /> Approve apply</button>}
          {canExecute && !runApply && <button className="primary" disabled={!fresh(approval?.expires_at)} onClick={() => open('apply',false)}><Play size={16} /> Apply approved plan</button>}
          {canApprove && (runApply?.task.status === 'COMPLETED' || runApply?.task.status === 'PARTIAL') && !runRollback && !fresh(rollbackApproval?.expires_at)
            && <button className="secondary" onClick={() => open('rollback',true)}><ShieldCheck size={17} /> Approve rollback</button>}
          {canExecute && (runApply?.task.status === 'COMPLETED' || runApply?.task.status === 'PARTIAL') && !runRollback
            && <button className="secondary" disabled={!fresh(rollbackApproval?.expires_at)} onClick={() => open('rollback',false)}><RotateCcw size={17} /> Run approved rollback</button>}
        </div>}</div>
      {plan && !writeEnabled && <div className="panel-footer"><Callout>Execution is disabled for this infrastructure profile. Historical receipts remain available.</Callout></div>}
      <div className="tab-strip">{[['plan','Plan review'],['runs','Execution & verification'],['audit','Audit history']].map(([key,label]) =>
        <button className={tab === key ? 'active' : ''} key={key} onClick={() => setTab(key)}>{label}</button>)}</div>
    </Panel>
    {error && <Callout tone="danger">{error}</Callout>}
    {tab === 'audit' ? <Panel title="Project audit history" caption="Recorded reviews, approvals and task decisions.">
      <div className="table-scroll"><table><thead><tr><th>Action</th><th>Actor</th><th>Time UTC</th><th>Reference</th></tr></thead><tbody>
        {audit.map(item => <tr key={item.sequence}><td><strong>{item.action}</strong></td><td>{item.actor}</td><td>{date(item.at)}</td><td className="compact-mono">{item.target ?? '—'}</td></tr>)}
      </tbody></table></div></Panel> : !detail || !plan ? <Panel title="Versioned plans"><Empty title="Select a compiled plan" detail="Create a simulation to review its exact operations and approvals." /></Panel> :
      tab === 'plan' ? <>
        <div className="columns"><Panel title="Plan identity" caption="The digest covers scope, configuration version and operations.">
          <div className="panel-body"><dl className="facts"><dt>Managed OU</dt><dd>{plan.scope_dn}</dd><dt>Requested by</dt><dd>{plan.requested_by}</dd>
            <dt>Configuration</dt><dd>v{plan.desired_version}</dd><dt>Plan digest</dt><dd className="mono overflow">{plan.digest}</dd></dl></div></Panel>
          <Panel title="Approval status" caption="Separate actors authorize apply and rollback independently."><div className="panel-body stack compact">
            {(['apply','rollback'] as const).map(action => <div className="approval-row" key={action}><span className="row-icon"><ClipboardCheck size={17} /></span>
              <div><strong>{human(action)}</strong><small>{detail.approvals[action] ? `${detail.approvals[action]?.approver} · expires ${date(detail.approvals[action]?.expires_at ?? null, true)} UTC` : 'Awaiting an independent approval'}</small></div>
              <Badge value={fresh(detail.approvals[action]?.expires_at) ? 'APPROVED' : detail.approvals[action] ? 'STALE' : 'PENDING'} /></div>)}
          </div></Panel></div>
        {plan.blockers.map(item => <Callout tone="danger" key={item}>{item}</Callout>)}
        <Panel title="Operation preview" caption={`${plan.operations.length} typed operations in dependency order`}><OperationTable operations={plan.operations} /></Panel>
      </> : <Panel title="Native execution runs" caption="Directory and Windows control receipts with independent verification."
        action={<select aria-label="Execution run type" value={runFilter} onChange={event => setRunFilter(event.target.value)}>
          <option value="all">All runs</option><option value="apply">Apply</option><option value="rollback">Rollback</option>
        </select>}>
        {!detail.runs.length ? <Empty title="No execution receipts" detail="Run the exact approved plan to populate this timeline." /> : <div className="panel-body stack">
          {running && <div className="split-toolbar"><Callout>Task is {human(running.task.status).toLowerCase()}. Native commands report their completed operations here.</Callout>
            {capable('discover') && <button className="secondary" onClick={async () => {
              try { await request(projectPath(project, `/tasks/${running.task.id}/cancel`), json('POST'));refresh();reload() }
              catch (e) { notify(problem(e), 'danger') }
            }}>Cancel task</button>}</div>}
          {detail.runs.filter(run => runFilter === 'all' || run.task.kind === runFilter).map(run => <div className="run-card" key={run.task.id}><div className="split-toolbar"><div className="entity-heading">
            <span className="row-icon">{run.task.kind === 'rollback' ? <RotateCcw size={19} /> : <CircleCheck size={19} />}</span>
            <div><h3>{human(run.task.kind)} · {date(run.task.created_at, true)} UTC</h3><p>{run.task.detail ? human(run.task.detail) : run.task.actor}</p></div></div>
            <Badge value={run.task.status} /></div>
            {run.preflight?.findings.map(finding => <div className="split-toolbar panel-body" key={finding.requirement_id}>
              <span>{finding.target}</span><Badge value={finding.status} />
            </div>)}
            {run.task.status === 'UNKNOWN' && run.task.detail === 'NATIVE_WRITE_INTERRUPTED' &&
              plan.operations.some(op => op.id === run.task.active_operation &&
                (['member', 'describe', 'disable'].includes(op.kind) || (op.kind === 'create' && run.task.kind === 'apply'))) && <div className="panel-body stack compact">
              <Callout>The operation was interrupted before its receipt was saved. Read the current directory state before drafting a recovery plan.</Callout>
              {capable('execute') && <button className="secondary" disabled={busy} onClick={async () => {
                setBusy(true)
                try {
                  await request(projectPath(project, `/tasks/${run.task.id}/reconciliation`), json('POST'))
                  reload()
                } catch (e) { notify(problem(e), 'danger') }
                finally { setBusy(false) }
              }}>Read current directory state</button>}
              {run.reconciliation?.map(observation => <div className="split-toolbar" key={observation.id}>
                <span>{'membership' in observation
                  ? observation.membership === null ? 'Membership inconclusive' : observation.membership ? 'Membership present' : 'Membership absent'
                  : observation.observed === null ? 'Object state inconclusive' : display(observation.observed)} · {observation.source}
                  {observation.revision && ` · revision ${observation.revision}`} · {date(observation.observed_at, true)} UTC</span>
                <Badge value={observation.observation} />
              </div>)}
            </div>}
            <div className="table-scroll"><table><thead><tr><th>Operation</th><th>Execution receipt</th><th>Independent verification</th></tr></thead><tbody>
              {run.receipts.map(receipt => { const proof = run.verification?.checks.find(item => item.operation_id === receipt.operation_id)
                const op = plan.operations.find(item => item.id === receipt.operation_id)
                return <tr key={receipt.operation_id}><td><strong>{human(op?.kind ?? 'operation')} · {op?.target.path}</strong></td><td><Badge value={receipt.status} />
                  <EvidenceLink id={receipt.evidence_id} show={show} />{receipt.code && <small>{receipt.code}</small>}</td>
                  <td>{proof ? <><Badge value={proof.status} /><EvidenceLink id={proof.evidence_id} show={show} /></> : 'Unverified'}</td></tr> })}
            </tbody></table></div></div>)}
        </div>}
      </Panel>}
    {confirmation && plan && <Modal title={`${confirmation.approve ? 'Approve' : 'Start'} ${confirmation.task}`} close={() => setConfirmation(null)}><div className="stack compact">
      <Callout tone="warning">{confirmation.approve ? 'Approve the exact sealed plan and selected action for 30 minutes.' : 'The worker will recheck the scope, approval, and live preconditions before contacting Active Directory.'}</Callout>
      <p>{plan.scope_dn}</p><pre>{plan.digest}</pre>
      <label className="check"><input type="checkbox" checked={acknowledge} onChange={e => setAcknowledge(e.target.checked)} /> I reviewed the exact scope and action.</label>
      <button className="primary" onClick={execute} disabled={!acknowledge || busy}>Confirm {confirmation.approve ? 'approval' : confirmation.task}</button>
    </div></Modal>}
  </div>
}
