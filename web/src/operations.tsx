import { useEffect, useState } from 'react'
import { BookOpenCheck, CalendarClock, ChevronRight, Download, FileBarChart, History, MessageSquareText, Search, Send, ShieldCheck } from 'lucide-react'
import { date, human, json, projectPath, request } from './api'
import type { Answer, Change, CompliancePoint, Control, DomainObservation, Profile, ProviderStatus, Session, Snapshot, Workspace } from './api'
import { Badge, Callout, Empty, EvidenceLink, Modal, Panel, problem, Wait } from './ui'
import type { Notify, ShowEvidence } from './ui'
export function Compliance({ project, snapshot, controls, show, notify }: {
  project: string; snapshot: Snapshot; controls: Control[]; show: ShowEvidence; notify: Notify
}) {
  const [filter, setFilter] = useState('all')
  const [search, setSearch] = useState('')
  const [detail, setDetail] = useState<Control | null>(null)
  const [catalogs, setCatalogs] = useState<{name: string; id: string; version: number}[]>([])
  const [catalog, setCatalog] = useState('')
  const [custom, setCustom] = useState<Control[] | null>(null)
  const [historyOpen, setHistoryOpen] = useState(false)
  const [history, setHistory] = useState<CompliancePoint[] | null>(null)
  const [historyError, setHistoryError] = useState('')
  useEffect(() => {
    void request<{name: string; id: string; version: number}[]>(projectPath(project,'/catalogs')).then(setCatalogs).catch(e => notify(problem(e),'danger'))
  }, [project])
  useEffect(() => {
    if (!catalog) { setCustom(null);return }
    void request<Control[]>(projectPath(project, `/snapshots/${snapshot.id}/compliance?catalog=${encodeURIComponent(catalog)}`))
      .then(setCustom).catch(e => notify(problem(e),'danger'))
  }, [project, catalog, snapshot.id])
  useEffect(() => {
    let active = true
    setHistory(null);setHistoryError('')
    if (historyOpen) {
      const query = catalog ? '?catalog=' + encodeURIComponent(catalog) : ''
      void request<CompliancePoint[]>(projectPath(project, `/profiles/${snapshot.profile}/compliance-history${query}`))
        .then(result => { if (active) setHistory(result) })
        .catch(error => { if (active) setHistoryError(problem(error)) })
    }
    return () => { active = false }
  }, [project, catalog, snapshot.profile, snapshot.id, historyOpen])
  const source = custom ?? controls
  const states = ['COMPLIANT', 'NON_COMPLIANT', 'APPROVED_EXCEPTION', 'UNKNOWN', 'NOT_TESTED', 'NOT_APPLICABLE']
  const rows = source.filter(item => (filter === 'all' || filter === item.status) && `${item.id} ${item.title}`.toLowerCase().includes(search.toLowerCase()))
  return <div className="stack">
    <div className="tiles compact-tiles">{states.map(status => <button key={status} className="tile" onClick={() => setFilter(filter === status ? 'all' : status)}>
      <Badge value={status} /><div className="tile-metric">{source.filter(item => item.status === status).length}</div>
    </button>)}</div>
    <Panel title="Compliance history" caption="The selected baseline evaluated at the time of each native capture."
      action={<button className="secondary" onClick={() => setHistoryOpen(!historyOpen)}>{historyOpen ? 'Hide history' : 'View history'}</button>}>
      {historyOpen && (historyError ? <Callout tone="danger">{historyError}</Callout> : !history ? <Wait label="Loading compliance history" /> :
        !history.length ? <Empty title="No native snapshots" detail="Historical compliance requires native directory evidence." /> :
        <div className="table-scroll"><table><thead><tr><th>Snapshot · UTC</th>{states.map(status => <th key={status}>{human(status)}</th>)}</tr></thead>
          <tbody>{history.map(point => <tr key={point.id}><td>v{point.version} · {date(point.collected_at, true)}</td>
            {states.map(status => <td key={status}>{point.counts[status] ?? 0}</td>)}</tr>)}</tbody></table></div>)}
    </Panel>
    <Panel title="Baseline controls" caption={`Snapshot v${snapshot.version} · ${source.length} control definitions`}
      action={<select aria-label="Baseline catalog" value={catalog} onChange={e => setCatalog(e.target.value)}><option value="">ADIE core baseline</option>
        {catalogs.map(item => <option key={item.id} value={item.id}>{item.name} · v{item.version}</option>)}</select>}>
      <div className="table-toolbar"><label className="search"><Search size={17} /><input value={search} placeholder="Search control IDs or titles" onChange={e => setSearch(e.target.value)} /></label>
        <select aria-label="Control state" value={filter} onChange={e => setFilter(e.target.value)}><option value="all">All states</option>
          {states.map(item => <option key={item} value={item}>{human(item)}</option>)}</select></div>
      {!rows.length ? <Empty title="No matching controls" detail="Choose another baseline, state, or search term." /> :
        <div className="table-scroll"><table><thead><tr><th>Control</th><th>Applies to</th><th>Severity</th><th>Result</th><th>Evidence</th></tr></thead>
          <tbody>{rows.map(item => <tr key={item.id}><td><button className="text-button" onClick={() => setDetail(item)}>{item.title}</button>
            <small>{item.id}</small></td><td>{human(item.scope)}</td><td><Badge value={item.severity} /></td><td><Badge value={item.status} /></td>
            <td>{item.evidence_id ? <EvidenceLink id={item.evidence_id} show={show} /> : 'Not recorded'}</td></tr>)}</tbody>
        </table></div>}
    </Panel>
    {detail && <Modal title={detail.title} close={() => setDetail(null)}><div className="stack compact">
      <div className="inline-actions"><span className="mono">{detail.id}</span><Badge value={detail.status} /></div><p>{detail.description}</p>
      <pre>{JSON.stringify({expected: detail.expected, observed: detail.observed}, null, 2)}</pre>
      <p><strong>Recommended verification</strong> {detail.recommendation}</p><Callout>{detail.limitation}</Callout>
      <a href={detail.source} target="_blank" rel="noreferrer">Open baseline reference</a>
    </div></Modal>}
  </div>
}
export function DriftView({ project, workspace, show, notify }: { project: string; workspace: Workspace; show: ShowEvidence; notify: Notify }) {
  const [selected, setSelected] = useState('')
  const [prior, setPrior] = useState('')
  const [later, setLater] = useState('')
  const [history, setHistory] = useState<Change[] | null>(null)
  const active = workspace.drift.find(item => item.id === selected) ?? workspace.drift[0]
  const value = history ?? active?.changes ?? []
  const names = new Map(workspace.snapshot?.entities.map(item => [item.id, item.name]))
  async function compare() {
    try { setHistory(await request<Change[]>(projectPath(project, `/snapshots/${later}/changes?previous=${prior}`))) }
    catch (e) { notify(problem(e), 'danger') }
  }
  return <div className="stack">
    <div className="columns">
      <Panel title="Drift timeline" caption="Directory changes and desired-state gaps"><div className="source-list">
        {workspace.drift.length ? workspace.drift.map(event => <button className={'source-button ' + (active?.id === event.id ? 'active' : '')} key={event.id}
          onClick={() => { setSelected(event.id);setHistory(null) }}><span className="row-icon"><History size={18} /></span><span><strong>{date(event.at)} UTC</strong>
          <small>{event.changes.length} changes · {event.requirements.length} requirement gaps</small></span><Badge value={event.severity} /></button>) :
          <Empty title="No drift recorded" detail="Run discovery again after a change to obtain a historical comparison." />}
      </div></Panel>
      <Panel title="Historical comparison" caption="Inspect any two snapshots from the same profile."><div className="panel-body stack compact">
        <label>Earlier snapshot<select value={prior} onChange={e => setPrior(e.target.value)}><option value="">Select snapshot</option>{workspace.snapshots.map(item =>
          <option key={item.id} value={item.id}>v{item.version} · {human(item.mode)} · {date(item.collected_at, true)}</option>)}</select></label>
        <label>Later snapshot<select value={later} onChange={e => setLater(e.target.value)}><option value="">Select snapshot</option>
          {workspace.snapshots.map(item => <option key={item.id} value={item.id}>v{item.version} · {human(item.mode)} · {date(item.collected_at, true)}</option>)}</select></label>
        <button className="secondary" onClick={compare} disabled={!prior || !later || prior === later}>Compare snapshots</button>
      </div></Panel>
    </div>
    <Panel title={history ? 'Snapshot changes' : 'Recorded configuration drift'} caption={active && !history ? active.recommendation : undefined}>
      {!value.length ? <Empty title="No object changes in this comparison" detail="Desired-state divergence, if present, is shown below." /> :
        <div className="table-scroll"><table><thead><tr><th>Change</th><th>Object</th><th>Fields or relationship</th><th>Evidence</th></tr></thead><tbody>
          {value.map((item, i) => <tr key={i}><td><Badge value={item.change} /></td><td>{names.get(item.object) ?? item.object}
            {item.target && <small>{names.get(item.target) ?? item.target}</small>}</td><td>{item.fields.join(', ') || '—'}</td>
            <td>{item.evidence.map(id => <EvidenceLink key={id} id={id} show={show} />)}</td></tr>)}
        </tbody></table></div>}
    </Panel>
    {!history && !!active?.requirements.length && <Panel title="Desired-state deviations">
      <div className="table-scroll"><table><thead><tr><th>Target</th><th>Requirement</th><th>Result</th><th>Evidence</th></tr></thead><tbody>
        {active.requirements.map(item => <tr key={item.requirement_id}><td>{item.target}</td><td>{item.requirement_id}</td>
          <td><Badge value={item.status} /></td><td>{item.evidence_ids.map(id => <EvidenceLink key={id} id={id} show={show} />)}</td></tr>)}
      </tbody></table></div></Panel>}
  </div>
}
export function Assistant({ project, snapshot, show, capable }: { project: string; snapshot: Snapshot; show: ShowEvidence; capable: (action: string) => boolean }) {
  const [question, setQuestion] = useState('')
  const [history, setHistory] = useState<{ question: string; answer: Answer }[]>([])
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  async function ask(query: string) {
    if (!query.trim() || busy) return
    setBusy(true);setError('');setQuestion('')
    try {
      const res = await request<Answer>(projectPath(project, '/assistant'), json('POST', { text: query, snapshot_id: snapshot.id }))
      setHistory(value => [{ question: query, answer: res }, ...value])
    } catch (e) { setError(problem(e)) }
    finally { setBusy(false) }
  }
  return <div className="assistant-grid">
    <Panel title="Directory evidence assistant" caption={`Grounded retrieval · snapshot v${snapshot.version}`}>
      <div className="panel-body stack">
        {!history.length && !busy && <Empty title="Ask about the directory" detail="Explore topology, membership, policies and source evidence." />}
        {history.map((entry, index) => <article className="answer" key={index}><div className="question"><MessageSquareText size={19} /><strong>{entry.question}</strong></div>
          <div className="answer-body"><h3>{entry.answer.summary}</h3>
            {entry.answer.facts.map((fact, i) => <div className="answer-fact" key={i}><strong>{String(fact.observed ?? fact.approved_requirement ?? 'Evidence')}</strong>
              {!!fact.visibility && <Badge value={String(fact.visibility)} />}
              {!!fact.values && <pre>{JSON.stringify(fact.values, null, 2)}</pre>}
              {!!fact.calculated_members && <p>Calculated members · {(fact.calculated_members as string[]).join(', ') || 'None observed'}</p>}
              {!!fact.calculated_groups && <p>Calculated groups · {(fact.calculated_groups as string[]).join(', ') || 'None observed'}</p>}
              {typeof fact.evidence_id === 'string' && <EvidenceLink id={fact.evidence_id} show={show} />}</div>)}
            {entry.answer.limitations.map(limit => <Callout key={limit}>{limit}</Callout>)}
          </div></article>)}
        {busy && <Wait label="Searching recorded evidence" />}{error && <Callout tone="danger">{error}</Callout>}
        <form className="assistant-input" onSubmit={e => { e.preventDefault();void ask(question) }}><input aria-label="Ask a directory question" placeholder="Ask about the observed infrastructure" value={question}
          maxLength={800} disabled={!capable('assistant')} onChange={e => setQuestion(e.target.value)} />
          <button className="primary" disabled={!capable('assistant') || busy || !question.trim()}><Send size={17} /> Ask</button></form>
      </div>
    </Panel>
    <Panel title="Suggested questions" caption="Searches stay within this project."><div className="panel-body mini-list">
      {['Which domain controllers are present?', 'Show directory password and lockout policy', 'Which services show Wazuh or Sysmon?', 'How many groups and users are observed?'].map(q =>
        <button className="source-button" disabled={!capable('assistant') || busy} key={q} onClick={() => void ask(q)}><span>{q}</span><ChevronRight size={16} /></button>)}</div>
      <div className="panel-body"><Callout>Responses cite recorded evidence. The assistant has no directory execution capability.</Callout></div>
    </Panel>
    {capable('assistant') && <CloudEvaluation key={snapshot.id} project={project} snapshot={snapshot} show={show} />}
    {capable('assistant') && <PolicyExplanations key={snapshot.id} project={project} snapshot={snapshot} show={show} />}
  </div>
}

type PolicyExplanation = {
  table_id: string | null
  controls: { id: string; title: string; status: string; exception_id: string | null
    basis: { predicate: string; state: string; evidence_id: string | null }[] }[]
}

function PolicyExplanations({ project, snapshot, show }: { project: string; snapshot: Snapshot; show: ShowEvidence }) {
  const path = projectPath(project, `/snapshots/${snapshot.id}/policy-explanations`)
  const [result, setResult] = useState<PolicyExplanation | null>(null)
  const [selected, setSelected] = useState('')
  const [review, setReview] = useState<{ outcome: string; latency_ms: number } | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  useEffect(() => {
    let live = true
    void request<PolicyExplanation>(path).then(value => { if (live) setResult(value) })
      .catch(cause => { if (live) setError(problem(cause)) })
    return () => { live = false }
  }, [path])
  async function regenerate() {
    setBusy(true); setError('')
    try {
      setReview(await request<NonNullable<typeof review>>(projectPath(project, '/assistant/policy-table'), json('POST')))
      setResult(await request<PolicyExplanation>(path))
    } catch (cause) { setError(problem(cause)) }
    finally { setBusy(false) }
  }
  const control = result?.controls.find(item => item.id === selected) ?? result?.controls[0]
  return <Panel title="Evidence for policy decisions" caption="Validated OpenRouter decision table applied locally to this snapshot">
    <div className="panel-body stack compact">
      <button className="secondary" disabled={busy} onClick={() => void regenerate()}>
        {busy ? 'Validating…' : 'Generate policy decision table'}
      </button>
      {review && <p><Badge value={review.outcome} /> · {(review.latency_ms / 1000).toFixed(2)} seconds</p>}
      {error && <Callout tone="danger">{error}</Callout>}
      {result && !result.table_id && <p>Generate a verified table to explain locally evaluated controls.</p>}
      {control && <>
        <label>Control explanation<select value={control.id} onChange={event => setSelected(event.target.value)}>
          {result?.controls.map(item => <option key={item.id} value={item.id}>{item.title}</option>)}
        </select></label>
        <Badge value={control.status} />
        <ul>{control.basis.map(check => <li key={check.predicate}>
          {human(check.predicate.replace('/', ' · '))} · {human(check.state)}
          {check.evidence_id && <EvidenceLink id={check.evidence_id} show={show} />}
        </li>)}</ul>
      </>}
    </div>
  </Panel>
}

function CloudEvaluation({ project, snapshot, show }: { project: string; snapshot: Snapshot; show: ShowEvidence }) {
  const [scenario, setScenario] = useState('below')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [result, setResult] = useState<{
    outcome: string; latency_ms: number; baseline: { status: string }; attribution_match: boolean | null;
  } | null>(null)
  const [assessment, setAssessment] = useState<{
    status: string; evidence_id: string | null; observed_minimum: number | null; required_minimum: number;
    fictional_evaluation: { outcome: string } | null;
  } | null>(null)
  const assessmentPath = projectPath(project, `/snapshots/${snapshot.id}/password-length-assessment`)
  useEffect(() => {
    let mounted = true
    void request<NonNullable<typeof assessment>>(assessmentPath).then(row => { if (mounted) setAssessment(row) })
      .catch(cause => { if (mounted) setError(problem(cause)) })
    return () => { mounted = false }
  }, [assessmentPath])
  async function run() {
    setBusy(true); setError(''); setResult(null)
    try {
      setResult(await request<NonNullable<typeof result>>(projectPath(project, '/assistant/cloud-evaluation'),
        json('POST', { case: scenario })))
      setAssessment(await request<NonNullable<typeof assessment>>(assessmentPath))
    } catch (cause) { setError(problem(cause)) }
    finally { setBusy(false) }
  }
  return <Panel title="OpenRouter reasoning evaluation" caption="Nemotron 3.5 Lightning · fixed fictional evidence">
    <div className="panel-body stack compact">
      {assessment && <dl className="facts"><dt>Observed domain minimum</dt><dd>{assessment.observed_minimum ?? 'Unavailable'}</dd>
        <dt>Local assessment</dt><dd><Badge value={assessment.status} /> · minimum {assessment.required_minimum}
          {assessment.evidence_id && <EvidenceLink id={assessment.evidence_id} show={show} />}</dd>
        <dt>Analogous fictional case</dt><dd>{assessment.fictional_evaluation?.outcome ?? 'Awaiting evaluation'}</dd></dl>}
      <label>Evidence case<select value={scenario} disabled={busy} onChange={event => { setScenario(event.target.value); setResult(null) }}>
        <option value="below">Below threshold</option><option value="equal">At threshold</option>
        <option value="above">Above threshold</option><option value="missing">Missing observation</option>
        <option value="partial">Partial coverage</option><option value="stale">Stale observation</option>
      </select></label>
      <button className="secondary" disabled={busy} onClick={() => void run()}>
        {busy ? 'Evaluating…' : 'Send fictional case to OpenRouter'}
      </button>
      {error && <Callout tone="danger">{error}</Callout>}
      {result && <dl className="facts"><dt>Validation</dt><dd><Badge value={result.outcome} /></dd>
        <dt>Deterministic result</dt><dd>{result.baseline.status}</dd>
        <dt>Evidence attribution</dt><dd>{result.attribution_match === null ? 'Unavailable' : result.attribution_match ? 'Matched' : 'Rejected'}</dd>
        <dt>Latency</dt><dd>{(result.latency_ms / 1000).toFixed(2)} seconds</dd></dl>}
    </div>
  </Panel>
}
export function Reports({ project, snapshot, canReport }: {project: string; snapshot: Snapshot; canReport: boolean}) {
  const [audience, setAudience] = useState('public')
  const [showPreview, setShowPreview] = useState(false)
  const [preview, setPreview] = useState('')
  const [error, setError] = useState('')
  function reportUrl(format: string) { return projectPath(project, `/reports/${snapshot.id}?format=${format}&audience=${audience}`) }
  useEffect(() => {
    if (!showPreview) return
    setError('');setPreview('')
    void request<string>(reportUrl('html')).then(setPreview).catch(e => setError(problem(e)))
  }, [project, audience, snapshot.id, showPreview])
  return <div className="stack">
    <Panel title="Architecture and posture report" caption={`Generated from snapshot v${snapshot.version} · ${date(snapshot.collected_at)} UTC`}>
      <div className="panel-body stack">
        <div className="entity-heading"><span className="report-icon"><FileBarChart size={29} /></span><div><h3>Enterprise directory assessment</h3>
          <p>Inventory, relationships, control results, coverage and configuration gaps.</p></div></div>
        <div className="split-toolbar"><label>Report audience<select value={audience} onChange={e => setAudience(e.target.value)}><option value="public">Public summary</option>
          <option value="internal">Internal technical report</option></select></label>
          <button className="primary" disabled={!canReport} onClick={() => setShowPreview(true)}><BookOpenCheck size={17} /> Generate preview</button></div>
        {audience === 'internal' && <Callout tone="warning">Internal reports include project topology and identity evidence.</Callout>}
        {canReport && <div className="report-formats">{['html','pdf','json','csv','yaml'].map(format => <a href={reportUrl(format)} className="secondary" key={format}><Download size={16} /> {format.toUpperCase()}</a>)}</div>}
      </div>
    </Panel>
    {showPreview && <Panel title="Generated report">{error ? <Callout tone="danger">{error}</Callout> : preview ?
      <iframe title="Architecture report preview" sandbox="" srcDoc={preview} className="report-preview" /> : <Wait />}</Panel>}
  </div>
}
export function Settings({ profile, session, project, capable, notify }: {
  profile: Profile | undefined; session: Session; project: string; capable: (action: string) => boolean; notify: Notify
}) {
  const [catalog, setCatalog] = useState('')
  const [provider, setProvider] = useState<ProviderStatus | null>(null)
  const [consent, setConsent] = useState(false)
  const [probing, setProbing] = useState(false)
  const [runtime, setRuntime] = useState<{
    worker: string; database: { engine: string; journal: string }; task_counts: Record<string, number>;
    recent_delivery: Record<string, number>; recovery: Record<string, { status: string; at: string }>;
  } | null>(null)
  const [runtimeError, setRuntimeError] = useState('')
  const [domains, setDomains] = useState<Record<string, DomainObservation> | null>(null)
  const [domainsError, setDomainsError] = useState('')
  useEffect(() => {
    setProvider(null)
    setConsent(false)
    setRuntime(null)
    setRuntimeError('')
    void request<NonNullable<typeof runtime>>(projectPath(project, '/operations/status')).then(setRuntime)
      .catch(error => setRuntimeError(problem(error)))
    if (capable('assistant')) {
      void request<ProviderStatus>(projectPath(project, '/inference/status')).then(setProvider)
        .catch(error => notify(problem(error), 'danger'))
    }
  }, [project])
  useEffect(() => {
    let mounted = true
    setDomains(null); setDomainsError('')
    void request<Record<string, DomainObservation>>(projectPath(project, '/directory-domains'))
      .then(value => { if (mounted) setDomains(value) })
      .catch(cause => { if (mounted) setDomainsError(problem(cause)) })
    return () => { mounted = false }
  }, [project])
  async function probe() {
    setProbing(true)
    try {
      const result = await request<{ available: boolean }>(projectPath(project, '/inference/probe'), {
        ...json('POST', { consent }), signal: AbortSignal.timeout(65_000),
      })
      notify(result.available ? 'Configured model is reachable' : 'Configured model is unavailable', result.available ? 'success' : 'danger')
    } catch (error) { notify(problem(error), 'danger') }
    finally { setProbing(false); setConsent(false) }
  }
  async function save() {
    try { await request(projectPath(project,'/catalogs'),json('POST',JSON.parse(catalog)));setCatalog('');notify('Custom baseline added','success') }
    catch (e) { notify(problem(e), 'danger') }
  }
  return <div className="stack"><div className="columns">
    <Panel title="Infrastructure profile" caption="Managed by the service operator"><div className="panel-body">
      {profile ? <dl className="facts"><dt>Profile</dt><dd>{profile.label}</dd><dt>Domain</dt><dd>{profile.domain}</dd>
        <dt>Discovery transport</dt><dd>{profile.discovery_transport}</dd>
        <dt>Managed write scope</dt><dd>{profile.scope ?? 'No write scope configured'}</dd><dt>Execution connector</dt><dd>{profile.connectors.join(', ') || 'Unavailable'}</dd>
        <dt>Enrolled Windows controls</dt><dd>{profile.windows_controls.length || 'None'}</dd>
        <dt>Drift interval</dt><dd>{profile.poll_seconds ? `${profile.poll_seconds} seconds` : 'Manual discovery'}</dd></dl> :
        <Empty title="No profile configured" detail="Load an approved infrastructure profile in the service configuration." />}
    </div></Panel>
    <Panel title="Access and integrations" caption="Project-specific permissions"><div className="panel-body stack compact">
      <dl className="facts"><dt>Organization</dt><dd>{session.organization}</dd><dt>Project</dt><dd>{project}</dd><dt>Current role</dt><dd>{human(session.projects[project])}</dd></dl>
      <div className="inline-actions"><Badge value="Scoped sessions" /><Badge value="Independent approvals" /></div>
      <Callout>External event and evidence routes require integration permissions.</Callout>
    </div></Panel></div>
    <Panel title="Operations evidence" caption="Current worker, project task history and workspace recovery">
      {runtime ? <div className="panel-body"><dl className="facts">
        <dt>Worker</dt><dd><Badge value={runtime.worker} /></dd>
        <dt>Database</dt><dd>{runtime.database.engine} · {runtime.database.journal.toUpperCase()}</dd>
        <dt>Queued tasks</dt><dd>{runtime.task_counts.QUEUED ?? 0}</dd>
        <dt>Unknown task outcomes</dt><dd>{runtime.task_counts.UNKNOWN ?? 0}</dd>
        <dt>Last backup</dt><dd>{runtime.recovery.backup ? date(runtime.recovery.backup.at) : 'No recorded workspace backup'}</dd>
        <dt>Last restore</dt><dd>{runtime.recovery.restore ? date(runtime.recovery.restore.at) : 'No recorded workspace restore'}</dd>
        <dt>Recent delivery receipts</dt><dd>{runtime.recent_delivery.accepted ?? 0} accepted · {runtime.recent_delivery.failed ?? 0} failed</dd>
      </dl></div> : runtimeError ? <Callout tone="danger">{runtimeError}</Callout> : <Wait label="Loading operations evidence" />}
    </Panel>
    <Panel title="Directory domains" caption="Configured profiles and forests reported during native discovery">
      {domainsError ? <Callout tone="danger">{domainsError}</Callout> : !domains ? <Wait label="Loading domains" />
        : <div className="panel-body mini-list">{Object.entries(domains).map(([domain, entry]) => <div key={domain}>
          <strong>{domain}</strong>
          {entry.profiles.map(source => {
            const latest = source.latest_discovery
            const pending = latest && !['COMPLETED', 'PARTIAL'].includes(latest.status)
            return <p key={source.id}>{source.label} · {source.observed_at ? date(source.observed_at) : 'No successful discovery'}
              {source.domain_sid && <small> · {source.domain_sid}</small>}
              {pending && <small> · {human(latest.status)}{latest.detail && ` · ${human(latest.detail)}`}</small>}</p>
          })}
          {Object.entries(entry.reported_forests).map(([forest, observation]) => {
            const otherDomains = observation.members.filter(member => member !== forest)
            const partial = observation.membership_sources?.some(source => source.visibility === 'PARTIALLY_OBSERVED')
            return <p key={forest}>Reported forest {forest}
              {otherDomains.length > 0 && <small> · Additional domains {otherDomains.join(', ')}</small>}
              {partial ? <small> · Partial membership coverage</small>
                : !observation.members.length && <small> · Membership coverage unavailable</small>}</p>
          })}
        </div>)}</div>}
    </Panel>
    {capable('assistant') && provider?.configured && <Panel title="Model provider" caption="Requirement suggestions and provider usage">
      {provider?.configured ? <div className="panel-body stack compact">
        <dl className="facts"><dt>Provider</dt><dd>{provider.provider} · {provider.model}</dd>
          <dt>Mode</dt><dd>{human(provider.mode)}</dd><dt>Tokens today</dt><dd>{provider.usage.tokens} / {provider.daily_tokens}</dd>
          <dt>Cost today</dt><dd>${(provider.usage.cost_micros / 1_000_000).toFixed(4)} USD</dd>
          <dt>Attempts</dt><dd>{provider.usage.attempts} · {provider.usage.completed} completed · {provider.usage.estimated_attempts} estimated</dd>
          <dt>Provider time</dt><dd>{(provider.usage.duration_ms / 1000).toFixed(2)} seconds</dd></dl>
        <div className="inline-actions">
          {provider.mode === 'remote' && <label className="check"><input type="checkbox" checked={consent}
            onChange={e => setConsent(e.target.checked)} /> I approve checking the remote provider.</label>}
          <button className="secondary" onClick={probe} disabled={probing || (provider.mode === 'remote' && !consent)}>Check availability</button>
        </div>
      </div> : <div className="panel-body"><p>Configure a provider to generate suggestions from reviewed document excerpts.</p></div>}
    </Panel>}
    {capable('publish') && <Panel title="Custom baseline" caption="Create a typed catalog with project-specific evidence predicates."><div className="panel-body stack compact">
      <label>Catalog JSON<textarea rows={5} className="mono" value={catalog} onChange={e => setCatalog(e.target.value)} placeholder='{"name":"enterprise-policy","controls":[…]}' /></label>
      <button className="secondary" onClick={save} disabled={!catalog.trim()}><ShieldCheck size={16} /> Save catalog</button></div></Panel>}
  </div>
}
