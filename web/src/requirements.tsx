import { useEffect, useRef, useState } from 'react'
import { Check, ClipboardList, Code2, FileText, Layers3, Search, UploadCloud } from 'lucide-react'
import type { Desired, DesiredChange, DocumentDetail, DocumentRecord, GreenfieldPlan, Intent, ModelSuggestion, Profile, ProviderStatus, Requirement, RequirementKnowledge, Workspace } from './api'
import { date, display, human, json, projectPath, request } from './api'
import { Badge, Callout, Empty, Modal, Panel, problem, Wait } from './ui'
import type { Notify } from './ui'

export function intentLabel(intent: Intent | null) {
  if (!intent) return 'Unresolved intent'
  if (intent.type === 'membership') return `${intent.require_existing ? 'Retain' : intent.present ? 'Grant' : 'Revoke'} · ${intent.member.path} → ${intent.group.path}`
  if (intent.type === 'object') return `${intent.disabled ? (intent.require_existing ? 'Deactivate' : 'Stage disabled') : human(intent.target.kind)} · ${intent.target.path}`
  if (intent.type === 'assertion') return `${intent.deployment_gate ? 'Gate' : 'Assert'} · ${intent.section}/${intent.attribute} ${intent.operator} ${display(intent.expected)}`
  if (intent.type === 'business') return `${human(intent.family)} · ${intent.subject}`
  if (intent.type === 'windows_control') return `Windows control · ${intent.control} → ${intent.desired === null ? 'Absent' : display(intent.desired)}`
  return `${human(intent.category)} · ${intent.subject}`
}

const languages = { en: 'English', fr: 'French', mixed: 'Mixed language', und: 'Language undetermined' }

export function Documents({ project, purpose, refresh, notify, capable }: {
  project: string; purpose: 'requirements' | 'lifecycle'; refresh: () => void; notify: Notify; capable: (action: string) => boolean
}) {
  const [docs, setDocs] = useState<DocumentRecord[]>([])
  const [selected, setSelected] = useState('')
  const [detail, setDetail] = useState<DocumentDetail | null>(null)
  const [review, setReview] = useState<Requirement | null>(null)
  const [file, setFile] = useState<File | null>(null)
  const [synthetic, setSynthetic] = useState(false)
  const [busy, setBusy] = useState(false)
  const [loading, setLoading] = useState(true)
  const [filter, setFilter] = useState('all')
  const [provider, setProvider] = useState<ProviderStatus | null>(null)
  const input = useRef<HTMLInputElement>(null)
  const lifecycle = purpose === 'lifecycle'
  const load = async () => {
    const values = (await request<DocumentRecord[]>(projectPath(project, '/documents'))).filter(doc => doc.purpose === purpose)
    setDocs(values)
    setSelected(id => values.some(doc => doc.id === id) ? id : values[0]?.id ?? '')
  }
  const read = (id: string) => request<DocumentDetail>(projectPath(project, '/documents/' + id)).then(setDetail)
  useEffect(() => {
    setSelected(''); setDetail(null); setFilter('all'); setFile(null); setLoading(true)
    void load().catch(error => notify(problem(error), 'danger')).finally(() => setLoading(false))
  }, [project, purpose])
  useEffect(() => {
    if (selected) void read(selected).catch(error => notify(problem(error), 'danger'))
  }, [project, selected])
  useEffect(() => {
    setProvider(null)
    if (!lifecycle && capable('review') && capable('assistant')) {
      void request<ProviderStatus>(projectPath(project, '/inference/status')).then(setProvider)
        .catch(error => notify(problem(error), 'danger'))
    }
  }, [project, lifecycle])
  async function upload() {
    if (!file) return
    setBusy(true)
    try {
      const uploaded = await request<DocumentDetail>(projectPath(project, `/documents?purpose=${purpose}&synthetic=${synthetic}`), {
        method: 'POST', headers: { 'Content-Type': 'application/octet-stream', 'X-Document-Name': encodeURIComponent(file.name) }, body: file,
      })
      await load(); setSelected(uploaded.document.id); setDetail(uploaded); setFile(null)
      if (input.current) input.current.value = ''
      notify(lifecycle ? 'Lifecycle proposals created' : 'Document parsed and requirements extracted', 'success')
    } catch (error) { notify(problem(error), 'danger') }
    finally { setBusy(false) }
  }
  const requirements = detail?.requirements ?? []
  const ready = requirements.filter(req => req.state === 'APPROVED').length
  const questions = requirements.filter(req => req.state === 'NEEDS_CLARIFICATION').length
  const visible = requirements.filter(req => filter === 'all' || req.state === filter)

  return <div className="stack">
    <div className="document-grid">
      <Panel title={lifecycle ? 'Import an HR change file' : 'Import a requirements document'} caption={lifecycle ? 'CSV or XLSX · 5 MiB per upload' : 'Text, Markdown, PDF, DOCX, XLSX, CSV, JSON, YAML · 5 MiB'}>
        <div className="panel-body">
          {capable('upload') ? <><label className="dropzone"><UploadCloud size={27} /><strong>{file?.name ?? 'Choose a file'}</strong>
            <span>{file ? `${(file.size / 1024).toFixed(1)} KiB selected` : 'Select an approved source document'}</span>
            <input ref={input} aria-label={lifecycle ? 'Select HR file' : 'Select requirements document'} type="file" onChange={e => setFile(e.target.files?.[0] ?? null)}
              accept={lifecycle ? '.csv,.xlsx' : '.txt,.md,.pdf,.docx,.xlsx,.csv,.json,.yaml,.yml'} /></label>
            <div className="split-toolbar upload-actions"><label className="check"><input type="checkbox" checked={synthetic} onChange={e => setSynthetic(e.target.checked)} /> Fictional demonstration source</label>
              <button className="primary" onClick={upload} disabled={!file || busy}>{busy ? 'Parsing…' : 'Upload and parse'}</button></div></>
            : <Callout>Document uploads require an analyst or architecture role.</Callout>}
        </div>
      </Panel>
      <Panel title={lifecycle ? 'Lifecycle batches' : 'Source documents'} caption="Versioned records and parsing provenance">
        {loading ? <Wait /> : !docs.length ? <Empty title="No sources uploaded" detail="Parsed files will appear with their version and review status." /> :
          <div className="source-list">{docs.map(doc => <button key={doc.id} className={'source-button ' + (selected === doc.id ? 'active' : '')} onClick={() => setSelected(doc.id)}>
            <span className="row-icon"><FileText size={17} /></span><span><strong>{doc.name}</strong>
            <small>v{doc.version} · {date(doc.created_at, true)} UTC</small></span>{doc.origin === 'synthetic_demo' && <Badge value="Fictional" />}</button>)}</div>}
      </Panel>
    </div>
    {detail && <Panel title={lifecycle ? 'Proposed lifecycle changes' : 'Extracted requirements'} caption={`${detail.document.name} · v${detail.document.version}`}
      action={<div className="inline-actions"><Badge value={`${ready} approved`} /><Badge value={`${questions} open`} /></div>}>
      {detail.document.truncated && <div className="panel-body"><Callout tone="warning">The parser reached its evidence limit. Review the full source before approving requirements.</Callout></div>}
      {detail.document.exceptions.map(item => <div className="panel-body" key={item.source}><Callout tone="warning">{item.source} · {item.issue}</Callout></div>)}
      <div className="table-toolbar"><span>{requirements.length} extracted records</span><select aria-label="Filter requirements" value={filter} onChange={e => setFilter(e.target.value)}>
        <option value="all">All states</option><option value="NEEDS_CLARIFICATION">Needs clarification</option><option value="PROPOSED">Proposed</option>
        <option value="APPROVED">Approved</option><option value="REJECTED">Rejected</option>
      </select></div>
      {!visible.length ? <Empty title="No requirements in this view" detail="Review the document or choose another status." /> : <div className="table-scroll"><table>
        <thead><tr><th>Proposed intent</th><th>Source</th><th>Owner</th><th>Review state</th><th /></tr></thead><tbody>
        {visible.map(req => <tr key={req.requirement_id}><td><strong>{intentLabel(req.intent)}</strong><small>{req.requirement_id}</small></td>
          <td>{req.source_ref}{req.source && <small>{languages[req.source.language]}</small>}</td><td>{req.owner || 'Unassigned'}</td><td><Badge value={req.state} /></td>
          <td><button className="text-button" aria-label={`Review ${req.requirement_id}`} onClick={() => setReview(req)}>{capable('review') ? 'Review' : 'Inspect'}</button></td></tr>)}
      </tbody></table></div>}
    </Panel>}
    {!lifecycle && detail && <Knowledge key={`${project}/${detail.document.id}/${ready}/${questions}/${requirements.length}`}
      project={project} canPublish={capable('publish')} notify={notify} />}
    {!lifecycle && detail && provider?.configured && capable('review') && <ModelReview
      key={detail.document.id} detail={detail} provider={provider} project={project} notify={notify}
      refresh={() => read(detail.document.id)} />}
    {review && <ReviewDialog requirement={review} project={project} canReview={capable('review')} close={() => setReview(null)} save={async data => {
      await request(projectPath(project, `/requirements/${review.requirement_id}/review`), json('POST', data))
      await read(selected); refresh(); setReview(null); notify('Requirement review saved', 'success')
    }} />}
  </div>
}

function Knowledge({ project, canPublish, notify }: { project: string; canPublish: boolean; notify: Notify }) {
  const [data, setData] = useState<RequirementKnowledge | null>(null)
  const [error, setError] = useState('')
  const [source, setSource] = useState('')
  const [target, setTarget] = useState('')
  const [relation, setRelation] = useState('supersedes')
  const [reason, setReason] = useState('')
  const [busy, setBusy] = useState(false)
  const path = projectPath(project, '/requirements/knowledge')
  const load = () => request<RequirementKnowledge>(path).then(setData)
  useEffect(() => { void load().catch(cause => setError(problem(cause))) }, [project])
  async function record() {
    setBusy(true); setError('')
    try {
      await request(path, json('POST', { source_id: source, target_id: target, relation, reason }))
      await load(); setReason(''); notify('Requirement relationship recorded', 'success')
    } catch (cause) { setError(problem(cause)) }
    finally { setBusy(false) }
  }
  return <Panel title="Requirement relationships" caption="Current document versions and reviewed decisions">
    <div className="panel-body stack compact">
      {error && <Callout tone="danger">{error}</Callout>}
      {!data && !error && <Wait />}
      {data && <>
        {Object.entries(data.conflicts).length ? Object.entries(data.conflicts).map(([subject, ids]) =>
          <Callout key={subject} tone="warning"><strong>{subject}</strong>{ids.map(id => {
            const item = data.requirements.find(row => row.requirement_id === id)
            return <p key={id}>{item?.source_ref} · {item?.original}</p>
          })}</Callout>) : <span>No open contradictions in current requirements.</span>}
        {data.links.length > 0 && <div className="mini-list">{data.links.map(link =>
          <p key={link.id ?? `${link.source_id}/${link.target_id}/${link.relation}`}><strong>{human(link.relation)}</strong>
            {' · '}{link.source_id} → {link.target_id}{link.reason && <> · {link.reason}</>}</p>)}</div>}
        {canPublish && data.requirements.length > 1 && <details><summary>Record a relationship or decision</summary>
          <div className="stack compact">
            <div className="columns">
              <label>Source requirement<select value={source} onChange={event => setSource(event.target.value)}><option value="">Select requirement</option>
                {data.requirements.map(item => <option key={item.requirement_id} value={item.requirement_id}>{item.original.slice(0, 95)}</option>)}
              </select></label>
              <label>Related requirement<select value={target} onChange={event => setTarget(event.target.value)}><option value="">Select requirement</option>
                {data.requirements.map(item => <option key={item.requirement_id} value={item.requirement_id}>{item.original.slice(0, 95)}</option>)}
              </select></label>
            </div>
            <label>Relationship<select value={relation} onChange={event => setRelation(event.target.value)}>
              <option value="supersedes">Supersedes</option><option value="exception_to">Exception to</option>
              <option value="depends_on">Depends on</option><option value="references">References</option>
            </select></label>
            <label>Decision evidence<textarea value={reason} rows={2} onChange={event => setReason(event.target.value)} /></label>
            <button className="secondary" disabled={busy || !source || !target || source === target || reason.trim().length < 8}
              onClick={() => void record()}>Record decision</button>
          </div>
        </details>}
      </>}
    </div>
  </Panel>
}

function ModelReview({ detail, provider, project, notify, refresh }: {
  detail: DocumentDetail; provider: Extract<ProviderStatus, { configured: true }>; project: string;
  notify: Notify; refresh: () => Promise<void>
}) {
  const [references, setReferences] = useState(new Set<string>())
  const [consent, setConsent] = useState(false)
  const [busy, setBusy] = useState(false)
  const path = projectPath(project, `/documents/${detail.document.id}/suggestions`)
  async function propose() {
    setBusy(true)
    try {
      const items = await request<ModelSuggestion[]>(path, {
        ...json('POST', { references: [...references], consent }), signal: AbortSignal.timeout(200_000),
      })
      await refresh()
      setConsent(false)
      notify(`${items.length} model suggestions recorded`, 'success')
    } catch (error) { notify(problem(error), 'danger') }
    finally { setBusy(false) }
  }
  async function adopt(id: string) {
    setBusy(true)
    try {
      await request(path + `/${id}/adopt`, json('POST'))
      await refresh()
      notify('Draft requirement added for review', 'success')
    } catch (error) { notify(problem(error), 'danger') }
    finally { setBusy(false) }
  }
  return <Panel title="Model suggestions" caption={`${human(provider.mode)} provider · ${provider.model}`}>
    <div className="panel-body stack compact">
      <details><summary>Select source excerpts ({references.size}/20)</summary><div className="mini-list checks">
        {detail.document.segments.map(item => <label className="check" key={item.reference}>
          <input type="checkbox" checked={references.has(item.reference)} disabled={busy || (!references.has(item.reference) && references.size === 20)}
            onChange={event => {
              setConsent(false)
              const checked = event.target.checked
              setReferences(previous => {
              const updated = new Set(previous)
              if (checked) updated.add(item.reference)
              else updated.delete(item.reference)
              return updated
              })
            }} />
          <span><strong>{item.reference}</strong> · {item.text.slice(0, 220)}</span>
        </label>)}
      </div></details>
      <label className="check"><input type="checkbox" checked={consent} onChange={e => setConsent(e.target.checked)} />
        I approve sharing these redacted excerpts with the {provider.mode} provider.
      </label>
      <button className="secondary" onClick={propose} disabled={!consent || !references.size || busy}>
        {busy ? 'Working…' : 'Generate requirement suggestions'}
      </button>
      {detail.suggestions?.map(item => <div key={item.id} className="split-toolbar">
        <div><strong>{intentLabel(item.intent)}</strong><small> · {item.source_ref}</small>
          {item.intent.type === 'design' && <p>{item.intent.specification}</p>}</div>
        {item.state === 'ADOPTED' ? <Badge value="Added for review" /> :
          <button className="secondary" onClick={() => void adopt(item.id)} disabled={busy}>Add for review</button>}
      </div>)}
    </div>
  </Panel>
}

function ReviewDialog({ requirement, project, canReview, close, save }: { requirement: Requirement; project: string; canReview: boolean; close: () => void; save: (data: unknown) => Promise<void> }) {
  const [owner, setOwner] = useState(requirement.owner ?? '')
  const [scope, setScope] = useState(requirement.scope ?? '')
  const [note, setNote] = useState(requirement.review_note ?? '')
  const [typed, setTyped] = useState(requirement.intent ? JSON.stringify(requirement.intent, null, 2) : '')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [profiles, setProfiles] = useState<Profile[]>([])
  const [controlId, setControlId] = useState('')
  useEffect(() => {
    if (canReview) void request<Profile[]>(projectPath(project, '/profiles')).then(setProfiles).catch(e => setError(problem(e)))
  }, [canReview, project])
  const controls = profiles.flatMap(profile => profile.windows_controls.map(control => ({
    ...control, key: `${profile.id}/${control.id}`, label: profile.label,
  })))
  const enrolled = controls.find(item => item.key === controlId)
  async function decide(decision: 'approve' | 'reject') {
    setBusy(true); setError('')
    try {
      await save(decision === 'reject' ? { decision, note } : { decision, note, owner, scope, intent: typed ? JSON.parse(typed) : null })
    } catch (e) { setError(problem(e)) }
    finally { setBusy(false) }
  }
  return <Modal title="Requirement review" close={close}>
    <div className="stack compact">
      <div className="split-toolbar"><span className="mono">{requirement.requirement_id}</span><Badge value={requirement.state} /></div>
      <blockquote><small>{requirement.source_ref}{requirement.source && ` · ${languages[requirement.source.language]}`}</small><p>{requirement.original}</p></blockquote>
      {requirement.supporting_sources?.length ? <small>Supporting evidence · {requirement.supporting_sources.map(span => span.reference).join(', ')}</small> : null}
      {requirement.interpretation && <details><summary>Original {requirement.interpretation.origin} interpretation</summary>
        <pre className="code-preview">{JSON.stringify(requirement.interpretation.meaning ?? requirement.interpretation.intent, null, 2)}</pre>
      </details>}
      {requirement.questions.map(question => <Callout key={question} tone="warning">{question}</Callout>)}
      {canReview && requirement.state !== 'REJECTED' && <>
        <div className="columns"><label>Business owner<input value={owner} onChange={e => setOwner(e.target.value)} /></label>
          <label>Approved scope<input value={scope} onChange={e => setScope(e.target.value)} /></label></div>
        {controls.length > 0 && <details><summary>Map to an enrolled Windows control</summary>
          <div className="columns">
            <label>Windows control<select value={controlId} onChange={event => setControlId(event.target.value)}>
              <option value="">Select control</option>{controls.map(control => <option key={control.key} value={control.key}>
                {control.label} · {control.id} · {human(control.family)}</option>)}
            </select></label>
            {enrolled && <label>Desired value<select key={enrolled.key} defaultValue="" onChange={event => {
              if (event.target.value) setTyped(JSON.stringify({ type: 'windows_control', control: enrolled.id, desired: JSON.parse(event.target.value) }, null, 2))
            }}><option value="">Select value</option>
              {enrolled.values.map(value => <option key={JSON.stringify(value)} value={JSON.stringify(value)}>{value === null ? 'Absent' : display(value)}</option>)}
            </select></label>}
          </div>
        </details>}
        <label>Typed intent<textarea className="mono" rows={7} value={typed} onChange={e => setTyped(e.target.value)} /></label>
        <label>Clarification note<textarea rows={2} value={note} onChange={e => setNote(e.target.value)} /></label>
        {error && <Callout tone="danger">{error}</Callout>}
        <div className="inline-actions end"><button className="secondary" onClick={() => decide('reject')} disabled={busy}>Reject requirement</button>
          <button className="primary" onClick={() => decide('approve')} disabled={busy}><Check size={16} /> Approve requirement</button></div>
      </>}
    </div>
  </Modal>
}

export function Architecture({ workspace, project, capable, notify, refresh }: {
  workspace: Workspace; project: string; capable: (action: string) => boolean; notify: Notify; refresh: () => void
}) {
  const [documents, setDocuments] = useState<DocumentRecord[]>([])
  const [versions, setVersions] = useState<Desired[]>([])
  const [source, setSource] = useState('')
  const [items, setItems] = useState<Requirement[]>([])
  const [included, setIncluded] = useState(new Set<string>())
  const [visitedSources, setVisitedSources] = useState(new Set<string>())
  const [name, setName] = useState('')
  const [format, setFormat] = useState('yaml')
  const [code, setCode] = useState('')
  const [version, setVersion] = useState('')
  const [previous, setPrevious] = useState('')
  const [changes, setChanges] = useState<DesiredChange[] | null>(null)
  const [busy, setBusy] = useState(false)
  const chosen = versions.find(item => item.id === version) ?? workspace.desired
  function fetchVersions() {
    if (!workspace.active_profile) { setVersions([]); return }
    return request<Desired[]>(projectPath(project, '/desired?profile=' + workspace.active_profile)).then(setVersions)
  }
  useEffect(() => {
    setIncluded(new Set()); setVisitedSources(new Set())
  }, [project])
  useEffect(() => {
    void request<DocumentRecord[]>(projectPath(project, '/documents')).then(values => { setDocuments(values); setSource(values[0]?.id ?? '') })
      .catch(e => notify(problem(e), 'danger'))
    void fetchVersions()?.catch(e => notify(problem(e), 'danger'))
  }, [project, workspace.active_profile, workspace.desired?.id])
  useEffect(() => {
    if (!source) { setItems([]); return }
    let active = true
    void Promise.all([
      request<DocumentDetail>(projectPath(project, '/documents/' + source)),
      request<RequirementKnowledge>(projectPath(project, '/requirements/knowledge')),
    ]).then(([result, knowledge]) => {
      if (!active) return
      const current = new Set(knowledge.requirements.map(item => item.requirement_id))
      const approved = result.requirements.filter(req => req.state === 'APPROVED' && current.has(req.requirement_id)
        && !knowledge.superseded.includes(req.requirement_id))
      setItems(approved)
      if (!visitedSources.size) setIncluded(new Set(approved.map(req => req.requirement_id)))
      setVisitedSources(previous => new Set([...previous, source]))
    }).catch(e => notify(problem(e), 'danger'))
    return () => { active = false }
  }, [project, source])
  useEffect(() => {
    if (!chosen) { setCode(''); return }
    void request<unknown>(projectPath(project, `/desired/${chosen.id}/code?format=${format}`)).then(value => setCode(typeof value === 'string' ? value : JSON.stringify(value, null, 2)))
      .catch(e => notify(problem(e), 'danger'))
  }, [project, chosen?.id, format])
  useEffect(() => {
    setChanges(null)
    if (chosen && previous && chosen.id !== previous) {
      let active = true
      void request<DesiredChange[]>(projectPath(project, `/desired/${chosen.id}/changes?previous=${previous}`))
        .then(rows => { if (active) setChanges(rows) })
        .catch(error => notify(problem(error), 'danger'))
      return () => { active = false }
    }
  }, [project, chosen?.id, previous])
  async function publish() {
    if (!name.trim() || !included.size || !workspace.active_profile) return
    setBusy(true)
    try {
      const result = await request<Desired>(projectPath(project, '/desired'), json('POST', { name: name.trim(), profile: workspace.active_profile, requirement_ids: [...included] }))
      await fetchVersions(); setVersion(result.id); refresh(); notify('Approved desired configuration published', 'success')
    } catch (e) { notify(problem(e), 'danger') }
    finally { setBusy(false) }
  }
  return <div className="stack">
    <div className="columns architecture-grid">
      <Panel title="Approved requirement inputs" caption="Select the reviewed requirements that define this version.">
        {capable('publish') ? <div className="panel-body stack compact">
          <label>Requirement source<select value={source} onChange={e => setSource(e.target.value)}><option value="">Select source</option>
            {documents.map(item => <option key={item.id} value={item.id}>{item.name} · v{item.version}</option>)}</select></label>
          <label>Configuration name<input value={name} placeholder="Enterprise identity pilot" onChange={e => setName(e.target.value)} /></label>
          {items.length ? <div className="mini-list checks">{items.map(item => <label className="check" key={item.requirement_id}><input type="checkbox" checked={included.has(item.requirement_id)} onChange={e => {
            const next = new Set(included); if (e.target.checked) next.add(item.requirement_id); else next.delete(item.requirement_id); setIncluded(next)
          }} /><span>{intentLabel(item.intent)}</span></label>)}</div>
            : <Empty title="No approved requirements" detail="Review an uploaded enterprise document before publishing." />}
          <button className="primary" onClick={publish} disabled={busy || !included.size || !name.trim() || !workspace.active_profile}><Layers3 size={17} /> Publish desired state</button>
          {included.size > 0 && <small>{included.size} approved requirements selected across sources</small>}
        </div> : <div className="panel-body"><Callout>Publishing a configuration requires an approver role.</Callout></div>}
      </Panel>
      <Panel title="Architecture specification" caption={chosen ? `Configuration v${chosen.version} · published by ${chosen.approved_by}` : 'No approved configuration published'}>
        {chosen ? <><div className="table-toolbar"><select aria-label="Configuration version" value={chosen.id} onChange={e => setVersion(e.target.value)}>
          {versions.length ? versions.map(item => <option key={item.id} value={item.id}>v{item.version} · {item.name}</option>) : <option value={chosen.id}>{chosen.name}</option>}
        </select><Badge value="Approved" /></div><div className="mini-list spec-list">{chosen.requirements.map(item =>
          <div key={item.requirement_id}><span className="row-icon"><ClipboardList size={15} /></span><span><strong>{intentLabel(item.intent)}</strong><small>{item.requirement_id}</small></span></div>)}</div></> :
          <Empty title="No architecture published" detail="Approved objects, memberships and design intent appear here after publication." />}
      </Panel>
    </div>
    <Greenfield project={project} desiredId={chosen?.id} canPublish={capable('publish')} notify={notify} />
    {chosen && <Panel title="Declarative configuration" caption="Version-bound Active Directory as Code" action={<select aria-label="Declarative format" value={format} onChange={e => setFormat(e.target.value)}>
      <option value="yaml">YAML</option><option value="json">JSON</option></select>}>
      <div className="panel-body"><pre className="code-preview"><Code2 size={16} />{'\n' + code}</pre></div>
    </Panel>}
    {chosen && versions.length > 1 && <Panel title="Desired state changes" action={<select aria-label="Compare with approved version"
      value={previous} onChange={e => setPrevious(e.target.value)}>
      <option value="">Compare with an approved version</option>
      {versions.filter(item => item.id !== chosen.id).map(item => <option key={item.id} value={item.id}>v{item.version} · {item.name}</option>)}
    </select>}>
      {changes?.length ? <div className="table-scroll"><table><thead><tr><th>Change</th><th>Target</th><th>Before</th><th>After</th></tr></thead>
        <tbody>{changes.map(item => <tr key={item.target}><td><Badge value={item.change} /></td><td>{item.target}</td>
          <td>{item.before ? intentLabel(item.before) : '—'}</td><td>{item.after ? intentLabel(item.after) : '—'}</td></tr>)}</tbody>
      </table></div> : <div className="panel-body"><p>{changes ? 'The selected revisions contain the same intents.' : 'Choose a version to inspect its changes.'}</p></div>}
    </Panel>}
  </div>
}

function Greenfield({ project, desiredId, canPublish, notify }: { project: string; desiredId?: string; canPublish: boolean; notify: Notify }) {
  const [plans, setPlans] = useState<GreenfieldPlan[]>([])
  const [draft, setDraft] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const path = projectPath(project, '/greenfield/plans')
  const plan = plans[0]
  useEffect(() => {
    setPlans([]); setError('')
    void request<GreenfieldPlan[]>(path).then(setPlans).catch(cause => setError(problem(cause)))
  }, [path])
  async function save() {
    setBusy(true); setError('')
    try {
      const design = JSON.parse(draft)
      const created = await request<GreenfieldPlan>(path, json('POST', { ...design, desired_id: desiredId ?? null }))
      setPlans(previous => [created, ...previous]); notify('Greenfield design recorded', 'success')
    } catch (cause) { setError(problem(cause)) }
    finally { setBusy(false) }
  }
  function download() {
    const url = URL.createObjectURL(new Blob([JSON.stringify(plan, null, 2)], { type: 'application/json' }))
    const link = document.createElement('a')
    link.href = url; link.download = 'adie-greenfield-plan.json'; link.click()
    setTimeout(() => URL.revokeObjectURL(url), 0)
  }
  return <Panel title="Greenfield designer" action={plan && <button className="secondary" onClick={download}>Export plan</button>}>
    <div className="panel-body stack compact">
      {error && <Callout tone="danger">{error}</Callout>}
      {canPublish && <details><summary>Review a forest design</summary>
        <label>Greenfield design JSON<textarea value={draft} onChange={event => setDraft(event.target.value)} rows={4}
          placeholder='{"name":"New directory design"}' className="mono" /></label>
        <button className="primary" disabled={busy || !draft.trim()} onClick={() => void save()}>Compile greenfield design</button>
      </details>}
      {plan && <>
        <div className="split-toolbar"><strong>{plan.design.name}</strong><Badge value={plan.status} /></div>
        {plan.design.forest && <span>{plan.design.forest} · {plan.design.domains.length} domains · {plan.design.sites.length} sites</span>}
        {plan.missing.map(item => <Callout key={item} tone="warning">{item}</Callout>)}
        <ol>{plan.stages.map(stage => <li key={stage.id}><strong>{human(stage.id)}</strong> · {stage.description}
          {stage.dependencies.length > 0 && <small> Dependencies · {stage.dependencies.map(human).join(', ')}</small>}</li>)}</ol>
      </>}
    </div>
  </Panel>
}
