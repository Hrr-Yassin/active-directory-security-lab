import { useEffect, useRef, useState } from 'react'
import { Check, ClipboardList, Code2, FileText, Layers3, Search, UploadCloud } from 'lucide-react'
import type { Desired, DocumentDetail, DocumentRecord, Intent, Requirement, Workspace } from './api'
import { date, human, json, projectPath, request } from './api'
import { Badge, Callout, Empty, Modal, Panel, problem, Wait } from './ui'
import type { Notify } from './ui'

export function intentLabel(intent: Intent | null) {
  if (!intent) return 'Unresolved intent'
  if (intent.type === 'membership') return `${intent.present ? 'Grant' : 'Revoke'} · ${intent.member.path} → ${intent.group.path}`
  if (intent.type === 'object') return `${intent.disabled ? 'Stage disabled' : human(intent.target.kind)} · ${intent.target.path}`
  return `${human(intent.category)} · ${intent.subject}`
}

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
          <td>{req.source_ref}</td><td>{req.owner || 'Unassigned'}</td><td><Badge value={req.state} /></td>
          <td><button className="text-button" aria-label={`Review ${req.requirement_id}`} onClick={() => setReview(req)}>{capable('review') ? 'Review' : 'Inspect'}</button></td></tr>)}
      </tbody></table></div>}
    </Panel>}
    {review && <ReviewDialog requirement={review} canReview={capable('review')} close={() => setReview(null)} save={async data => {
      await request(projectPath(project, `/requirements/${review.requirement_id}/review`), json('POST', data))
      await read(selected); refresh(); setReview(null); notify('Requirement review saved', 'success')
    }} />}
  </div>
}

function ReviewDialog({ requirement, canReview, close, save }: { requirement: Requirement; canReview: boolean; close: () => void; save: (data: unknown) => Promise<void> }) {
  const [owner, setOwner] = useState(requirement.owner ?? '')
  const [scope, setScope] = useState(requirement.scope ?? '')
  const [note, setNote] = useState(requirement.review_note ?? '')
  const [typed, setTyped] = useState(requirement.intent ? JSON.stringify(requirement.intent, null, 2) : '')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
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
      <blockquote><small>{requirement.source_ref}</small><p>{requirement.original}</p></blockquote>
      {requirement.questions.map(question => <Callout key={question} tone="warning">{question}</Callout>)}
      {canReview && requirement.state !== 'REJECTED' && <>
        <div className="columns"><label>Business owner<input value={owner} onChange={e => setOwner(e.target.value)} /></label>
          <label>Approved scope<input value={scope} onChange={e => setScope(e.target.value)} /></label></div>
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
  const [name, setName] = useState('')
  const [format, setFormat] = useState('yaml')
  const [code, setCode] = useState('')
  const [version, setVersion] = useState('')
  const [busy, setBusy] = useState(false)
  const chosen = versions.find(item => item.id === version) ?? workspace.desired
  function fetchVersions() {
    if (!workspace.active_profile) { setVersions([]); return }
    return request<Desired[]>(projectPath(project, '/desired?profile=' + workspace.active_profile)).then(setVersions)
  }
  useEffect(() => {
    void request<DocumentRecord[]>(projectPath(project, '/documents')).then(values => { setDocuments(values); setSource(values[0]?.id ?? '') })
      .catch(e => notify(problem(e), 'danger'))
    void fetchVersions()?.catch(e => notify(problem(e), 'danger'))
  }, [project, workspace.active_profile, workspace.desired?.id])
  useEffect(() => {
    if (!source) { setItems([]);setIncluded(new Set()); return }
    void request<DocumentDetail>(projectPath(project, '/documents/' + source)).then(result => {
      const approved = result.requirements.filter(req => req.state === 'APPROVED')
      setItems(approved)
      setIncluded(new Set(approved.map(req => req.requirement_id)))
    }).catch(e => notify(problem(e), 'danger'))
  }, [project, source])
  useEffect(() => {
    if (!chosen) { setCode(''); return }
    void request<unknown>(projectPath(project, `/desired/${chosen.id}/code?format=${format}`)).then(value => setCode(typeof value === 'string' ? value : JSON.stringify(value, null, 2)))
      .catch(e => notify(problem(e), 'danger'))
  }, [project, chosen?.id, format])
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
    {chosen && <Panel title="Declarative configuration" caption="Version-bound Active Directory as Code" action={<select aria-label="Declarative format" value={format} onChange={e => setFormat(e.target.value)}>
      <option value="yaml">YAML</option><option value="json">JSON</option></select>}>
      <div className="panel-body"><pre className="code-preview"><Code2 size={16} />{'\n' + code}</pre></div>
    </Panel>}
  </div>
}
