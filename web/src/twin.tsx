import { useEffect, useMemo, useRef, useState } from 'react'
import cytoscape from 'cytoscape'
import type { Core, ElementDefinition } from 'cytoscape'
import { Crosshair, GitBranch, Layers3, Minus, Plus, Search } from 'lucide-react'
import type { AccessDecision, Edge, GraphContext, MembershipSimulation, Snapshot, SnapshotSummary } from './api'
import { date, human, json, projectPath, request } from './api'
import { Badge, Callout, Empty, EvidenceLink, Panel, PropertyTable, problem } from './ui'
import type { ShowEvidence } from './ui'

const PERSPECTIVES = {
  topology: ['forest','domain','controller','site','ou','gpo','trust'],
  membership: ['user','group','computer','service_identity'],
  access: ['user','group','computer','service_identity','domain','ou','resource','gpo','well_known_principal','builtin_principal'],
}
type Perspective = keyof typeof PERSPECTIVES
const COLORS: Record<string, string> = {
  forest: '#7267ed', domain: '#2f77e4', controller: '#13a387', site: '#cf9142', ou: '#5683e9', gpo: '#a668db',
  user: '#13a387', group: '#7868f0', computer: '#2f77e4', endpoint: '#cf9142', resource: '#d06c8e',
  service_identity: '#4994a0', trust: '#d06c8e',
  well_known_principal: '#8194ae', builtin_principal: '#64758a',
}

function linked(snapshot: Snapshot, start: string, direction: 'from' | 'to') {
  const neighbors = new Map<string, string[]>()
  for (const edge of snapshot.relationships) {
    if (edge.kind !== 'member_of') continue
    const [left, right] = direction === 'from' ? [edge.source_id, edge.target_id] : [edge.target_id, edge.source_id]
    if (!neighbors.has(left)) neighbors.set(left, [])
    neighbors.get(left)?.push(right)
  }
  const visited = new Set([start])
  const queue = [start]
  for (const selected of queue) {
    for (const other of neighbors.get(selected) ?? []) {
      if (!visited.has(other)) { visited.add(other); queue.push(other) }
    }
  }
  visited.delete(start)
  return visited
}

const edgeKey = (edge: Pick<Edge, 'source_id' | 'target_id'>) => JSON.stringify([edge.source_id, edge.target_id])

export default function Twin({ snapshot, history, desiredId, onSnapshot, project, show, dark, canSimulate }: {
  snapshot: Snapshot; history: SnapshotSummary[]; desiredId?: string; onSnapshot: (value: string) => void;
  project: string; show: ShowEvidence; dark: boolean; canSimulate: boolean;
}) {
  const target = useRef<HTMLDivElement>(null)
  const graph = useRef<Core | null>(null)
  const [mode, setMode] = useState<Perspective>('topology')
  const [search, setSearch] = useState('')
  const [selected, setSelected] = useState('')
  const [edge, setEdge] = useState<Edge | null>(null)
  const [expanded, setExpanded] = useState(false)
  const [size, setSize] = useState({ nodes: 0, edges: 0, capped: false })
  const [data, setData] = useState<GraphContext | null>(null)
  const [graphError, setGraphError] = useState('')
  const [conflictsOnly, setConflictsOnly] = useState(false)
  const [edgeType, setEdgeType] = useState('all')
  const entities = useMemo(() => [...snapshot.entities, ...(data?.principals ?? [])], [snapshot, data])
  const lookup = useMemo(() => new Map(entities.map(node => [node.id, node])), [entities])
  const conflicts = useMemo(() => new Map((data?.membership_conflicts ?? []).map(item => [edgeKey(item), item])), [data])
  const primary = lookup.get(selected)
  const effective = useMemo(() => primary ? linked(snapshot, primary.id, primary.kind === 'group' ? 'to' : 'from') : new Set<string>(),
    [snapshot, primary])
  const membership = snapshot.sections.membership?.evidence
  const activeConflict = edge?.kind === 'member_of' ? conflicts.get(edgeKey(edge)) : undefined
  useEffect(() => {
    let active = true
    setData(null);setGraphError('');setSelected('');setEdge(null)
    void request<GraphContext>(projectPath(project, `/snapshots/${snapshot.id}/graph-context`)).then(result => {
      if (active) setData(result)
    }).catch(error => { if (active) setGraphError(problem(error)) })
    return () => { active = false }
  }, [project, snapshot.id, desiredId])
  useEffect(() => {
    if (!target.current) return
    const found = search.trim().toLowerCase()
    const matching = new Set(entities.filter(n => n.name.toLowerCase().includes(found)).map(n => n.id))
    let relationships = mode === 'access' ? data?.relationships ?? [] : snapshot.relationships.filter(relation =>
      mode === 'topology' ? relation.kind !== 'member_of' : relation.kind === 'member_of' && (!conflictsOnly || conflicts.has(edgeKey(relation))))
    if (mode === 'access' && edgeType !== 'all') relationships = relationships.filter(relation => relation.kind === edgeType)
    const endpoints = new Set(relationships.flatMap(relation => [relation.source_id, relation.target_id]))
    let nodes = entities.filter(n => PERSPECTIVES[mode].includes(n.kind))
    if (mode === 'access' || (mode === 'membership' && conflictsOnly)) nodes = nodes.filter(n => endpoints.has(n.id))
    if (found) {
      const related = new Set([...matching])
      for (const relation of relationships) {
        if (matching.has(relation.source_id)) related.add(relation.target_id)
        if (matching.has(relation.target_id)) related.add(relation.source_id)
      }
      nodes = nodes.filter(n => related.has(n.id))
    }
    const capped = nodes.length > 200
    nodes = nodes.slice(0, 200)
    const included = new Set(nodes.map(n => n.id))
    relationships = relationships.filter(relation => included.has(relation.source_id) && included.has(relation.target_id))
    const items: ElementDefinition[] = [
      ...nodes.map(node => ({ data: { id: node.id, label: node.name, color: COLORS[node.kind] ?? '#8194ae' } })),
      ...relationships.map((relation, index) => ({ data: { id: 'edge-' + index, source: relation.source_id,
        target: relation.target_id, index }, classes: relation.kind + (mode === 'membership' && conflicts.has(edgeKey(relation)) ? ' conflicts' : '') })),
    ]
    const cy = cytoscape({
      container: target.current, elements: items, minZoom: 0.17, maxZoom: 4,
      boxSelectionEnabled: false, autounselectify: false,
      style: [
        { selector: 'node', style: { label: 'data(label)', 'background-color': 'data(color)', width: 29, height: 29, color: dark ? '#dce8fb' : '#1d3151',
          'font-size': 10, 'font-weight': 600, 'text-wrap': 'ellipsis', 'text-max-width': '132px',
          'text-valign': 'bottom', 'text-margin-y': 8, 'border-width': 3, 'border-color': dark ? '#192943' : '#fff' } },
        { selector: 'node:selected', style: { 'border-width': 4, 'border-color': '#03b69b', width: 39, height: 39 } },
        { selector: 'edge', style: { width: 1.25, opacity: 0.62, 'line-color': dark ? '#637e9c' : '#9baecb', 'target-arrow-color': dark ? '#637e9c' : '#9baecb',
          'target-arrow-shape': 'triangle', 'curve-style': 'bezier', 'arrow-scale': 0.65 } },
        { selector: '.linked_policy', style: { 'line-style': 'dashed', 'line-color': '#9a68d9', 'target-arrow-color': '#9a68d9' } },
        { selector: '.conflicts', style: { width: 3, opacity: 1, 'line-color': '#ec5961', 'target-arrow-color': '#ec5961' } },
        { selector: 'edge:selected', style: { width: 3, opacity: 1, 'line-color': '#13a387' } },
      ],
      layout: mode === 'topology'
        ? { name: 'breadthfirst', directed: true, spacingFactor: 1.13, padding: 42, avoidOverlap: true, animate: false }
        : { name: 'cose', randomize: true, padding: 42, animate: false, nodeRepulsion: () => 8000, idealEdgeLength: () => 70 },
    })
    cy.on('tap', 'node', event => {setSelected(event.target.id()); setEdge(null); setExpanded(false)})
    cy.on('tap', 'edge', event => {setEdge(relationships[event.target.data('index')]); setSelected('')})
    graph.current = cy
    setSize({ nodes: nodes.length, edges: relationships.length, capped })
    return () => { cy.destroy(); graph.current = null }
  }, [snapshot, mode, search, dark, data, conflicts, conflictsOnly, edgeType, entities])
  function zoom(multiplier: number) {
    const cy = graph.current
    if (cy) cy.zoom({ level: cy.zoom() * multiplier, renderedPosition: { x: cy.width() / 2, y: cy.height() / 2 } })
  }
  return <div className="stack"><div className="graph-grid">
    <Panel title="Directory relationships" caption={`${size.nodes} visible nodes · ${size.edges} observed relationships${size.capped ? ' · refine search to explore beyond 200 nodes' : ''}`}
      action={<div className="inline-actions">
        <select aria-label="Graph snapshot" value={snapshot.id} onChange={event => onSnapshot(event.target.value)}>
          {!history.some(item => item.id === snapshot.id) && <option value={snapshot.id}>Snapshot v{snapshot.version}</option>}
          {history.map(item => <option value={item.id} key={item.id}>v{item.version} · {date(item.collected_at, true)}</option>)}
        </select>
        <select aria-label="Graph perspective" value={mode} onChange={e => {setMode(e.target.value as Perspective);setSelected('');setEdge(null)}}>
          <option value="topology">Topology & policy</option><option value="membership">Group membership</option><option value="access">Configured access</option>
        </select>
      </div>}>
      <div className="table-toolbar"><label className="search"><Search size={17} /><input placeholder="Focus graph by object name" value={search} onChange={e => setSearch(e.target.value)} /></label>
        <div className="inline-actions">{mode === 'access' && <select aria-label="Access relationship type" value={edgeType}
          onChange={event => { setEdgeType(event.target.value); setEdge(null) }}>
          <option value="all">All permission types</option>
          {['directory_ace','share_ace','ntfs_ace','policy_permission'].map(kind => <option key={kind} value={kind}>{human(kind)}</option>)}
        </select>}<button className="icon-button" aria-label="Zoom out" onClick={() => zoom(.8)}><Minus size={18} /></button>
          <button className="icon-button" aria-label="Zoom in" onClick={() => zoom(1.25)}><Plus size={18} /></button>
          <button className="icon-button" aria-label="Fit graph" onClick={() => graph.current?.fit(undefined, 42)}><Crosshair size={18} /></button></div></div>
      <div className="graph-area" ref={target} aria-label="Interactive identity graph" />
      <div className="graph-legend">{PERSPECTIVES[mode].map(kind => <span key={kind}><i style={{ background: COLORS[kind] }} />{human(kind)}</span>)}
        {mode === 'membership' && <label className="check"><input type="checkbox" checked={conflictsOnly} onChange={event => setConflictsOnly(event.target.checked)} />
          Conflicts with approved requirements ({conflicts.size})</label>}</div>
      {graphError && <Callout tone="danger">{graphError}</Callout>}
      {mode === 'access' && data && <div className="panel-footer"><Callout>
        {data.acl_resolution.resolved}/{data.acl_resolution.total} configured permission entries resolved. {data.unmapped_acl_entries} require more evidence.
      </Callout></div>}
    </Panel>
    <Panel title="Relationship inspector" caption="Provenance and observed scope">
      {primary ? <div className="panel-body stack compact"><div className="entity-heading"><span className="row-icon"><Layers3 size={18} /></span><div><h3>{primary.name}</h3><p>{human(primary.kind)}</p></div></div>
        <EvidenceLink id={primary.evidence.id} show={show}>Inspect node evidence</EvidenceLink>
        {primary.dn && <pre>{primary.dn}</pre>}
        {primary.kind === 'group' || mode === 'membership' ? <>
          <button className="secondary" onClick={() => setExpanded(!expanded)}>{expanded ? 'Hide' : 'Expand'} calculated membership ({effective.size})</button>
          {expanded && <div className="mini-list">{[...effective].map(id => <button className="text-button" key={id} onClick={() => {setSelected(id); setExpanded(false)}}>{lookup.get(id)?.name ?? id}</button>)}</div>}
          {membership && <EvidenceLink id={membership.id} show={show}>Membership coverage</EvidenceLink>}
        </> : <div className="mini-list">{(mode === 'access' ? data?.relationships ?? [] : snapshot.relationships).filter(e => e.source_id === primary.id || e.target_id === primary.id).slice(0, 12).map((rel, index) =>
          <button className="text-button" key={index} onClick={() => {setEdge(rel); setSelected('')}}>{human(rel.kind)} · {lookup.get(rel.source_id === primary.id ? rel.target_id : rel.source_id)?.name}</button>)}</div>}
      </div> : edge ? <div className="panel-body stack compact"><div className="entity-heading"><GitBranch size={19} /><h3>{human(edge.kind)}</h3></div>
        <PropertyTable values={{ from: lookup.get(edge.source_id)?.name, to: lookup.get(edge.target_id)?.name, ...edge.attributes }} />
        <EvidenceLink id={edge.evidence_id} show={show} />
        {activeConflict && <Callout tone="danger">Observed membership conflicts with approved requirement {activeConflict.requirement_id}.</Callout>}
      </div> :
        <div className="panel-body"><Empty title="Select a node or relationship" detail="Inspect directory evidence and expand nested group membership." />
          <Callout>Membership paths reflect observed directory data. Effective access requires resource-side verification.</Callout></div>}
    </Panel>
  </div>{mode === 'membership' && <>
    {!!data?.prohibited_memberships.length && <Panel title="Memberships prohibited by approved requirements">
      <div className="panel-body mini-list">{data.prohibited_memberships.map(finding => <div key={finding.requirement_id}>
        <strong>{finding.path.map(id => lookup.get(id)?.name ?? id).join(' → ')}</strong>
        <p>{finding.requirement_id}</p>
        {finding.evidence_ids.map(id => <EvidenceLink key={id} id={id} show={show} />)}
      </div>)}</div>
    </Panel>}
    <MembershipWhatIf key={snapshot.id} snapshot={snapshot} project={project} selected={edge} show={show} canSimulate={canSimulate} />
  </>}{mode === 'access' && data && <>
    {data.acl_resolution.unresolved.length > 0 && <Panel title="Unresolved permission entries">
      <div className="table-scroll"><table><thead><tr><th>Target</th><th>Entry</th><th>Reason</th><th>Evidence</th></tr></thead>
        <tbody>{data.acl_resolution.unresolved.map((item, index) => <tr key={index}><td>{item.target}</td>
          <td>{human(item.kind)} · {item.entry}</td><td>{human(item.reason)}</td>
          <td><EvidenceLink id={item.evidence_id} show={show} /></td></tr>)}</tbody>
      </table></div></Panel>}
    <AccessInspector key={snapshot.id} snapshot={snapshot} project={project} show={show} />
  </>}</div>
}

function MembershipWhatIf({ snapshot, project, selected, show, canSimulate }: {
  snapshot: Snapshot; project: string; selected: Edge | null; show: ShowEvidence; canSimulate: boolean;
}) {
  const [history, setHistory] = useState<MembershipSimulation[]>([])
  const [active, setActive] = useState('')
  const [choice, setChoice] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const path = projectPath(project, `/snapshots/${snapshot.id}/simulations`)
  useEffect(() => {
    let mounted = true
    void request<MembershipSimulation[]>(path).then(rows => { if (mounted) setHistory(rows) })
      .catch(cause => { if (mounted) setError(problem(cause)) })
    return () => { mounted = false }
  }, [path])
  const labels = useMemo(() => new Map(snapshot.entities.map(entity => [entity.id, entity.name])), [snapshot])
  const choices = useMemo(() => {
    const observed = new Map(snapshot.entities.filter(entity => ['OBSERVED', 'VERIFIED'].includes(entity.evidence.visibility))
      .map(entity => [entity.id, entity.kind]))
    const legacy = snapshot.sections.membership?.evidence.method === 'Get-ADGroupMember / primaryGroupID'
    const primary = new Set(legacy ? snapshot.relationships.filter(edge =>
      edge.kind === 'member_of' && edge.attributes.primary === true).map(edgeKey) : [])
    return snapshot.relationships.filter(edge => edge.kind === 'member_of' && edge.attributes.primary !== true &&
      !primary.has(edgeKey(edge)) &&
      ['user', 'group', 'computer'].includes(observed.get(edge.source_id) ?? '') && observed.get(edge.target_id) === 'group')
  }, [snapshot])
  const name = (id: string) => labels.get(id) ?? id
  async function run(edge: Edge) {
    setError(''); setBusy(true)
    try {
      const result = await request<MembershipSimulation>(path, json('POST', { member_id: edge.source_id, group_id: edge.target_id }))
      setHistory(rows => [result, ...rows.filter(row => row.id !== result.id)])
      setActive(result.id)
    } catch (cause) { setError(problem(cause)) }
    finally { setBusy(false) }
  }
  const result = history.find(row => row.id === active)
  const edge = choices.find(item => edgeKey(item) === (choice || (selected?.kind === 'member_of' ? edgeKey(selected) : '')))
  return <Panel title="Membership removal simulation" caption={`Isolated projection from snapshot v${snapshot.version}`}>
    <div className="panel-body stack compact">
      {canSimulate && <div className="inline-actions">
        <label>Direct membership<select value={choice} disabled={busy} onChange={event => setChoice(event.target.value)}>
          <option value="">{!choice && edge ? `${name(edge.source_id)} → ${name(edge.target_id)} (selected in graph)` : 'Select a membership'}</option>
          {choices.map(item => <option key={edgeKey(item)} value={edgeKey(item)}>{name(item.source_id)} → {name(item.target_id)}</option>)}
        </select></label>
        <button className="secondary" disabled={busy || !edge} onClick={() => { if (edge) void run(edge) }}>
          Simulate removal
        </button>
      </div>}
      <label>Saved simulations<select value={active} onChange={event => setActive(event.target.value)}>
        <option value="">Select a simulation</option>
        {history.map(row => <option key={row.id} value={row.id}>
          v{row.version} · {name(row.change.member_id)} → {name(row.change.group_id)}
        </option>)}
      </select></label>
      {error && <Callout tone="danger">{error}</Callout>}
      {result && <>
        <PropertyTable values={{ simulated_rollback: result.rollback_verified ? 'Verified' : 'Failed',
          prohibited_memberships_before: result.policy_violations_before.length,
          prohibited_memberships_after: result.policy_violations_after.length,
          access_pairs_not_evaluated: result.access_pairs_not_evaluated }} />
        {result.evidence_ids.map(id => <EvidenceLink key={id} id={id} show={show} />)}
        {!!result.access.length && <div className="table-scroll"><table>
          <thead><tr><th>Principal</th><th>Resource</th><th>Before</th><th>After</th><th>Evidence</th></tr></thead>
          <tbody>{result.access.map(row => <tr key={JSON.stringify([row.principal_id, row.resource_id])}>
            <td>{name(row.principal_id)}</td><td>{name(row.resource_id)}</td><td>{human(row.before)}</td><td>{human(row.after)}</td>
            <td>{row.evidence_ids.map(id => <EvidenceLink key={id} id={id} show={show} />)}</td>
          </tr>)}</tbody>
        </table></div>}
      </>}
    </div>
  </Panel>
}

function AccessInspector({ snapshot, project, show }: { snapshot: Snapshot; project: string; show: ShowEvidence }) {
  const [principal, setPrincipal] = useState('')
  const [resource, setResource] = useState('')
  const [operation, setOperation] = useState('list')
  const [decision, setDecision] = useState<AccessDecision | null>(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const users = snapshot.entities.filter(entity => entity.kind === 'user')
  const resources = snapshot.entities.filter(entity => entity.kind === 'resource')
  async function evaluate() {
    setError(''); setDecision(null); setBusy(true)
    try {
      const query = new URLSearchParams({ principal_id: principal, resource_id: resource, operation })
      setDecision(await request<AccessDecision>(projectPath(project, `/snapshots/${snapshot.id}/access?${query}`)))
    } catch (cause) { setError(problem(cause)) }
    finally { setBusy(false) }
  }
  return <Panel title="Effective access analysis" caption="Calculate candidate permissions from the selected snapshot">
    <div className="panel-body stack compact">
      <div className="columns">
        <label>Directory user<select value={principal} onChange={event => { setPrincipal(event.target.value); setDecision(null) }}>
          <option value="">Select user</option>{users.map(user => <option value={user.id} key={user.id}>{user.name}</option>)}
        </select></label>
        <label>SMB resource<select value={resource} onChange={event => { setResource(event.target.value); setDecision(null) }}>
          <option value="">Select resource</option>{resources.map(item => <option value={item.id} key={item.id}>{item.name}</option>)}
        </select></label>
      </div>
      <div className="inline-actions"><select aria-label="Requested SMB action" value={operation}
        onChange={event => { setOperation(event.target.value); setDecision(null) }}>
        <option value="list">List root directory</option><option value="create">Create a file in root</option>
      </select><button className="secondary" disabled={busy || !principal || !resource} onClick={() => void evaluate()}>
        {busy ? 'Calculating…' : 'Calculate access'}</button></div>
      {error && <Callout tone="danger">{error}</Callout>}
      {decision && <><PropertyTable values={{ result: decision.status, share: decision.share, ntfs: decision.ntfs }} />
        <p>{decision.reason}</p><Badge value="Snapshot calculation" />
        {decision.evidence_ids.map(id => <EvidenceLink key={id} id={id} show={show} />)}</>}
    </div>
  </Panel>
}
