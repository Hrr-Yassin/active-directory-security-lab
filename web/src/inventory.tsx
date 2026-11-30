import { useEffect, useMemo, useRef, useState } from 'react'
import cytoscape from 'cytoscape'
import type { Core, ElementDefinition } from 'cytoscape'
import { Crosshair, Database, Filter, FolderTree, GitBranch, Layers3, Minus, Network, Plus, Search } from 'lucide-react'
import type { Edge, Entity, Snapshot, Workspace } from './api'
import { date, human, projectPath, request, display } from './api'
import { Badge, Callout, Empty, EvidenceLink, Panel, PropertyTable, Wait } from './ui'
import type { Notify, ShowEvidence } from './ui'
import { ControllerTable } from './overview'

const FILTERS: [string, string][] = [
  ['all', 'All objects'], ['controller', 'Domain controllers'], ['ou', 'Organizational units'], ['user', 'Users'],
  ['computer', 'Computers'], ['group', 'Groups'], ['gpo', 'Group Policy'], ['resource', 'Resources'],
  ['site', 'Sites'], ['forest', 'Forests'], ['domain', 'Domains'], ['endpoint', 'Endpoints'], ['evidence', 'Coverage'],
]

export function Explorer({ workspace, snapshot, selectedSnapshot, onSnapshot, show, project, notify, initial = 'all' }: {
  workspace: Workspace; snapshot: Snapshot; selectedSnapshot: string; onSnapshot: (value: string) => void;
  show: ShowEvidence; project: string; notify: Notify; initial?: string
}) {
  const [kind, setKind] = useState(initial)
  const [query, setQuery] = useState('')
  const [selected, setSelected] = useState<Entity | null>(null)
  const [limit, setLimit] = useState(25)
  const [busy, setBusy] = useState(false)
  const rows = snapshot.entities.filter(node => (kind === 'all' || node.kind === kind)
    && `${node.name} ${node.dn ?? ''}`.toLowerCase().includes(query.toLowerCase()))
  async function importEndpoint(file: File) {
    if (!workspace.active_profile) return
    setBusy(true)
    try {
      const result = await request<Snapshot>(projectPath(project, `/profiles/${workspace.active_profile}/endpoint-import`), { method: 'POST', body: file })
      onSnapshot(result.id)
      setKind('endpoint')
      notify('Endpoint probe imported', 'success')
    } catch (e) { notify(e instanceof Error ? e.message : 'Import failed', 'danger') }
    finally { setBusy(false) }
  }
  return <div className="stack">
    <div className="split-toolbar">
      <div className="segment-toolbar"><FolderTree size={18} /><span>Inventory scope</span><Badge value={snapshot.mode} /></div>
      <div className="inline-actions">
        <label className="secondary file-label">{busy ? 'Importing…' : 'Import endpoint probe'}<input aria-label="Import endpoint probe" type="file" accept=".json" disabled={busy}
          onChange={event => { const file = event.target.files?.[0]; if (file) void importEndpoint(file) }} /></label>
        <select aria-label="Inventory snapshot" value={selectedSnapshot || snapshot.id} onChange={event => { onSnapshot(event.target.value); setSelected(null) }}>
          {!workspace.snapshots.some(item => item.id === snapshot.id) && <option value={snapshot.id}>Snapshot v{snapshot.version}</option>}
          {workspace.snapshots.map(item => <option value={item.id} key={item.id}>v{item.version} · {human(item.mode)} · {date(item.collected_at, true)}</option>)}
        </select>
      </div>
    </div>
    <Panel title={kind === 'evidence' ? 'Discovery coverage' : 'Directory objects'} caption={snapshot.domain ?? 'Imported endpoint inventory'}>
      <div className="tab-strip" aria-label="Inventory categories">{FILTERS.map(([key, name]) =>
        <button key={key} className={kind === key ? 'active' : ''} onClick={() => { setKind(key); setSelected(null); setLimit(25) }}>{name}</button>)}</div>
      {kind === 'evidence' ? <div className="table-scroll"><table><thead><tr><th>Evidence section</th><th>Method</th><th>Status</th><th /></tr></thead>
        <tbody>{Object.entries(snapshot.sections).map(([key, item]) => <tr key={key}><td><strong>{human(key.replaceAll('.', ' '))}</strong></td>
          <td>{item.evidence.method}</td><td><Badge value={item.evidence.visibility} /></td><td><EvidenceLink id={item.evidence.id} show={show} /></td></tr>)}</tbody></table></div> : <>
        <div className="table-toolbar"><label className="search"><Search size={17} /><input placeholder="Search objects or distinguished names" value={query} onChange={e => { setQuery(e.target.value); setLimit(25) }} /></label>
          <span>{rows.length} objects</span></div>
        {kind === 'controller' && !query && <ControllerTable snapshot={snapshot} />}
        {(kind !== 'controller' || query) && (!rows.length ? <Empty title="No matching objects" detail="Adjust the search or choose another evidence category." /> : <div className="table-scroll"><table>
          <thead><tr><th>Object</th><th>Type</th><th>Distinguished name or identity</th><th>Visibility</th></tr></thead><tbody>
          {rows.slice(0, limit).map(node => <tr className={selected?.id === node.id ? 'selected-row' : ''} key={node.id}>
            <td><button className="text-button" onClick={() => setSelected(node)}>{node.name}</button></td><td>{human(node.kind)}</td>
            <td className="compact-mono">{node.dn ?? node.id}</td><td><Badge value={node.evidence.visibility} /></td>
          </tr>)}</tbody>
        </table></div>)}
        {rows.length > limit && <div className="panel-footer"><button className="secondary" onClick={() => setLimit(limit + 25)}>Show 25 more</button></div>}
      </>}
    </Panel>
    {kind === 'controller' && <div className="columns">
      <Panel title="Directory roles" caption="FSMO role holders from native records"><div className="panel-body"><PropertyTable values={Object.fromEntries(Object.entries({...snapshot.sections.domain?.values, ...snapshot.sections.forest?.values})
        .filter(([key]) => ['pdc','rid_master','infrastructure_master','schema_master','domain_naming_master','functional_level'].includes(key)))} /></div></Panel>
      <Panel title="Replication and services"><div className="panel-body stack compact">
        <div className="inline-actions"><Badge value={snapshot.sections.replication?.evidence.visibility ?? 'UNKNOWN'} />
          {snapshot.sections.replication && <EvidenceLink id={snapshot.sections.replication.evidence.id} show={show} />}</div>
        <PropertyTable values={{ partner_records: snapshot.sections.replication?.values.count, service_records: (snapshot.sections['host.services']?.values.rows as unknown[] | undefined)?.length }} />
        {snapshot.sections['host.services'] && <EvidenceLink id={snapshot.sections['host.services'].evidence.id} show={show}>Native service status</EvidenceLink>}
      </div></Panel>
    </div>}
    {selected && <Panel title={selected.name} caption={selected.dn ?? selected.id} action={<EvidenceLink id={selected.evidence.id} show={show} />}>
      <div className="panel-body"><PropertyTable values={selected.attributes} /></div>
    </Panel>}
  </div>
}

const TOPOLOGY = new Set(['forest','domain','controller','site','ou','gpo'])
const COLORS: Record<string, string> = {
  forest: '#7267ed', domain: '#2f77e4', controller: '#13a387', site: '#cf9142', ou: '#5683e9', gpo: '#a668db',
  user: '#13a387', group: '#7868f0', computer: '#2f77e4', endpoint: '#cf9142', resource: '#d06c8e',
}

function linked(snapshot: Snapshot, start: string, direction: 'from' | 'to') {
  const visited = new Set([start])
  const queue = [start]
  while (queue.length) {
    const selected = queue.shift()
    for (const edge of snapshot.relationships) {
      if (edge.kind !== 'member_of') continue
      const origin = direction === 'from' ? edge.source_id : edge.target_id
      const other = direction === 'from' ? edge.target_id : edge.source_id
      if (origin === selected && !visited.has(other)) { visited.add(other); queue.push(other) }
    }
  }
  visited.delete(start)
  return visited
}

export function Twin({ snapshot, show, dark }: { snapshot: Snapshot; show: ShowEvidence; dark: boolean }) {
  const target = useRef<HTMLDivElement>(null)
  const graph = useRef<Core | null>(null)
  const [mode, setMode] = useState('topology')
  const [search, setSearch] = useState('')
  const [selected, setSelected] = useState('')
  const [edge, setEdge] = useState<Edge | null>(null)
  const [expanded, setExpanded] = useState(false)
  const [size, setSize] = useState({ nodes: 0, edges: 0 })
  const lookup = useMemo(() => new Map(snapshot.entities.map(node => [node.id, node])), [snapshot])
  const primary = lookup.get(selected)
  const effective = primary ? linked(snapshot, primary.id, primary.kind === 'group' ? 'to' : 'from') : new Set<string>()
  const membership = snapshot.sections.membership?.evidence
  useEffect(() => {
    if (!target.current) return
    const found = search.trim().toLowerCase()
    const matching = new Set(snapshot.entities.filter(n => n.name.toLowerCase().includes(found)).map(n => n.id))
    let nodes = snapshot.entities.filter(n => mode === 'topology' ? TOPOLOGY.has(n.kind) : ['user','group','computer'].includes(n.kind))
    if (found) {
      const related = new Set([...matching])
      for (const relation of snapshot.relationships) {
        if (matching.has(relation.source_id)) related.add(relation.target_id)
        if (matching.has(relation.target_id)) related.add(relation.source_id)
      }
      nodes = nodes.filter(n => related.has(n.id))
    }
    nodes = nodes.slice(0, 200)
    const included = new Set(nodes.map(n => n.id))
    const relationships = snapshot.relationships.filter(relation => included.has(relation.source_id) && included.has(relation.target_id)
      && (mode === 'topology' ? relation.kind !== 'member_of' : relation.kind === 'member_of'))
    const items: ElementDefinition[] = [
      ...nodes.map(node => ({ data: { id: node.id, label: node.name, color: COLORS[node.kind] ?? '#8194ae' } })),
      ...relationships.map((relation, index) => ({ data: { id: 'edge-' + index, source: relation.source_id,
        target: relation.target_id, index }, classes: relation.kind })),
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
        { selector: 'edge:selected', style: { width: 3, opacity: 1, 'line-color': '#13a387' } },
      ],
      layout: mode === 'topology'
        ? { name: 'breadthfirst', directed: true, spacingFactor: 1.13, padding: 42, avoidOverlap: true, animate: false }
        : { name: 'cose', randomize: true, padding: 42, animate: false, nodeRepulsion: () => 8000, idealEdgeLength: () => 70 },
    })
    cy.on('tap', 'node', event => {setSelected(event.target.id()); setEdge(null); setExpanded(false)})
    cy.on('tap', 'edge', event => {setEdge(relationships[event.target.data('index')]); setSelected('')})
    graph.current = cy
    setSize({ nodes: nodes.length, edges: relationships.length })
    return () => { cy.destroy(); graph.current = null }
  }, [snapshot, mode, search, dark])
  function zoom(multiplier: number) {
    const cy = graph.current
    if (cy) cy.zoom({ level: cy.zoom() * multiplier, renderedPosition: { x: cy.width() / 2, y: cy.height() / 2 } })
  }
  return <div className="graph-grid">
    <Panel title="Directory relationships" caption={`${size.nodes} visible nodes · ${size.edges} observed relationships`}
      action={<select aria-label="Graph perspective" value={mode} onChange={e => {setMode(e.target.value);setSelected('');setEdge(null)}}>
        <option value="topology">Topology & policy</option><option value="membership">Group membership</option>
      </select>}>
      <div className="table-toolbar"><label className="search"><Search size={17} /><input placeholder="Focus graph by object name" value={search} onChange={e => setSearch(e.target.value)} /></label>
        <div className="inline-actions"><button className="icon-button" aria-label="Zoom out" onClick={() => zoom(.8)}><Minus size={18} /></button>
          <button className="icon-button" aria-label="Zoom in" onClick={() => zoom(1.25)}><Plus size={18} /></button>
          <button className="icon-button" aria-label="Fit graph" onClick={() => graph.current?.fit(undefined, 42)}><Crosshair size={18} /></button></div></div>
      <div className="graph-area" ref={target} aria-label="Interactive identity graph" />
      <div className="graph-legend">{(mode === 'topology' ? ['forest','domain','controller','site','ou','gpo'] : ['user','group','computer']).map(kind =>
        <span key={kind}><i style={{ background: COLORS[kind] }} />{human(kind)}</span>)}</div>
    </Panel>
    <Panel title="Relationship inspector" caption="Provenance and observed scope">
      {primary ? <div className="panel-body stack compact"><div className="entity-heading"><span className="row-icon"><Layers3 size={18} /></span><div><h3>{primary.name}</h3><p>{human(primary.kind)}</p></div></div>
        <EvidenceLink id={primary.evidence.id} show={show}>Inspect node evidence</EvidenceLink>
        {primary.dn && <pre>{primary.dn}</pre>}
        {primary.kind === 'group' || mode === 'membership' ? <>
          <button className="secondary" onClick={() => setExpanded(!expanded)}>{expanded ? 'Hide' : 'Expand'} calculated membership ({effective.size})</button>
          {expanded && <div className="mini-list">{[...effective].map(id => <button className="text-button" key={id} onClick={() => {setSelected(id); setExpanded(false)}}>{lookup.get(id)?.name ?? id}</button>)}</div>}
          {membership && <EvidenceLink id={membership.id} show={show}>Membership coverage</EvidenceLink>}
        </> : <div className="mini-list">{snapshot.relationships.filter(e => e.source_id === primary.id || e.target_id === primary.id).slice(0, 12).map((rel, index) =>
          <button className="text-button" key={index} onClick={() => {setEdge(rel); setSelected('')}}>{human(rel.kind)} · {lookup.get(rel.source_id === primary.id ? rel.target_id : rel.source_id)?.name}</button>)}</div>}
      </div> : edge ? <div className="panel-body stack compact"><div className="entity-heading"><GitBranch size={19} /><h3>{human(edge.kind)}</h3></div>
        <PropertyTable values={{ from: lookup.get(edge.source_id)?.name, to: lookup.get(edge.target_id)?.name, ...edge.attributes }} />
        <EvidenceLink id={edge.evidence_id} show={show} /></div> :
        <div className="panel-body"><Empty title="Select a node or relationship" detail="Inspect directory evidence and expand nested group membership." />
          <Callout>Membership paths reflect observed directory data. Effective access requires resource-side verification.</Callout></div>}
    </Panel>
  </div>
}
