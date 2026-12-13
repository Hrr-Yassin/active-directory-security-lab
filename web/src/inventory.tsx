import { useState } from 'react'
import { FolderTree, Search } from 'lucide-react'
import type { Entity, Snapshot, Workspace } from './api'
import { date, human, projectPath, request } from './api'
import { Badge, Empty, EvidenceLink, Panel, PropertyTable } from './ui'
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
        <tbody>{[...new Set([...(snapshot.expected_sections ?? []), ...Object.keys(snapshot.sections)])].map(key => {
          const item = snapshot.sections[key]
          return <tr key={key}><td><strong>{human(key.replaceAll('.', ' '))}</strong></td>
            <td>{item?.evidence.method ?? 'No observation recorded'}</td><td><Badge value={item?.evidence.visibility ?? 'UNKNOWN'} /></td>
            <td>{item && <EvidenceLink id={item.evidence.id} show={show} />}</td></tr>
        })}</tbody></table></div> : <>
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
