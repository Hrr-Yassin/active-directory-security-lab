import { Activity, Boxes, ChevronRight, CircleCheck, Clock3, GitCompareArrows, Network, Server, ShieldCheck, Users } from 'lucide-react'
import type { Control, Snapshot, Workspace } from './api'
import { date, human } from './api'
import { Badge, Callout, Empty, Panel } from './ui'

export function Overview({ workspace, controls, navigate, discover, canDiscover }: {
  workspace: Workspace; controls: Control[]; navigate: (route: string) => void; discover: () => void; canDiscover: boolean
}) {
  const snapshot = workspace.snapshot
  if (!snapshot) return <Panel title="Directory workspace">
    <Empty title="No discovery snapshot" detail="Run read-only discovery to populate the live inventory and assess evidence coverage."
      action={canDiscover && workspace.active_profile && <button className="primary" onClick={discover}>Launch discovery</button>} />
  </Panel>
  const counts = (kind: string) => snapshot.entities.filter(node => node.kind === kind).length
  const observed = Object.values(snapshot.sections).filter(item => ['OBSERVED', 'VERIFIED'].includes(item.evidence.visibility)).length
  const total = Object.keys(snapshot.sections).length
  const statuses = controls.reduce<Record<string, number>>((a, c) => ({ ...a, [c.status]: (a[c.status] ?? 0) + 1 }), {})
  const assessed = (statuses.COMPLIANT ?? 0) + (statuses.NON_COMPLIANT ?? 0)
  const identities = counts('computer') + counts('user')
  const pending = workspace.plans.filter(p => p.operations.length && !p.blockers.length && !workspace.tasks.some(t => t.reference === p.id)).length
  const detected = workspace.drift.reduce((n, event) => n + event.changes.filter(c => c.change !== 'VISIBILITY_CHANGED').length, 0)
  const lastRun = workspace.tasks.find(t => t.kind === 'discovery')
  const replication = snapshot.sections.replication
  const tiles = [
    { title: 'Directory identities', metric: identities, icon: Users, tone: 'blue', caption: `${counts('user')} users · ${counts('computer')} computers`, route: 'explorer' },
    { title: 'Evidence coverage', metric: `${observed} / ${total}`, icon: DatabaseIcon, tone: 'mint', caption: 'Fully observed discovery sections', route: 'explorer' },
    { title: 'Controls compliant', metric: assessed ? `${statuses.COMPLIANT ?? 0} / ${assessed}` : '—', icon: ShieldCheck, tone: 'lavender', caption: 'Among conclusively assessed controls', route: 'compliance' },
    { title: 'Recorded changes', metric: detected, icon: GitCompareArrows, tone: 'amber', caption: 'In the current drift history window', route: 'drift' },
  ]
  return <div className="stack">
    <div className="domain-banner">
      <div className="domain-emblem"><Network size={33} /></div>
      <div><div className="eyebrow">Active Directory domain</div><h2>{snapshot.domain}</h2>
      <p>Snapshot v{snapshot.version} · {date(snapshot.collected_at)} UTC</p></div>
      <div className="domain-right"><Badge value={snapshot.mode} /><span>{Object.keys(snapshot.sections).length} evidence sections</span></div>
    </div>
    {lastRun?.status === 'FAILED' && <Callout tone="warning">The latest discovery failed. The console shows the previous usable snapshot.</Callout>}
    <div className="tiles">{tiles.map(tile => <button key={tile.title} className="tile" onClick={() => navigate(tile.route)}>
      <div className="tile-label"><span className={'tile-icon ' + tile.tone}><tile.icon size={19} /></span>{tile.title}<ChevronRight className="tile-arrow" size={16} /></div>
      <div className="tile-metric">{tile.metric}</div><p>{tile.caption}</p>
    </button>)}</div>
    <div className="dashboard-grid">
      <Panel title="Domain controller health" caption="Measurements from the selected native snapshot"
        action={<button className="text-button" onClick={() => navigate('explorer')}>Open inventory <ChevronRight size={15} /></button>}>
        <ControllerTable snapshot={snapshot} />
        <div className="panel-footer"><Activity size={16} /><span>Replication evidence</span>
          <Badge value={replication?.evidence.visibility ?? 'UNKNOWN'} /><small>{String(replication?.values.count ?? '—')} partner records</small></div>
      </Panel>
      <Panel title="Compliance posture" caption="Control results in the latest snapshot">
        <div className="posture-list">{[['COMPLIANT', 'Confirms baseline', 'good'], ['NON_COMPLIANT', 'Requires review', 'bad'], ['UNKNOWN', 'Evidence gap', 'concern'],
          ['NOT_TESTED', 'Needs a native check', 'neutral'], ['NOT_APPLICABLE', 'Outside role scope', 'neutral']].map(([key, label, tone]) =>
            <div className="posture-row" key={key}><span className={'status-dot ' + tone} /><span>{label}</span>
            <span className="meter"><span className={tone} style={{ width: `${controls.length ? 100 * (statuses[key] ?? 0) / controls.length : 0}%` }} /></span>
            <strong>{statuses[key] ?? 0}</strong></div>)}</div>
      </Panel>
      <Panel title="Recent activity" caption="Durable execution and discovery records">
        {!workspace.tasks.length ? <Empty title="No activity yet" detail="Discovery and configuration runs appear here." /> :
          <div className="timeline">{workspace.tasks.slice(0, 5).map(task => <div className="timeline-row" key={task.id}>
            <span className="timeline-icon">{task.status === 'COMPLETED' ? <CircleCheck size={16} /> : <Clock3 size={16} />}</span>
            <div><strong>{human(task.kind)}</strong><small>{date(task.created_at, true)} UTC · {task.actor}</small></div>
            <Badge value={task.status} />
          </div>)}</div>}
      </Panel>
      <Panel title="Deployment plans" caption="Reviewed changes for the selected profile">
        <div className="overview-deploy"><Boxes size={28} /><strong>{pending}</strong><span>Plans awaiting a run</span>
          <button className="secondary" onClick={() => navigate('deployment')}>Deployment center</button></div>
      </Panel>
    </div>
  </div>
}

function DatabaseIcon({ size }: { size?: number }) { return <Boxes size={size} /> }

export function ControllerTable({ snapshot }: { snapshot: Snapshot }) {
  const nodes = snapshot.entities.filter(node => node.kind === 'controller')
  if (!nodes.length) return <Empty title="Controller records unavailable" detail="Review connection permissions and the selected collection scope." />
  return <div className="table-scroll"><table><thead><tr><th>Controller</th><th>Site</th><th>Global catalog</th><th>Evidence</th></tr></thead>
    <tbody>{nodes.map(node => <tr key={node.id}>
      <td><div className="cell-main"><span className="row-icon"><Server size={16} /></span><div><strong>{node.name}</strong>
      <small>{String(node.attributes.os ?? 'Windows endpoint')}</small></div></div></td>
      <td>{String(node.attributes.site ?? '—')}</td><td>{node.attributes.global_catalog === true ? 'Enabled' : '—'}</td>
      <td><Badge value={node.evidence.visibility} /></td>
    </tr>)}</tbody></table></div>
}
