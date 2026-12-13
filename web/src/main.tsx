import { lazy, Suspense, useCallback, useEffect, useRef, useState } from 'react'
import type { FormEvent } from 'react'
import { createRoot } from 'react-dom/client'
import { Activity, ArrowDownToLine, Bell, Boxes, ChevronDown, CircleHelp, ClipboardCheck, FileChartColumn, FileText, FolderTree,
  GitCompareArrows, GitMerge, LayoutDashboard, LogOut, Menu, Moon, Network, ScanLine, Settings2, ShieldCheck, Sun, UserRoundCog, X } from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import { ApiError, human, json, projectPath, request } from './api'
import type { Control, Evidence, Session, Snapshot, Workspace } from './api'
import { Badge, Callout, Empty, EvidenceModal, Panel, problem, Wait } from './ui'
import { Overview } from './overview'
import { Explorer } from './inventory'
import { Architecture, Documents } from './requirements'
import { Comparison, Deployment, Simulator } from './deployment'
import { Assistant, Compliance, DriftView, Reports, Settings } from './operations'
import './style.css'

const Twin = lazy(() => import('./twin'))

const PAGES: Record<string, {label:string; title:string; subtitle:string; icon: LucideIcon}> = {
  overview:{label:'Overview',title:'Enterprise overview',subtitle:'Directory health, evidence coverage and deployment activity.',icon:LayoutDashboard},
  explorer:{label:'Infrastructure explorer',title:'Infrastructure explorer',subtitle:'Explore observed Active Directory objects and their provenance.',icon:FolderTree},
  graph:{label:'Identity digital twin',title:'Identity digital twin',subtitle:'Inspect topology, policy links and nested directory membership.',icon:Network},
  documents:{label:'Document intelligence',title:'Document intelligence',subtitle:'Convert business documents into traceable requirements.',icon:FileText},
  architecture:{label:'Architecture designer',title:'Architecture designer',subtitle:'Build a typed and versioned directory design from approved requirements.',icon:Boxes},
  comparison:{label:'Configuration comparison',title:'Configuration comparison',subtitle:'Compare the observed directory against administrator-approved intent.',icon:GitCompareArrows},
  simulation:{label:'What-if simulator',title:'What-if simulator',subtitle:'Calculate directory impact before applying scoped changes.',icon:GitMerge},
  deployment:{label:'Deployment center',title:'Deployment center',subtitle:'Review, approve, execute and independently verify changes.',icon:ClipboardCheck},
  compliance:{label:'Compliance center',title:'Compliance center',subtitle:'Evaluate the selected baseline against recorded native evidence.',icon:ShieldCheck},
  drift:{label:'Drift monitor',title:'Drift monitor',subtitle:'Track observed directory changes and desired-state deviations.',icon:Activity},
  lifecycle:{label:'Identity lifecycle',title:'Identity lifecycle',subtitle:'Review joiner, mover, leaver and access-review proposals.',icon:UserRoundCog},
  assistant:{label:'Evidence assistant',title:'Evidence assistant',subtitle:'Ask about infrastructure, approved requirements and visibility gaps.',icon:CircleHelp},
  reports:{label:'Reports',title:'Reports',subtitle:'Generate audience-appropriate assessments from real evidence.',icon:FileChartColumn},
  settings:{label:'Settings',title:'Workspace settings',subtitle:'Review infrastructure profiles, access and governance settings.',icon:Settings2},
}
const NAV = [['Workspace',['overview','explorer','graph']], ['Design',['documents','architecture','comparison','simulation']],
  ['Operations',['deployment','compliance','drift','lifecycle']], ['Resources',['assistant','reports','settings']]] as const
function currentRoute() { const route = window.location.hash.slice(1).split('?')[0];return Object.hasOwn(PAGES,route) ? route : 'overview' }

function Brand() { return <div className="brand"><span className="brand-icon"><Network size={22} /></span><div><strong>ADIE</strong><small>IDENTITY INTELLIGENCE</small></div></div> }
function SignIn({ done, dark, toggle }: {done: () => void; dark: boolean; toggle: () => void}) {
  const [organization,setOrganization] = useState('')
  const [username,setUsername] = useState('')
  const [password,setPassword] = useState('')
  const [busy,setBusy] = useState(false)
  const [error,setError] = useState('')
  const [sso,setSso] = useState(false)
  useEffect(() => { void request<{sso_available:boolean}>('/api/v1/auth/options').then(options => setSso(options.sso_available)).catch(() => {}) }, [])
  async function signin(e: FormEvent) {
    e.preventDefault();setBusy(true);setError('')
    try { await request('/api/v1/auth/login',json('POST',{organization,username,password}));setPassword('');done() }
    catch (e) { setError(problem(e)) }
    finally { setBusy(false) }
  }
  async function signinSso() {
    setBusy(true);setError('')
    try {
      const reply = await request<{authorization_url:string}>('/api/v1/auth/oidc/start',json('POST',{organization}))
      window.location.assign(reply.authorization_url)
    } catch (cause) {setError(problem(cause));setBusy(false)}
  }
  return <main className="signin"><div className="signin-brand"><Brand /><button className="icon-button" onClick={toggle} aria-label="Toggle color theme">{dark ? <Sun size={20} /> : <Moon size={20} />}</button></div>
    <div className="signin-content"><section className="signin-story"><div className="signin-orbit"><Network size={40} /></div><h1>Active Directory<br />Intelligence Engine</h1>
      <p>Discover your directory, turn approved requirements into deterministic configuration, and verify every scoped change.</p>
      <div className="signin-points"><span><ScanLine size={18} /> Evidence-backed discovery</span><span><ShieldCheck size={18} /> Governed execution</span></div></section>
      <form onSubmit={signin} className="signin-card"><div><h2>Sign in to ADIE</h2><p>Use your organization’s workspace account.</p></div>
        <label>Organization<input required autoComplete="organization" value={organization} onChange={e => setOrganization(e.target.value)} /></label>
        <label>Username<input required autoComplete="username" value={username} onChange={e => setUsername(e.target.value)} /></label>
        <label>Password<input required type="password" autoComplete="current-password" value={password} onChange={e => setPassword(e.target.value)} /></label>
        {error && <Callout tone="danger">{error}</Callout>}<button className="primary" disabled={busy}>{busy ? 'Signing in…' : 'Sign in'}</button>
        {sso && <button type="button" className="secondary" disabled={busy || !organization.trim()} onClick={() => void signinSso()}>
          Continue with organization SSO</button>}
      </form></div>
  </main>
}

function App() {
  const [session,setSession] = useState<Session | null>(null)
  const [signedIn,setSignedIn] = useState(false)
  const [project,setProject] = useState('')
  const [profile,setProfile] = useState('')
  const [route,setRoute] = useState(currentRoute)
  const [workspace,setWorkspace] = useState<Workspace | null>(null)
  const [controls,setControls] = useState<Control[]>([])
  const [snapshotId,setSnapshotId] = useState('')
  const [historical,setHistorical] = useState<Snapshot | null>(null)
  const [plan,setPlan] = useState('')
  const [evidenceId,setEvidenceId] = useState('')
  const [evidenceDetail,setEvidenceDetail] = useState<Snapshot | null>(null)
  const [error,setError] = useState('')
  const [notice,setNotice] = useState<{message:string;tone:'success'|'danger'} | null>(null)
  const [dark,setDark] = useState(localStorage.getItem('adie-theme') === 'dark')
  const [navOpen,setNavOpen] = useState(false)
  const [busy,setBusy] = useState(false)
  const currentSnapshot = useRef<Snapshot | null>(null)
  const refreshSequence = useRef(0)
  const notify = useCallback((message:string,tone:'success'|'danger'='success') => setNotice({message,tone}),[])
  const navigate = (page:string) => { window.location.hash = page;setNavOpen(false) }
  const toggle = () => setDark(value => !value)
  useEffect(() => { document.documentElement.dataset.theme = dark ? 'dark' : 'light';localStorage.setItem('adie-theme',dark?'dark':'light') },[dark])
  useEffect(() => {
    const listener=() => setRoute(currentRoute())
    window.addEventListener('hashchange',listener)
    return () => window.removeEventListener('hashchange',listener)
  },[])
  useEffect(() => {
    if (!notice) return
    const timeout = window.setTimeout(() => setNotice(null),4600)
    return () => window.clearTimeout(timeout)
  },[notice])
  const signin = useCallback(() => {
    void request<Session>('/api/v1/session').then(result => {
      setSession(result);setProject(Object.keys(result.projects)[0] ?? '');setError('')
    }).catch(e => {setSession(null);if (!(e instanceof ApiError && e.status === 401)) setError(problem(e))})
      .finally(() => setSignedIn(true))
  },[])
  useEffect(signin,[signin])
  const refresh = useCallback(() => {
    if (!project || !session) return
    const serial = ++refreshSequence.current
    const parameters = new URLSearchParams()
    if (profile) parameters.set('profile', profile)
    if (currentSnapshot.current) parameters.set('known_snapshot', currentSnapshot.current.id)
    const path = projectPath(project, '/workspace?' + parameters)
    void request<Workspace>(path).then(result => {
      if (serial !== refreshSequence.current) return
      if (result.snapshot_unchanged) result.snapshot = currentSnapshot.current
      currentSnapshot.current = result.snapshot
      setWorkspace(result);setError('')
      setPlan(old => result.plans.some(item => item.id === old) ? old : result.plans[0]?.id ?? '')
    }).catch(e => {
      if (serial !== refreshSequence.current) return
      if (e instanceof ApiError && e.status === 401) setSession(null); else setError(problem(e))
    })
  },[project, profile, session])
  useEffect(() => {
    currentSnapshot.current = null
    setWorkspace(null);setHistorical(null);setSnapshotId('');setPlan('')
    refresh()
    return () => { refreshSequence.current++ }
  },[refresh])
  const activeTasks = workspace?.tasks.some(task => task.status === 'RUNNING' || task.status === 'QUEUED') ?? false
  useEffect(() => {
    if (!workspace || !session) return
    const timer = window.setInterval(refresh,activeTasks?1400:8000)
    return () => window.clearInterval(timer)
  },[refresh, activeTasks, !!workspace, !!session])
  const latest = workspace?.snapshot
  const snapshot = historical ?? latest
  useEffect(() => {
    if (!snapshotId || snapshotId === latest?.id) {setHistorical(null);return}
    let alive=true
    void request<Snapshot>(projectPath(project,'/snapshots/' + snapshotId)).then(result => {if (alive) setHistorical(result)})
      .catch(e => notify(problem(e),'danger'))
    return () => { alive=false }
  },[snapshotId, latest?.id, project, notify])
  useEffect(() => {
    if (!snapshot) {setControls([]);return}
    let alive=true
    void request<Control[]>(projectPath(project,`/snapshots/${snapshot.id}/compliance`)).then(result => { if (alive) setControls(result) })
      .catch(e => notify(problem(e),'danger'))
    return () => {alive=false}
  },[project,snapshot?.id, notify])
  const localEvidence = [snapshot,latest].flatMap(value => value ? [
    ...Object.values(value.sections).map(item => ({record:item.evidence,value:item.values})),
    ...value.entities.map(item => ({record:item.evidence,value:item.attributes})),
  ] : []).find(item => item.record.id === evidenceId)
  useEffect(() => {
    setEvidenceDetail(null)
    const recordId = evidenceId.split('/')[0]
    if (!evidenceId || localEvidence || !workspace?.snapshots.some(item => item.id === recordId)) return
    let alive=true
    void request<Snapshot>(projectPath(project,'/snapshots/'+recordId)).then(value => {if(alive)setEvidenceDetail(value)}).catch(() => {})
    return () => {alive=false}
  },[evidenceId, project])
  const archivedEvidence = evidenceDetail && [
    ...Object.values(evidenceDetail.sections).map(item => ({record:item.evidence,value:item.values})),
    ...evidenceDetail.entities.map(item => ({record:item.evidence,value:item.attributes})),
  ].find(item => item.record.id===evidenceId)
  const shown = localEvidence || archivedEvidence
  async function discover() {
    if (!workspace?.active_profile) return
    setBusy(true)
    try { await request(projectPath(project,`/profiles/${workspace.active_profile}/discover`),json('POST'));notify('Read-only discovery queued');refresh() }
    catch (e) { notify(problem(e),'danger') }
    finally { setBusy(false) }
  }
  async function signout() {
    try {await request('/api/v1/auth/logout',json('POST'));setSession(null);setWorkspace(null);setProfile('');setProject('')}
    catch (e) {notify(problem(e),'danger')}
  }

  if (!signedIn) return <Wait label="Checking workspace session" />
  if (!session) return <SignIn done={signin} dark={dark} toggle={toggle} />
  const capable = (action: string) => (session.capabilities[session.projects[project]] ?? []).includes(action)
  const page = PAGES[route]
  const activeProfile = workspace?.profiles.find(p => p.id === workspace.active_profile)
  const block = <Panel title={page.title}><Empty title="No discovery data available" detail="Launch read-only discovery for the current infrastructure profile." /></Panel>
  function content() {
    if (!workspace) return error ? <Callout tone="danger">{error}</Callout> : project ? <Wait /> :
      <Empty title="No project assigned" detail="Ask a workspace operator to assign a project role." />
    switch (route) {
      case 'overview': return <Overview workspace={workspace} controls={controls} navigate={navigate} discover={discover} canDiscover={capable('discover')} />
      case 'explorer': return snapshot ? <Explorer workspace={workspace} snapshot={snapshot} selectedSnapshot={snapshotId} onSnapshot={setSnapshotId} show={setEvidenceId} project={project} notify={notify} /> : block
      case 'graph': return snapshot ? <Suspense fallback={<Wait label="Loading the identity graph" />}>
        <Twin snapshot={snapshot} history={workspace.snapshots} desiredId={workspace.desired?.id} onSnapshot={setSnapshotId}
          project={project} show={setEvidenceId} dark={dark} canSimulate={capable('plan')} /></Suspense> : block
      case 'documents': return <Documents project={project} purpose="requirements" refresh={refresh} notify={notify} capable={capable} />
      case 'architecture': return <Architecture workspace={workspace} project={project} capable={capable} notify={notify} refresh={refresh} />
      case 'comparison': return <Comparison workspace={workspace} project={project} show={setEvidenceId} navigate={navigate} />
      case 'simulation': return <Simulator workspace={workspace} project={project} capable={capable} selected={plan} setSelected={setPlan} refresh={refresh} notify={notify} show={setEvidenceId} navigate={navigate} />
      case 'deployment': return <Deployment workspace={workspace} project={project} capable={capable} username={session!.username} selected={plan} setSelected={setPlan} refresh={refresh} notify={notify} show={setEvidenceId} />
      case 'compliance': return snapshot ? <Compliance project={project} snapshot={snapshot} controls={controls} show={setEvidenceId} notify={notify} /> : block
      case 'drift': return <DriftView project={project} workspace={workspace} show={setEvidenceId} notify={notify} />
      case 'lifecycle': return <Documents project={project} purpose="lifecycle" refresh={refresh} notify={notify} capable={capable} />
      case 'assistant': return snapshot ? <Assistant project={project} snapshot={snapshot} show={setEvidenceId} capable={capable} /> : block
      case 'reports': return snapshot ? <Reports project={project} snapshot={snapshot} canReport={capable('report')} /> : block
      case 'settings': return <Settings profile={activeProfile} session={session!} project={project} capable={capable} notify={notify} />
    }
  }
  return <div className="app-shell">
    {navOpen && <button className="nav-scrim" aria-label="Close navigation" onClick={() => setNavOpen(false)} />}
    <aside className={'sidebar ' + (navOpen ? 'opened' : '')}><Brand />
      <div className="project-switch"><span className="project-icon"><Boxes size={17} /></span><div><small>WORKSPACE</small>
        <select aria-label="Project" value={project} onChange={e => {setProfile('');setProject(e.target.value);navigate('overview')}}>
          {Object.keys(session.projects).map(key => <option value={key} key={key}>{human(key)}</option>)}</select></div><ChevronDown size={14} /></div>
      <nav aria-label="Console navigation">{NAV.map(([group, items]) => <div className="nav-group" key={group}><div className="nav-label">{group}</div>
        {items.map(key => { const item=PAGES[key];return <button key={key} className={'nav-item '+(route===key?'active':'')} aria-current={route===key?'page':undefined} onClick={() => navigate(key)}>
          <item.icon size={18} /><span>{item.label}</span></button> })}</div>)}</nav>
      <div className="user-card"><div className="user-avatar">{session.username.slice(0,2).toUpperCase()}</div><div><strong>{session.username}</strong><small>{session.projects[project] ? human(session.projects[project]) : 'Project member'}</small></div>
        <button className="icon-button" aria-label="Sign out" onClick={signout}><LogOut size={17}/></button></div>
    </aside>
    <div className="app-content">
      <header className="topbar"><div className="breadcrumb"><button className="icon-button menu-button" aria-label="Open navigation" onClick={() => setNavOpen(true)}><Menu size={20}/></button>
        <span>{human(session.organization)}</span><i>/</i><strong>{page.label}</strong></div>
        <div className="top-actions">
          {workspace && workspace.profiles.length > 0 && <select aria-label="Infrastructure profile" value={workspace.active_profile ?? ''} onChange={e => setProfile(e.target.value)}>
            {workspace.profiles.map(p => <option key={p.id} value={p.id}>{p.label}</option>)}</select>}
          <button className="icon-button" aria-label="Toggle color theme" onClick={toggle}>{dark ? <Sun size={19}/> : <Moon size={19}/>}</button>
        </div>
      </header>
      <main><div className="page-heading"><div><h1>{page.title}</h1><p>{page.subtitle}</p></div>{capable('discover') && activeProfile &&
        <button className="primary" disabled={busy || workspace?.tasks.some(t => t.kind==='discovery' && (t.status==='RUNNING'||t.status==='QUEUED'))} onClick={discover}><ScanLine size={18}/> Launch discovery</button>}</div>
        {error && workspace && <Callout tone="danger">{error}</Callout>}{content()}
      </main>
    </div>
    {notice && <div className={'toast '+notice.tone} role="status">{notice.message}<button className="icon-button" aria-label="Dismiss notification" onClick={() => setNotice(null)}><X size={16}/></button></div>}
    {evidenceId && <EvidenceModal evidence={shown?.record} value={shown?.value} id={evidenceId} close={() => setEvidenceId('')} />}
  </div>
}
createRoot(document.getElementById('root')!).render(<App />)
