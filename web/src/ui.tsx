import type { ReactNode } from 'react'
import { AlertCircle, Database, FileSearch, LoaderCircle, X } from 'lucide-react'
import { date, display, human } from './api'
import type { Evidence } from './api'

export type Notify = (message: string, tone?: 'success' | 'danger') => void
export type ShowEvidence = (id: string) => void
export const problem = (error: unknown) => error instanceof Error ? error.message : 'Request failed'

export function Badge({ value }: { value: string }) {
  const tag = value.toUpperCase()
  const good = ['OBSERVED', 'VERIFIED', 'COMPLETED', 'MATCH', 'COMPLIANT', 'APPROVED', 'ROLLED_BACK', 'UNLOCKED', 'NATIVE']
  const concern = ['PARTIAL', 'PARTIALLY_OBSERVED', 'UNKNOWN', 'MISSING', 'DIFFERENT', 'HIGH', 'NEEDS_CLARIFICATION', 'STALE']
  const bad = ['FAILED', 'DENIED', 'ACCESS_DENIED', 'NON_COMPLIANT', 'UNAVAILABLE', 'REJECTED', 'MISMATCH', 'INTERRUPTED']
  return <span className={'badge ' + (good.includes(tag) ? 'good' : concern.includes(tag) ? 'concern' : bad.includes(tag) ? 'bad' : 'neutral')}>
    <span aria-hidden="true" />{human(value)}
  </span>
}

export function Wait({ label = 'Loading records' }: { label?: string }) {
  return <div className="empty" role="status"><LoaderCircle className="spin" size={26} /><p>{label}</p></div>
}

export function Empty({ title, detail, action }: { title: string; detail: string; action?: ReactNode }) {
  return <div className="empty"><div className="empty-icon"><FileSearch size={24} /></div><h3>{title}</h3><p>{detail}</p>{action}</div>
}

export function Callout({ children, tone = 'info' }: { children: ReactNode; tone?: 'info' | 'warning' | 'danger' }) {
  return <div className={'callout ' + tone}><AlertCircle size={17} /><div>{children}</div></div>
}
export function Panel({ title, caption, children, action, className = '' }: { title: string; caption?: string; children: ReactNode; action?: ReactNode; className?: string }) {
  return <section className={'panel ' + className}><div className="panel-title"><div><h2>{title}</h2>{caption && <p>{caption}</p>}</div>{action}</div>{children}</section>
}
export function EvidenceLink({ id, show, children }: { id: string; show: ShowEvidence; children?: ReactNode }) {
  return <button className="text-button evidence-link" onClick={() => show(id)}><Database size={14} />{children ?? 'Evidence'}</button>
}
export function Modal({ title, close, children }: { title: string; close: () => void; children: ReactNode }) {
  return <div className="modal-backdrop" onClick={close}><section className="modal" role="dialog" aria-modal="true" aria-label={title}
    onClick={e => e.stopPropagation()} onKeyDown={e => { if (e.key === 'Escape') close() }}>
    <header><h2>{title}</h2><button autoFocus className="icon-button" onClick={close} aria-label="Close dialog"><X size={19} /></button></header>
    <div className="modal-content">{children}</div>
  </section></div>
}
export function EvidenceModal({ evidence, value, id, close }: { evidence?: Evidence; value?: unknown; id: string; close: () => void }) {
  return <Modal title="Evidence record" close={close}>
    {evidence ? <>
      <Badge value={evidence.visibility} />
      <dl className="facts">
        <dt>Source</dt><dd>{evidence.source}</dd><dt>Collected</dt><dd>{date(evidence.collected_at)} UTC</dd>
        <dt>Method</dt><dd>{evidence.method}</dd><dt>Subject</dt><dd>{evidence.subject}</dd>
        <dt>Reference</dt><dd className="mono overflow">{evidence.id}</dd>
      </dl>
      {evidence.note && <Callout>{evidence.note}</Callout>}
      {value !== undefined && <pre>{JSON.stringify(value, null, 2)}</pre>}
    </> : <><p>Reference retained in the task, document, or historical snapshot that produced this result.</p><pre>{id}</pre></>}
  </Modal>
}
export function PropertyTable({ values }: { values: Record<string, unknown> }) {
  return <dl className="facts">{Object.entries(values).map(([key, value]) => <div className="property" key={key}><dt>{human(key)}</dt><dd>{display(value)}</dd></div>)}</dl>
}
