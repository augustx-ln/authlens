import { useEffect, useState } from 'react'
import './Investigations.css'

type LiveEvent = { sequence: number; atMs: number; kind: string; source: string; detail: string; action?: string; actor?: string; target?: string; status?: number; outcome?: string }
type CaptureSession = { id: string; title: string; notes: string; review: string; status: 'active' | 'investigation' | 'archived'; createdAtMs: number; updatedAtMs: number; eventCount: number; firstSequence?: number | null; lastSequence?: number | null }
type EventPage = { events: LiveEvent[]; hasMore: boolean }

async function request<T>(path: string, method = 'GET', body?: object): Promise<T> {
  const response = await fetch(path, { method, headers: body ? { 'Content-Type': 'application/json' } : undefined, body: body ? JSON.stringify(body) : undefined, cache: 'no-store' })
  if (!response.ok) throw new Error((await response.text()).slice(0, 240) || `HTTP ${response.status}`)
  return response.status === 204 ? undefined as T : response.json() as Promise<T>
}

const reviewLabels: Record<string, string> = { unreviewed: 'Unreviewed', true_positive: 'True positive', false_positive: 'False positive', needs_follow_up: 'Needs follow-up' }
const when = (ms: number) => new Date(ms).toLocaleString()
const shortId = (id: string) => id.slice(0, 12)

function EventList({ events }: { events: LiveEvent[] }) {
  return <div className="investigation-events">{events.map(event => <details key={event.sequence}>
    <summary><span>#{event.sequence}</span><strong>{event.action || event.kind.toUpperCase()}</strong><span>{event.source}</span><time>{when(event.atMs)}</time></summary>
    <dl><dt>Request / activity</dt><dd>{event.detail}</dd><dt>Actor</dt><dd>{event.actor || '—'}</dd><dt>Target</dt><dd>{event.target || '—'}</dd><dt>Result</dt><dd>{event.outcome || event.status || '—'}</dd></dl>
  </details>)}</div>
}

export default function Investigations({ activeSessionId, totalEvents, archivedEvents, archiveErrors }: { activeSessionId: string; totalEvents: number; archivedEvents: number; archiveErrors: number }) {
  const [sessions, setSessions] = useState<CaptureSession[]>([])
  const [tab, setTab] = useState<'current' | 'investigations'>('investigations')
  const [selectedId, setSelectedId] = useState(activeSessionId)
  const [title, setTitle] = useState('')
  const [notes, setNotes] = useState('')
  const [review, setReview] = useState('unreviewed')
  const [page, setPage] = useState<EventPage>({ events: [], hasMore: false })
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState('')
  const selected = sessions.find(session => session.id === selectedId)
  const active = sessions.find(session => session.status === 'active')
  const saved = sessions.filter(session => session.status !== 'active')

  async function refreshSessions() {
    const next = await request<CaptureSession[]>('/api/capture-sessions')
    setSessions(next)
    return next
  }

  useEffect(() => {
    let running = true
    const refresh = () => { void request<CaptureSession[]>('/api/capture-sessions').then(next => { if (running) setSessions(next) }).catch(error => { if (running) setMessage(error.message) }) }
    refresh()
    const timer = window.setInterval(refresh, 3000)
    return () => { running = false; window.clearInterval(timer) }
  }, [])

  async function loadEvents(sessionId: string, before?: number) {
    const params = new URLSearchParams({ sessionId, limit: '100' })
    if (before) params.set('before', String(before))
    const next = await request<EventPage>('/api/events?' + params)
    setPage(current => before ? { events: [...current.events, ...next.events], hasMore: next.hasMore } : next)
  }

  async function selectSession(session: CaptureSession, nextTab: 'current' | 'investigations') {
    setSelectedId(session.id); setTitle(session.title); setNotes(session.notes); setReview(session.review)
    setTab(nextTab); setPage({ events: [], hasMore: false }); setMessage('')
    try { setBusy(true); await loadEvents(session.id) } catch (error) { setMessage((error as Error).message) } finally { setBusy(false) }
  }

  async function startFresh() {
    if (!window.confirm('Start a new capture session? The current capture and its events will move to Investigations.')) return
    try {
      setBusy(true)
      const next = await request<CaptureSession>('/api/capture-sessions', 'POST')
      const items = await refreshSessions()
      const current = items.find(item => item.id === next.id) ?? next
      await selectSession(current, 'current')
      setMessage('New capture started at 0. The previous capture is saved in Investigations.')
    } catch (error) { setMessage((error as Error).message) } finally { setBusy(false) }
  }

  async function saveReview() {
    if (!selected) return
    try {
      setBusy(true)
      const updated = await request<CaptureSession>('/api/capture-sessions/' + encodeURIComponent(selected.id), 'PATCH', { title, notes, review })
      await refreshSessions(); setTitle(updated.title); setNotes(updated.notes); setReview(updated.review); setMessage('Capture details saved.')
    } catch (error) { setMessage((error as Error).message) } finally { setBusy(false) }
  }

  async function archiveSession() {
    if (!selected || selected.status === 'active') return
    try {
      setBusy(true)
      await request<CaptureSession>('/api/capture-sessions/' + encodeURIComponent(selected.id), 'PATCH', { title, notes, review, status: 'archived' })
      await refreshSessions(); setMessage('Capture archived. Its events remain available.')
    } catch (error) { setMessage((error as Error).message) } finally { setBusy(false) }
  }

  async function resumeSession() {
    if (!selected || selected.status === 'active') return
    try {
      setBusy(true)
      const resumed = await request<CaptureSession>('/api/capture-sessions/' + encodeURIComponent(selected.id) + '/resume', 'POST')
      const items = await refreshSessions()
      await selectSession(items.find(item => item.id === resumed.id) ?? resumed, 'current')
      setMessage('Capture resumed. The previous live capture is now in Investigations.')
    } catch (error) { setMessage((error as Error).message) } finally { setBusy(false) }
  }

  async function deleteSession() {
    if (!selected || !window.confirm(`Delete “${selected.title}” and all ${selected.eventCount.toLocaleString()} captured events? This cannot be undone.`)) return
    try {
      setBusy(true)
      await request<void>('/api/capture-sessions/' + encodeURIComponent(selected.id), 'DELETE')
      const items = await refreshSessions()
      if (selected.status === 'active') {
        const next = items.find(item => item.status === 'active')
        if (next) await selectSession(next, 'current')
      } else {
        setSelectedId(''); setPage({ events: [], hasMore: false }); setTab('investigations')
      }
      setMessage(selected.status === 'active' ? 'Capture deleted. A fresh empty capture has started.' : 'Capture and its captured events permanently deleted.')
    } catch (error) { setMessage((error as Error).message) } finally { setBusy(false) }
  }

  async function loadOlder() {
    if (!selected || !page.events.length) return
    try { setBusy(true); await loadEvents(selected.id, page.events.at(-1)?.sequence) } catch (error) { setMessage((error as Error).message) } finally { setBusy(false) }
  }

  return <section className="live-panel investigations" id="investigations" aria-labelledby="investigations-title">
    <div className="live-panel-heading"><div><span className="live-kicker">CAPTURE MANAGEMENT</span><h2 id="investigations-title">Capture sessions</h2></div><span>{archivedEvents.toLocaleString()} events stored · {archiveErrors ? `${archiveErrors} archive errors` : 'archive healthy'}</span></div>
    <div className="investigation-tabs"><button type="button" aria-pressed={tab === 'current'} onClick={() => active && void selectSession(active, 'current')}>Current capture</button><button type="button" aria-pressed={tab === 'investigations'} onClick={() => { setSelectedId(''); setTab('investigations'); setMessage('') }}>Investigations ({saved.length})</button></div>
    {message && <p className="investigation-message" role="status">{message}</p>}
    {tab === 'current' ? <div className="investigation-body investigation-current">
      <div className="investigation-current-card"><span className="investigation-status is-active">LIVE CAPTURE</span><strong>{active?.title || 'Starting capture…'}</strong><span>{active?.id ? shortId(active.id) : '—'} · Started {active ? when(active.createdAtMs) : '—'}</span><span>{totalEvents.toLocaleString()} events in this capture · {active?.firstSequence ? `archive IDs ${active.firstSequence}–${active.lastSequence ?? active.firstSequence}` : 'waiting for first event'}</span></div>
      <div className="investigation-actions"><button className="investigation-primary" type="button" disabled={busy || !active} onClick={() => void startFresh()}>Start new capture session</button><button type="button" disabled={busy || !active} onClick={() => active && void selectSession(active, 'current')}>Review live events</button></div>
      {selected?.status === 'active' && <div className="investigation-current-details"><h3>Save current capture details</h3><SessionFields title={title} notes={notes} review={review} setTitle={setTitle} setNotes={setNotes} setReview={setReview} /><div className="investigation-actions"><button type="button" disabled={busy} onClick={() => void saveReview()}>Save details</button><button className="is-danger" type="button" disabled={busy} onClick={() => void deleteSession()}>Delete capture and events</button></div><h4>Captured events ({totalEvents.toLocaleString()})</h4><EventList events={page.events} />{page.hasMore && <button className="investigation-more" type="button" disabled={busy} onClick={() => void loadOlder()}>{busy ? 'Loading…' : 'Load older events'}</button>}</div>}
    </div> : <div className="investigation-body investigation-session-grid">
      <div className="investigation-case-list"><h3>Saved captures</h3>{saved.length ? saved.map(session => <button className={selectedId === session.id ? 'is-selected' : ''} key={session.id} type="button" onClick={() => void selectSession(session, 'investigations')}><strong>{session.title}</strong><span>{session.status} · {reviewLabels[session.review] || reviewLabels.unreviewed}</span><small>{session.eventCount.toLocaleString()} events · {when(session.createdAtMs)}</small></button>) : <p className="investigation-empty">No previous captures yet. Start a new capture to move the current one here.</p>}</div>
      {selected && selected.status !== 'active' ? <div className="investigation-session-detail"><div className="investigation-case-head"><div><span className={'investigation-status ' + selected.status}>{selected.status}</span><h3>{selected.title}</h3></div><span>{selected.eventCount.toLocaleString()} captured events</span></div><p className="investigation-meta">Capture {shortId(selected.id)} · {when(selected.createdAtMs)}{selected.firstSequence ? ` · archive IDs ${selected.firstSequence}–${selected.lastSequence ?? selected.firstSequence}` : ''}</p><SessionFields title={title} notes={notes} review={review} setTitle={setTitle} setNotes={setNotes} setReview={setReview} /><div className="investigation-actions"><button type="button" disabled={busy} onClick={() => void saveReview()}>Save investigation</button><button type="button" disabled={busy} onClick={() => void resumeSession()}>Resume capture</button>{selected.status !== 'archived' && <button type="button" disabled={busy} onClick={() => void archiveSession()}>Archive</button>}<button className="is-danger" type="button" disabled={busy} onClick={() => void deleteSession()}>Delete session and events</button></div><h4>Captured events</h4><EventList events={page.events} />{page.hasMore && <button className="investigation-more" type="button" disabled={busy} onClick={() => void loadOlder()}>{busy ? 'Loading…' : 'Load older events'}</button>}{!page.events.length && <p className="investigation-empty">This capture has no archived events.</p>}</div> : <div className="investigation-session-detail investigation-placeholder"><p>Select a saved capture to review its events, save notes, archive it, resume it, or delete it.</p></div>}
    </div>}
  </section>
}

function SessionFields({ title, notes, review, setTitle, setNotes, setReview }: { title: string; notes: string; review: string; setTitle: (value: string) => void; setNotes: (value: string) => void; setReview: (value: string) => void }) {
  return <div className="investigation-form"><label>Capture name<input required maxLength={120} value={title} onChange={event => setTitle(event.target.value)} /></label><label>Review outcome<select value={review} onChange={event => setReview(event.target.value)}>{Object.entries(reviewLabels).map(([value, label]) => <option key={value} value={value}>{label}</option>)}</select></label><label>Analyst notes<textarea value={notes} onChange={event => setNotes(event.target.value)} rows={4} maxLength={20000} placeholder="What happened and what should be reviewed" /></label></div>
}
