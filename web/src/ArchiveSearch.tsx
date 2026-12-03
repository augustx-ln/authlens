import { useState } from 'react'
import type { FormEvent } from 'react'
import './ArchiveSearch.css'

type ArchivedEvent = {
  sequence: number
  monitorSessionId: string
  atMs: number
  kind: string
  source: string
  destinationIp?: string
  detail: string
  action?: string
  actor?: string
  target?: string
  outcome?: string
  status?: number
  protocol?: string
}

type EventPage = { events: ArchivedEvent[]; hasMore: boolean }

const when = (ms: number) => new Date(ms).toLocaleString()
const shortId = (id: string) => id.slice(0, 12)

export default function ArchiveSearch() {
  const [query, setQuery] = useState('')
  const [kind, setKind] = useState('all')
  const [from, setFrom] = useState('')
  const [to, setTo] = useState('')
  const [events, setEvents] = useState<ArchivedEvent[]>([])
  const [hasMore, setHasMore] = useState(false)
  const [busy, setBusy] = useState(false)
  const [searched, setSearched] = useState(false)
  const [message, setMessage] = useState('')

  async function search(before?: number) {
    const params = new URLSearchParams({ allSessions: 'true', limit: '100' })
    if (query.trim()) params.set('query', query.trim())
    if (kind !== 'all') params.set('kind', kind)
    if (from) params.set('fromMs', String(new Date(from).getTime()))
    if (to) params.set('toMs', String(new Date(to).getTime()))
    if (before) params.set('before', String(before))
    setBusy(true)
    setMessage('')
    try {
      const response = await fetch('/api/events?' + params, { cache: 'no-store' })
      if (!response.ok) throw new Error((await response.text()).slice(0, 200) || `Archive returned ${response.status}`)
      const page = await response.json() as EventPage
      setEvents(current => before ? [...current, ...page.events] : page.events)
      setHasMore(page.hasMore)
      setSearched(true)
    } catch (error) {
      setMessage(error instanceof Error ? error.message : 'Archive search failed.')
    } finally {
      setBusy(false)
    }
  }

  function submit(event: FormEvent) {
    event.preventDefault()
    void search()
  }

  return <section className="live-panel archive-search" aria-labelledby="archive-search-title">
    <div className="live-panel-heading"><div><span className="live-kicker">HISTORICAL EVIDENCE</span><h2 id="archive-search-title">Search the complete archive</h2></div><span>All capture sessions</span></div>
    <form className="archive-search-form" onSubmit={submit}>
      <label className="archive-search-query"><span>Event text, source, actor, action, target, or protocol</span><input maxLength={200} value={query} onChange={event => setQuery(event.target.value)} placeholder="Example: 192.0.2.10, login_failed, T1071, sql injection" /></label>
      <label><span>Event type</span><select value={kind} onChange={event => setKind(event.target.value)}><option value="all">All event types</option><option value="http">HTTP</option><option value="connection">TCP probes</option><option value="network">Network flows</option><option value="dns">DNS</option><option value="icmp">ICMP</option><option value="host">Windows host</option></select></label>
      <label><span>From</span><input type="datetime-local" value={from} onChange={event => setFrom(event.target.value)} /></label>
      <label><span>To</span><input type="datetime-local" value={to} onChange={event => setTo(event.target.value)} /></label>
      <button type="submit" disabled={busy}>{busy ? 'Searching…' : 'Search archive'}</button>
    </form>
    {message && <p className="archive-search-message" role="alert">{message}</p>}
    <div className="archive-search-heading"><strong>{searched ? events.length.toLocaleString() + ' loaded' : 'Search across saved and active captures'}</strong>{searched && <span>{hasMore ? 'More matches available' : 'End of matching events'}</span>}</div>
    {events.length ? <div className="archive-search-results">
      {events.map(event => <details key={event.sequence}>
        <summary><time>{when(event.atMs)}</time><strong>{event.action || event.kind.toUpperCase()}</strong><span>{event.source}{event.destinationIp ? ' → ' + event.destinationIp : ''}</span><small>{shortId(event.monitorSessionId)} · #{event.sequence}</small></summary>
        <dl><dt>Activity</dt><dd>{event.detail}</dd><dt>Actor</dt><dd>{event.actor || '—'}</dd><dt>Target</dt><dd>{event.target || '—'}</dd><dt>Protocol</dt><dd>{event.protocol || event.kind.toUpperCase()}</dd><dt>Result</dt><dd>{event.outcome || event.status || '—'}</dd><dt>Capture session</dt><dd>{event.monitorSessionId}</dd></dl>
      </details>)}
    </div> : searched && !busy ? <p className="archive-search-empty">No archived events matched this search.</p> : <p className="archive-search-empty">Use one or more filters, or search with empty filters to browse the newest archived events.</p>}
    {hasMore && <button className="archive-search-more" type="button" disabled={busy} onClick={() => void search(events.at(-1)?.sequence)}>{busy ? 'Loading…' : 'Load 100 older matches'}</button>}
  </section>
}
