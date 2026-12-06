import { useEffect, useLayoutEffect, useRef, useState } from 'react'
import type { FormEvent } from 'react'
import { activityLabel, activityType } from './liveActivity.ts'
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
  actorRole?: string
  target?: string
  outcome?: string
  reason?: string
  status?: number | null
  port?: number
  sourcePort?: number
  protocol?: string
  direction?: string
  sourceSensor?: string
  userAgent?: string
  sessionRef?: string
  sensorSessionId?: string
  sensorSequence?: number
  hostEventId?: number
  hostRecordId?: number
  hostChannel?: string
  amountMinor?: number
  recordCount?: number
  credentialPairRef?: string
  requestDurationMs?: number
  dnsQuery?: string
  dnsType?: string
  bytesSent?: number
  bytesReceived?: number
  packetCount?: number
  cookieAnomaly?: boolean
  roleChangeAttempt?: boolean
  sqlInjectionSignal?: boolean
  sensorSequenceGaps?: number
}

type EventPage = { events: ArchivedEvent[]; hasMore: boolean }
type SearchCriteria = { text: string; kind: string; source: string; destination: string; from: string; to: string }
type EventDetail = { label: string; value: string; wide?: boolean; mono?: boolean }
type HuntFilters = { query: string; kind: string; source: string; destination: string; fromMs: number | null; toMs: number | null }
type Hunt = { id: string; title: string; hypothesis: string; filters: HuntFilters; createdAtMs: number; updatedAtMs: number; assessment: string; conclusion: string; reviewedAtMs: number | null }
type HuntBookmark = { sequence: number; sessionId: string; note: string; createdAtMs: number; event: ArchivedEvent }

const dateFormat = new Intl.DateTimeFormat(undefined, { month: 'short', day: '2-digit', year: 'numeric' })
const timeFormat = new Intl.DateTimeFormat(undefined, { hour: 'numeric', minute: '2-digit', second: '2-digit' })
const moneyFormat = new Intl.NumberFormat('en-PH', { style: 'currency', currency: 'PHP' })
const shortId = (id: string) => id.slice(0, 12)
const criteriaKey = (criteria: SearchCriteria) => JSON.stringify(criteria)
const kindLabel = (kind: string) => kind === 'connection' ? 'TCP' : kind === 'network' ? 'FLOW' : kind.toUpperCase()
const humanize = (value: string) => value.replace(/[_-]+/g, ' ').replace(/\b\w/g, letter => letter.toUpperCase())
const localDateTime = (ms: number | null) => {
  if (ms == null) return ''
  const date = new Date(ms)
  return new Date(ms - date.getTimezoneOffset() * 60_000).toISOString().slice(0, 16)
}

async function huntRequest<T>(path: string, method = 'GET', body?: object): Promise<T> {
  const response = await fetch(path, {
    method, headers: body ? { 'Content-Type': 'application/json' } : undefined,
    body: body ? JSON.stringify(body) : undefined, cache: 'no-store',
  })
  if (!response.ok) throw new Error((await response.text()).slice(0, 200) || 'Request failed (' + response.status + ')')
  return response.status === 204 ? undefined as T : response.json() as Promise<T>
}

function endpoint(address?: string, port?: number) {
  if (!address) return '—'
  if (!port) return address
  return address.includes(':') && !address.startsWith('[') ? `[${address}]:${port}` : `${address}:${port}`
}

function eventResult(event: ArchivedEvent) {
  if (event.outcome) return `${event.outcome}${event.status != null ? ` · ${event.status}` : ''}`
  return event.status != null ? `HTTP ${event.status}` : 'Observed'
}

function resultTone(event: ArchivedEvent) {
  const outcome = (event.outcome || '').toLowerCase()
  if ((event.status ?? 0) >= 500 || /blocked|denied|failed|rejected/.test(outcome)) return 'is-alert'
  if ((event.status ?? 0) >= 400) return 'is-warning'
  if (/allowed|success/.test(outcome) || event.status === 200) return 'is-success'
  return 'is-neutral'
}

function detailsFor(event: ArchivedEvent): EventDetail[] {
  const details: EventDetail[] = [
    { label: 'Event detail', value: event.detail, wide: true },
    { label: 'Observed source', value: endpoint(event.source, event.sourcePort), mono: true },
    { label: 'Destination', value: event.destinationIp ? endpoint(event.destinationIp, event.port) : event.target || '—', mono: Boolean(event.destinationIp) },
    { label: 'Account / actor', value: event.actor || '' },
    { label: 'Actor role', value: event.actorRole || '' },
    { label: 'Target', value: event.target && event.target !== event.destinationIp ? event.target : '' },
    { label: 'Result', value: eventResult(event) },
    { label: 'Reason', value: event.reason || '' },
    { label: 'Protocol / direction', value: [event.protocol, event.direction].filter(Boolean).join(' · ') },
    { label: 'Request duration', value: event.requestDurationMs != null ? `${event.requestDurationMs.toLocaleString()} ms` : '' },
    { label: 'User agent', value: event.userAgent || '', wide: true },
    { label: 'Sensor', value: event.sourceSensor || '' },
    { label: 'Sensor session', value: event.sensorSessionId || '', mono: true },
    { label: 'Host channel / event ID', value: event.hostChannel ? `${event.hostChannel}${event.hostEventId != null ? ` · ${event.hostEventId}` : ''}` : event.hostEventId != null ? String(event.hostEventId) : '' },
    { label: 'Host record ID', value: event.hostRecordId != null ? String(event.hostRecordId) : '' },
    { label: 'Session reference', value: event.sessionRef || '', mono: true },
    { label: 'Credential-pair reference', value: event.credentialPairRef || '', mono: true },
    { label: 'Sensor sequence', value: event.sensorSequence != null ? `${event.sensorSequence}${event.sensorSequenceGaps ? ` · ${event.sensorSequenceGaps} gaps` : ''}` : '' },
    { label: 'DNS query', value: [event.dnsQuery, event.dnsType].filter(Boolean).join(' · '), mono: true },
    { label: 'Bytes sent / received', value: event.bytesSent != null || event.bytesReceived != null ? `${(event.bytesSent ?? 0).toLocaleString()} / ${(event.bytesReceived ?? 0).toLocaleString()}` : '' },
    { label: 'Packets', value: event.packetCount != null ? event.packetCount.toLocaleString() : '' },
    { label: 'Transfer amount', value: event.amountMinor != null ? moneyFormat.format(event.amountMinor / 100) : '' },
    { label: 'Exported records', value: event.recordCount != null ? event.recordCount.toLocaleString() : '' },
  ]
  const signals = [
    event.cookieAnomaly && 'Cookie anomaly',
    event.roleChangeAttempt && 'Role-change attempt',
    event.sqlInjectionSignal && 'SQL injection pattern',
  ].filter(Boolean)
  if (signals.length) details.push({ label: 'Signals', value: signals.join(' · ') })
  return details.filter(detail => detail.value)
}

function matchedFields(event: ArchivedEvent, query: string): EventDetail[] {
  const needle = query.trim().toLowerCase()
  if (!needle) return []
  const fields: EventDetail[] = [
    { label: 'Event detail', value: event.detail },
    { label: 'Action', value: event.action || '' },
    { label: 'Actor', value: event.actor || '' },
    { label: 'Actor role', value: event.actorRole || '' },
    { label: 'Target', value: event.target || '' },
    { label: 'Outcome', value: event.outcome || '' },
    { label: 'Reason', value: event.reason || '' },
    { label: 'Source IP', value: event.source },
    { label: 'Destination IP', value: event.destinationIp || '' },
    { label: 'Protocol', value: event.protocol || '' },
    { label: 'Sensor', value: event.sourceSensor || '' },
    { label: 'User agent', value: event.userAgent || '' },
    { label: 'DNS query', value: event.dnsQuery || '' },
    { label: 'Host channel', value: event.hostChannel || '' },
    { label: 'Session reference', value: event.sessionRef || '' },
  ]
  return fields.filter(field => field.value.toLowerCase().includes(needle))
}

export default function ArchiveSearch() {
  const [query, setQuery] = useState('')
  const [kind, setKind] = useState('all')
  const [source, setSource] = useState('')
  const [destination, setDestination] = useState('')
  const [from, setFrom] = useState('')
  const [to, setTo] = useState('')
  const [events, setEvents] = useState<ArchivedEvent[]>([])
  const [hasMore, setHasMore] = useState(false)
  const [busy, setBusy] = useState(false)
  const [searched, setSearched] = useState(false)
  const [expandedEvent, setExpandedEvent] = useState('')
  const [appliedCriteria, setAppliedCriteria] = useState<SearchCriteria | null>(null)
  const [message, setMessage] = useState('')
  const [hunts, setHunts] = useState<Hunt[]>([])
  const [selectedHuntId, setSelectedHuntId] = useState('')
  const [huntTitle, setHuntTitle] = useState('')
  const [editingHuntBrief, setEditingHuntBrief] = useState(false)
  const [hypothesis, setHypothesis] = useState('')
  const [bookmarks, setBookmarks] = useState<HuntBookmark[]>([])
  const [bookmarkNote, setBookmarkNote] = useState('')
  const [expandedBookmark, setExpandedBookmark] = useState<number | null>(null)
  const [huntBusy, setHuntBusy] = useState(false)
  const [huntMessage, setHuntMessage] = useState('')
  const [assessment, setAssessment] = useState('unreviewed')
  const [conclusion, setConclusion] = useState('')
  const [filtersExpanded, setFiltersExpanded] = useState(false)
  const conclusionRef = useRef<HTMLTextAreaElement>(null)

  useLayoutEffect(() => {
    const field = conclusionRef.current
    if (!field) return
    field.style.height = 'auto'
    field.style.height = Math.min(field.scrollHeight, 420) + 'px'
  }, [conclusion])

  useEffect(() => {
    const bookmark = bookmarks.find(item => `${item.sessionId}:${item.sequence}` === expandedEvent)
    setBookmarkNote(bookmark?.note ?? '')
  }, [expandedEvent, bookmarks])

  useEffect(() => {
    let active = true
    void huntRequest<Hunt[]>('/api/hunts').then(items => { if (active) setHunts(items) })
      .catch(error => { if (active) setMessage(error.message) })
    return () => { active = false }
  }, [])

  const currentCriteria = { text: query.trim(), kind, source: source.trim(), destination: destination.trim(), from, to }
  const criteriaChanged = Boolean(appliedCriteria && criteriaKey(currentCriteria) !== criteriaKey(appliedCriteria))
  const selectedHunt = hunts.find(hunt => hunt.id === selectedHuntId)
  const selectedEvent = events.find(event => `${event.monitorSessionId}:${event.sequence}` === expandedEvent)
  const selectedEventMatches = selectedEvent ? matchedFields(selectedEvent, appliedCriteria?.text || '') : []
  const selectedEventFilterMatches = selectedEvent && appliedCriteria ? [
    appliedCriteria.kind !== 'all' && { label: 'Event type', value: kindLabel(selectedEvent.kind) },
    appliedCriteria.source && { label: 'Source IP', value: selectedEvent.source },
    appliedCriteria.destination && { label: 'Destination IP', value: selectedEvent.destinationIp || '' },
    appliedCriteria.from && { label: 'After', value: `${dateFormat.format(selectedEvent.atMs)} ${timeFormat.format(selectedEvent.atMs)}` },
    appliedCriteria.to && { label: 'Before', value: `${dateFormat.format(selectedEvent.atMs)} ${timeFormat.format(selectedEvent.atMs)}` },
  ].filter((field): field is EventDetail => Boolean(field)) : []
  const activeFilterCount = Number(kind !== 'all') + Number(Boolean(source.trim())) + Number(Boolean(destination.trim())) + Number(Boolean(from)) + Number(Boolean(to))
  const savedAssessmentLabel = assessment === 'supported' ? 'Evidence supports hypothesis' : assessment === 'not_supported' ? 'Evidence does not support' : assessment === 'inconclusive' ? 'Inconclusive' : 'Not assessed'

  async function selectHunt(id: string) {
    if (!id) { newHunt(); return }
    const hunt = hunts.find(item => item.id === id)
    if (!hunt) return
    setSelectedHuntId(id)
    setHuntTitle(hunt.title)
    setEditingHuntBrief(false)
    setHypothesis(hunt.hypothesis)
    setAssessment(hunt.assessment)
    setConclusion(hunt.conclusion)
    setQuery(hunt.filters.query)
    setKind(hunt.filters.kind)
    setSource(hunt.filters.source)
    setDestination(hunt.filters.destination)
    const restoredCriteria = {
      text: hunt.filters.query, kind: hunt.filters.kind, source: hunt.filters.source,
      destination: hunt.filters.destination, from: localDateTime(hunt.filters.fromMs),
      to: localDateTime(hunt.filters.toMs),
    }
    setFrom(restoredCriteria.from)
    setTo(restoredCriteria.to)
    setFiltersExpanded(Boolean(hunt.filters.kind !== 'all' || hunt.filters.source || hunt.filters.destination || hunt.filters.fromMs || hunt.filters.toMs))
    setExpandedEvent('')
    setBookmarkNote('')
    setHuntMessage('')
    void search(undefined, restoredCriteria)
    try { setBookmarks(await huntRequest<HuntBookmark[]>('/api/hunts/' + encodeURIComponent(id) + '/bookmarks')) }
    catch (error) { setMessage((error as Error).message) }
  }

  function newHunt() {
    clearFilters()
    setSelectedHuntId('')
    setHuntTitle('')
    setEditingHuntBrief(false)
    setHypothesis('')
    setAssessment('unreviewed')
    setConclusion('')
    setFiltersExpanded(false)
    setBookmarks([])
    setExpandedBookmark(null)
    setHuntMessage('')
  }

  async function saveHunt() {
    if (!huntTitle.trim() || !hypothesis.trim()) {
      setMessage('Add a hunt name and hypothesis before saving.')
      return
    }
    const filters: HuntFilters = {
      query: query.trim(), kind, source: source.trim(), destination: destination.trim(),
      fromMs: from ? new Date(from).getTime() : null, toMs: to ? new Date(to).getTime() : null,
    }
    if (filters.fromMs != null && filters.toMs != null && filters.fromMs > filters.toMs) {
      setMessage('The start time must be earlier than the end time.')
      return
    }
    try {
      setHuntBusy(true); setMessage(''); setHuntMessage('')
      const path = selectedHuntId ? '/api/hunts/' + encodeURIComponent(selectedHuntId) : '/api/hunts'
      const saved = await huntRequest<Hunt>(path, selectedHuntId ? 'PATCH' : 'POST', { title: huntTitle, hypothesis, filters })
      setHunts(items => [saved, ...items.filter(item => item.id !== saved.id)])
      setSelectedHuntId(saved.id)
      setEditingHuntBrief(false)
      setAssessment(saved.assessment)
      setConclusion(saved.conclusion)
      setHuntMessage(assessment !== 'unreviewed' && saved.assessment === 'unreviewed'
        ? 'Hunt updated. Its previous assessment was cleared because the hypothesis or filters changed.'
        : 'Hunt saved with its hypothesis, filters, and time range.')
    } catch (error) { setMessage((error as Error).message) }
    finally { setHuntBusy(false) }
  }

  async function deleteHunt() {
    if (!selectedHuntId || !window.confirm('Delete this hunt and its event bookmarks? Captured events will remain in the archive.')) return
    try {
      setHuntBusy(true)
      await huntRequest<void>('/api/hunts/' + encodeURIComponent(selectedHuntId), 'DELETE')
      setHunts(items => items.filter(item => item.id !== selectedHuntId))
      newHunt()
      setHuntMessage('Hunt deleted. Captured events remain in the archive.')
    } catch (error) { setMessage((error as Error).message) }
    finally { setHuntBusy(false) }
  }

  async function bookmarkEvent(event: ArchivedEvent) {
    if (!selectedHuntId) return
    try {
      setHuntBusy(true); setMessage('')
      const saved = await huntRequest<HuntBookmark>('/api/hunts/' + encodeURIComponent(selectedHuntId) + '/bookmarks', 'POST', {
        sequence: event.sequence, sessionId: event.monitorSessionId, note: bookmarkNote,
      })
      setBookmarks(items => [saved, ...items.filter(item => item.sequence !== saved.sequence)].sort((a, b) => b.sequence - a.sequence))
      setHuntMessage('Event bookmarked with its capture and sequence reference.')
    } catch (error) { setMessage((error as Error).message) }
    finally { setHuntBusy(false) }
  }

  async function removeBookmark(sequence: number) {
    try {
      setHuntBusy(true); setMessage('')
      await huntRequest<void>('/api/hunts/' + encodeURIComponent(selectedHuntId) + '/bookmarks/' + sequence, 'DELETE')
      setBookmarks(items => items.filter(item => item.sequence !== sequence))
      if (bookmarks.length === 1 && assessment === 'supported') {
        setAssessment('unreviewed')
        setHunts(items => items.map(item => item.id === selectedHuntId ? { ...item, assessment: 'unreviewed' } : item))
      }
      setHuntMessage('Bookmark removed.')
    } catch (error) { setMessage((error as Error).message) }
    finally { setHuntBusy(false) }
  }

  async function saveAssessment() {
    if (!selectedHuntId) return
    try {
      setHuntBusy(true); setMessage(''); setHuntMessage('')
      const saved = await huntRequest<Hunt>('/api/hunts/' + encodeURIComponent(selectedHuntId) + '/review', 'PATCH', { assessment, conclusion })
      setHunts(items => items.map(item => item.id === saved.id ? saved : item))
      setAssessment(saved.assessment)
      setConclusion(saved.conclusion)
      setHuntMessage('Assessment saved with this hunt.')
    } catch (error) { setMessage((error as Error).message) }
    finally { setHuntBusy(false) }
  }

  async function search(before?: number, override?: SearchCriteria) {
    const criteria = override ?? (before === undefined ? currentCriteria : appliedCriteria)
    if (!criteria) return
    const fromMs = criteria.from ? new Date(criteria.from).getTime() : undefined
    const toMs = criteria.to ? new Date(criteria.to).getTime() : undefined
    if (fromMs != null && toMs != null && fromMs > toMs) {
      setMessage('The start time must be earlier than the end time.')
      return
    }
    const params = new URLSearchParams({ allSessions: 'true', limit: '100' })
    if (criteria.text) params.set('query', criteria.text)
    if (criteria.kind !== 'all') params.set('kind', criteria.kind)
    if (criteria.source) params.set('source', criteria.source)
    if (criteria.destination) params.set('destination', criteria.destination)
    if (fromMs != null) params.set('fromMs', String(fromMs))
    if (toMs != null) params.set('toMs', String(toMs))
    if (before !== undefined) params.set('before', String(before))

    setBusy(true)
    setMessage('')
    if (before === undefined) {
      setEvents([])
      setHasMore(false)
      setExpandedEvent('')
      setAppliedCriteria(criteria)
      setSearched(false)
    }
    try {
      const response = await fetch('/api/events?' + params, { cache: 'no-store' })
      if (!response.ok) throw new Error((await response.text()).slice(0, 200) || `Archive returned ${response.status}`)
      const page = await response.json() as EventPage
      setEvents(current => before !== undefined ? [...current, ...page.events] : page.events)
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

  function clearFilters() {
    setQuery('')
    setKind('all')
    setSource('')
    setDestination('')
    setFrom('')
    setTo('')
    setEvents([])
    setHasMore(false)
    setExpandedEvent('')
    setAppliedCriteria(null)
    setSearched(false)
    setMessage('')
  }

  function cancelHuntEdit() {
    if (selectedHunt) {
      setHuntTitle(selectedHunt.title)
      setHypothesis(selectedHunt.hypothesis)
    }
    setEditingHuntBrief(false)
  }

  return <section className="archive-search" aria-label="Threat hunt workspace">
    <div className="archive-hunt-brief">
      <div className="archive-hunt-brief-heading">
        <div><span className="live-kicker">HUNT BRIEF</span><h2>{selectedHuntId && !editingHuntBrief ? huntTitle : selectedHuntId ? 'Edit hunt brief' : 'Start a new hunt'}</h2></div>
        {selectedHuntId && !editingHuntBrief && <span className={'archive-hunt-assessment-status is-' + assessment}>{savedAssessmentLabel}</span>}
      </div>
      <div className={'archive-hunt-bar' + (selectedHuntId && !editingHuntBrief ? ' is-saved' : '')}>
        <div className="archive-hunt-select"><label htmlFor="saved-hunt">Open saved hunt</label><select id="saved-hunt" value="" onChange={event => { if (event.target.value) void selectHunt(event.target.value) }}><option value="">Switch saved hunt…</option>{hunts.map(hunt => <option key={hunt.id} value={hunt.id}>{hunt.title}</option>)}</select></div>
        {(!selectedHuntId || editingHuntBrief) ? <>
          <label className="archive-hunt-name"><span>Hunt name</span><input autoFocus={editingHuntBrief} maxLength={100} value={huntTitle} onChange={event => setHuntTitle(event.target.value)} placeholder="e.g. Unusual account access" /></label>
          <label className="archive-hunt-hypothesis"><span>Working hypothesis</span><textarea maxLength={500} value={hypothesis} onChange={event => setHypothesis(event.target.value)} placeholder="What activity are you investigating?" /></label>
          <div className="archive-hunt-actions"><button type="button" onClick={() => void saveHunt()} disabled={huntBusy}>{huntBusy ? 'Saving…' : selectedHuntId ? 'Save changes' : 'Save hunt'}</button>{selectedHuntId && <button type="button" onClick={cancelHuntEdit} disabled={huntBusy}>Cancel</button>}{selectedHuntId && <button className="is-danger" type="button" onClick={() => void deleteHunt()} disabled={huntBusy}>Delete</button>}</div>
        </> : <>
          <div className="archive-hunt-statement"><span>WORKING HYPOTHESIS</span><p>{hypothesis}</p></div>
          <div className="archive-hunt-actions"><button type="button" onClick={() => setEditingHuntBrief(true)}>Edit brief</button><button type="button" onClick={newHunt}>New hunt</button></div>
        </>}
        {huntMessage && <p role="status">{huntMessage}</p>}
      </div>
    </div>

    <div className="archive-hunt-workspace">
      <section className="archive-hunt-query-pane" aria-labelledby="archive-query-title">
        <div className="archive-hunt-pane-heading"><div><span className="live-kicker">01 / EXPLORE</span><h2 id="archive-query-title">Event evidence</h2></div><span>All capture sessions</span></div>

    <form className="archive-search-form" onSubmit={submit}>
      <div className="archive-search-primary">
        <label className="archive-search-query"><span>Search evidence</span><div className="archive-search-input-wrap"><svg aria-hidden="true" viewBox="0 0 20 20"><circle cx="8.5" cy="8.5" r="5.5"/><path d="m13 13 4 4"/></svg><input maxLength={200} value={query} onChange={event => setQuery(event.target.value)} placeholder="Search event names, accounts, IPs, paths, or domains" /></div></label>
        <div className="archive-search-actions"><button className="archive-search-filter-toggle" type="button" aria-expanded={filtersExpanded} onClick={() => setFiltersExpanded(!filtersExpanded)}>Filters{activeFilterCount > 0 && <span>{activeFilterCount}</span>}</button><button className="archive-search-submit" type="submit" disabled={busy}>{busy && <span className="archive-search-spinner" aria-hidden="true" />}{busy ? 'Searching…' : 'Search evidence'}</button>{(query || activeFilterCount > 0) && <button className="archive-search-reset" type="button" onClick={clearFilters} disabled={busy}>Clear</button>}</div>
      </div>
      {filtersExpanded && <div className="archive-search-filters">
        <label><span>Event type</span><select value={kind} onChange={event => setKind(event.target.value)}><option value="all">All event types</option><option value="http">HTTP</option><option value="connection">TCP probes</option><option value="network">Network flows</option><option value="dns">DNS</option><option value="icmp">ICMP</option><option value="host">Host events</option></select></label>
        <label><span>Source IP</span><input maxLength={64} value={source} onChange={event => setSource(event.target.value)} placeholder="Any source" /></label>
        <label><span>Destination IP</span><input maxLength={64} value={destination} onChange={event => setDestination(event.target.value)} placeholder="Any destination" /></label>
        <label><span>From</span><input type="datetime-local" value={from} onChange={event => setFrom(event.target.value)} /></label>
        <label><span>To</span><input type="datetime-local" value={to} onChange={event => setTo(event.target.value)} /></label>
      </div>}
    </form>

    {message && <p className="archive-search-message" role="alert">{message}</p>}

    <div className="archive-search-results-heading">
      <div><strong>Search results</strong><span>{searched ? `${events.length.toLocaleString()} events loaded · newest first` : 'Run a search to browse the newest events'}</span></div>
      <span className="archive-search-results-status" aria-live="polite">{busy ? <><span className="archive-search-spinner" aria-hidden="true" />{events.length ? 'Loading older events…' : 'Searching archive…'}</> : criteriaChanged ? 'Filters changed · run search to refresh results' : searched ? hasMore ? 'More matches available' : 'End of matching events' : ''}</span>
    </div>

    <div className={'archive-search-results-layout' + (selectedEvent ? ' has-selection' : '')}>
    <div className="archive-search-table" role="table" aria-label="Archived event results" aria-busy={busy}>
      <div className="archive-search-column-head" role="row">
        {selectedEvent ? <><span role="columnheader">Time</span><span role="columnheader">Signal / path</span><span role="columnheader">Outcome</span></> : <><span role="columnheader">Time</span><span role="columnheader">Signal</span><span role="columnheader">Network path</span><span role="columnheader">Outcome</span></>}
      </div>
      <div className="archive-search-results" role="rowgroup">
        {events.map(event => {
          const key = `${event.monitorSessionId}:${event.sequence}`
          const selected = expandedEvent === key
          const activity = event.action ? activityLabel(event) : ''
          const label = activity ? activity === event.action ? humanize(activity) : activity : humanize(event.kind)
          const target = event.destinationIp ? endpoint(event.destinationIp, event.port) : event.target || '—'
          const context = event.actor || (event.target && event.target !== event.destinationIp ? event.target : '') || event.sourceSensor || '—'
          const contextType = event.actorRole || event.protocol || event.sourceSensor || ''
          const result = eventResult(event)
          return <article className={'archive-search-event' + (selected ? ' is-selected' : '')} key={key}>
            <button className="archive-search-row" type="button" role="row" aria-pressed={selected} aria-label={`${selected ? 'Hide' : 'Show'} details for ${label} from ${event.source}`} onClick={() => setExpandedEvent(selected ? '' : key)}>
              <span className="archive-search-time" role="cell"><time dateTime={new Date(event.atMs).toISOString()}><span>{dateFormat.format(event.atMs)}</span><strong>{timeFormat.format(event.atMs)}</strong></time></span>
                <span className="archive-search-signal" role="cell"><span className={'archive-search-kind is-' + event.kind}>{activityType(event)}</span><span className="archive-search-signal-copy"><strong>{label}</strong><small>{event.detail}</small>{context !== '—' && <small className="archive-search-event-context">{context}{contextType && contextType !== context ? ' · ' + contextType : ''}</small>}<small className="archive-search-compact-path" title={`${endpoint(event.source, event.sourcePort)} → ${target}`}>{endpoint(event.source, event.sourcePort)} → {target}</small></span></span>
              <span className="archive-search-path" role="cell"><span title={endpoint(event.source, event.sourcePort)}>{endpoint(event.source, event.sourcePort)}</span><span className="archive-search-path-arrow" aria-hidden="true">→</span><span title={target}>{target}</span></span>
              <span className="archive-search-result" role="cell"><span className={'archive-search-result-value ' + resultTone(event)} title={result}>{result}</span><svg className={selected ? 'is-open' : ''} aria-hidden="true" viewBox="0 0 20 20"><path d="m6 8 4 4 4-4"/></svg></span>
            </button>
          </article>
        })}
        {!events.length && busy && <div className="archive-search-state" role="status"><span className="archive-search-spinner" /><div><strong>Searching archived evidence</strong><span>Applying your filters across all capture sessions.</span></div></div>}
        {!events.length && !busy && message && <div className="archive-search-state is-error"><strong>Search could not be completed</strong><span>Check the message above, then try again.</span></div>}
        {!events.length && !busy && !message && searched && <div className="archive-search-state"><strong>No matching events</strong><span>Try a broader time range, remove a filter, or search for a shorter term.</span></div>}
        {!events.length && !busy && !message && !searched && <div className="archive-search-state"><strong>Search the event archive</strong><span>Choose filters or leave them empty to browse the newest archived events.</span></div>}
      </div>
    </div>

    {selectedEvent && <section className="archive-search-inspector" id="archive-event-inspector" role="region" aria-label="Selected event details">
      <div className="archive-search-inspector-heading"><div><span className="live-kicker">SELECTED EVENT</span><h3>{selectedEvent.action ? activityLabel(selectedEvent) === selectedEvent.action ? humanize(selectedEvent.action) : activityLabel(selectedEvent) : humanize(selectedEvent.kind)}</h3></div><button type="button" onClick={() => setExpandedEvent('')}>Close details</button></div>
      <div className="archive-search-detail">
        <div className="archive-search-match-reason"><strong>Why this event appeared</strong>{selectedEventMatches.length || selectedEventFilterMatches.length ? <ul>{[...selectedEventMatches, ...selectedEventFilterMatches].map(field => <li key={field.label}><span>{field.label}</span><span>{field.value}</span></li>)}</ul> : <span>Newest archived event; no filters were selected.</span>}<small>These matches identify relevant records; they do not determine intent.</small></div>
        <dl>{detailsFor(selectedEvent).map(detail => <div className={detail.wide ? 'is-wide' : ''} key={detail.label}><dt>{detail.label}</dt><dd className={detail.mono ? 'is-mono' : ''}>{detail.value}</dd></div>)}</dl>
        <p>Capture <code>{selectedEvent.monitorSessionId}</code><span>Sequence <strong>{selectedEvent.sequence.toLocaleString()}</strong></span></p>
        <div className="archive-hunt-bookmark-form"><label><span>Analyst note</span><textarea maxLength={1000} value={bookmarkNote} onChange={change => setBookmarkNote(change.target.value)} placeholder="Why does this event matter to the hypothesis?" /></label><button type="button" disabled={!selectedHuntId || huntBusy} onClick={() => void bookmarkEvent(selectedEvent)}>{bookmarks.some(item => item.sequence === selectedEvent.sequence) ? 'Update bookmark' : 'Bookmark event'}</button>{!selectedHuntId && <span>Save the hunt first to bookmark evidence.</span>}</div>
      </div>
    </section>}
    </div>

    {hasMore && <div className="archive-search-footer"><span>{criteriaChanged ? 'Run the updated search before loading more.' : `${events.length.toLocaleString()} events loaded so far`}</span><button className="archive-search-more" type="button" disabled={busy || criteriaChanged} onClick={() => void search(events.at(-1)?.sequence)}>{busy ? 'Loading…' : 'Load older events'}</button></div>}
      </section>

      <aside className="archive-hunt-sidebar" aria-label="Hunt evidence and assessment">
        <section className="archive-hunt-bookmarks" aria-label="Bookmarked evidence">
          <div className="archive-hunt-side-heading"><div><span className="live-kicker">02 / PRESERVE</span><h3>Bookmarked evidence</h3></div><span>{bookmarks.length} {bookmarks.length === 1 ? 'event' : 'events'}</span></div>
          {selectedHuntId && bookmarks.length ? <ul>{bookmarks.map(item => {
            const expanded = expandedBookmark === item.sequence
            return <li className={expanded ? 'is-expanded' : ''} key={item.sequence}>
              <div className="archive-hunt-bookmark-copy">
                <strong>{activityLabel(item.event)}</strong>
                <span>{item.event.source} → {item.event.destinationIp || item.event.target || '—'} · {dateFormat.format(item.event.atMs)} {timeFormat.format(item.event.atMs)}</span>
                <small>Capture {shortId(item.sessionId)} · #{item.sequence.toLocaleString()}</small>
                {expanded && <>{item.note && <p>{item.note}</p>}<dl className="archive-hunt-bookmark-detail">{detailsFor(item.event).map(detail => <div key={detail.label}><dt>{detail.label}</dt><dd>{detail.value}</dd></div>)}</dl></>}
              </div>
              <div className="archive-hunt-bookmark-actions"><button type="button" aria-expanded={expanded} onClick={() => setExpandedBookmark(expanded ? null : item.sequence)}>{expanded ? 'Hide details' : 'Inspect evidence'}</button><button type="button" onClick={() => void removeBookmark(item.sequence)} disabled={huntBusy}>Remove</button></div>
            </li>
          })}</ul> : <p>{selectedHuntId ? 'Open a result and bookmark an event that tests your hypothesis.' : 'Save a hunt, then bookmark events that help answer its hypothesis.'}</p>}
        </section>

        {selectedHuntId ? <section className="archive-hunt-assessment" aria-label="Hunt assessment">
          <div className="archive-hunt-assessment-heading"><span className="live-kicker">03 / CONCLUDE</span><h3>Assessment</h3><p>State what the evidence supports and what remains uncertain.</p></div>
          <div className="archive-hunt-assessment-fields">
            <label><span>Outcome</span><select value={assessment} onChange={event => setAssessment(event.target.value)} disabled={huntBusy}><option value="unreviewed">Not assessed</option><option value="supported">Supports hypothesis</option><option value="not_supported">Does not support</option><option value="inconclusive">Inconclusive</option></select></label>
            <label className="archive-hunt-conclusion"><span>Reasoning</span><small>Summarize the key evidence and any limits in what it proves.</small><textarea ref={conclusionRef} maxLength={4000} value={conclusion} onChange={event => setConclusion(event.target.value)} disabled={huntBusy} placeholder="Explain what the evidence shows and what remains uncertain." /></label>
          </div>
          <button className="archive-hunt-assessment-save" type="button" onClick={() => void saveAssessment()} disabled={huntBusy}>{huntBusy ? 'Saving…' : 'Save assessment'}</button>
        </section> : <section className="archive-hunt-assessment is-empty" aria-label="Hunt assessment">
          <div className="archive-hunt-assessment-heading"><span className="live-kicker">03 / CONCLUDE</span><h3>Assessment</h3></div>
          <p>Save a hunt and preserve evidence to record a conclusion.</p>
        </section>}
      </aside>
    </div>
  </section>
}
