import { Fragment, useEffect, useRef, useState } from 'react'
import { activityBuckets, activityLabel, activityType, isRawNetworkFlow } from './liveActivity.ts'
import ArchiveSearch from './ArchiveSearch.tsx'
import DetectionCoverage from './DetectionCoverage.tsx'
import EndpointExposure from './EndpointExposure.tsx'
import FindingTriage from './FindingTriage.tsx'
import Investigations from './Investigations.tsx'
import Reports from './Reports.tsx'
import './LiveLab.css'

type LiveEvent = {
  atMs: number
  source: string
  kind: 'connection' | 'http' | 'icmp' | 'host' | 'network' | 'dns'
  detail: string
  port: number
  status: number | null
  action?: string
  actor?: string
  target?: string
  outcome?: string
  reason?: string
  userAgent?: string
  sourceSensor?: string
  sequence?: number
  monitorSessionId?: string
  receivedAtMs?: number
  serverTimeMs?: number
  sessionRef?: string
  actorRole?: string
  sensorSessionId?: string
  sensorSequence?: number
  hostEventId?: number
  hostRecordId?: number
  hostChannel?: string
  endpointId?: string
  amountMinor?: number
  recordCount?: number
  credentialPairRef?: string
  requestDurationMs?: number
  destinationIp?: string
  sourcePort?: number
  protocol?: string
  direction?: string
  dnsQuery?: string
  dnsType?: string
  bytesSent?: number
  bytesReceived?: number
  packetCount?: number
  sqlInjectionSignal?: boolean
  cookieAnomaly?: boolean
  roleChangeAttempt?: boolean
  eventsOutsideRetention?: number
  sensorSequenceGaps?: number
}

type Finding = {
  id: string
  title: string
  severity: 'High' | 'Medium' | 'Info'
  source: string
  evidence: string
  firstMs: number
  lastMs: number
  count: number
  eventIds: number[]
  technique?: string
  techniqueName?: string
  triageStatus?: string
  assignee?: string
  analystNote?: string
  triageUpdatedMs?: number
}

type Snapshot = {
  events: LiveEvent[]
  findings: Finding[]
  totalEvents: number
  targetUrl: string
  sessionId?: string
  startedMs?: number
  serverTimeMs?: number
  firstSequence?: number | null
  lastSequence?: number | null
  eventsOutsideRetention?: number
  persistenceEnabled?: boolean
  sensorSequenceGaps?: number
  archivedEvents?: number
  archivedFindingUpdates?: number
  archiveFirstSequence?: number | null
  archiveErrors?: number
  analysisWindowEvents?: number
  networkEventsOmitted?: number
  eventSequences?: number[]
  monitorStartedMs?: number
  captureDegraded?: boolean
  sensorHeartbeats?: { sensor: string; receivedMs: number; pendingBatches?: number; oldestQueuedMs?: number; readErrors?: number }[]
  archiveBytes?: number
}

type EventPage = { events: LiveEvent[]; hasMore: boolean }
type EvtxExport = {
  before: number
  remaining: number
  total: number
  part: number
  sessionId: string
  startedAt: string
}
type ExportCapture = { eventCount: number; lastSequence: number | null }

const MAX_EVTX_PART_BYTES = 24 * 1024 * 1024
const EVTX_PART_EVENTS = 4_000
const OPENED_FINDINGS_KEY = 'authlens.openedFindings'

type Detail = { type: 'event'; value: LiveEvent } | { type: 'finding'; value: Finding }

const timeFormat = new Intl.DateTimeFormat('en', { hour: '2-digit', minute: '2-digit', second: '2-digit' })
const shortTimeFormat = new Intl.DateTimeFormat('en', { hour: '2-digit', minute: '2-digit' })
const formatTime = (value: number) => timeFormat.format(value)
const formatMoney = (minor: number) => new Intl.NumberFormat('en-PH', { style: 'currency', currency: 'PHP' }).format(minor / 100)
const triageLabel = (status = 'new') => status === 'false_positive' ? 'False positive' : status.charAt(0).toUpperCase() + status.slice(1)
const resultLabel = (event: LiveEvent) => event.action === 'login_page_view'
  ? 'Page loaded' + (event.status ? ' · ' + event.status : '')
  : event.outcome ? event.outcome + (event.status ? ' · ' + event.status : '') : event.status ?? 'Accepted'
const searchFields: Record<string, (event: LiveEvent) => string> = {
  source: event => event.source, actor: event => event.actor ?? '', action: event => event.action ?? '',
  target: event => event.target ?? '', status: event => String(event.status ?? ''),
  outcome: event => event.outcome ?? '', reason: event => event.reason ?? '',
  sensor: event => event.sourceSensor ?? '',
  protocol: event => event.protocol ?? (event.kind === 'connection' ? 'tcp' : event.kind),
  destination: event => event.destinationIp ?? '',
}
function matchesQuery(event: LiveEvent, query: string) {
  return query.split(/\s+/).every(term => {
    const colon = term.indexOf(':')
    if (colon > 0 && searchFields[term.slice(0, colon)]) {
      return searchFields[term.slice(0, colon)](event).toLowerCase().includes(term.slice(colon + 1))
    }
    return [event.source, event.destinationIp, event.detail, event.port, event.status, event.action, event.actor, event.target, event.outcome, event.reason, event.userAgent, event.sourceSensor, event.protocol, event.dnsQuery, event.dnsType].join(' ').toLowerCase().includes(term)
  })
}

type StreamEvent = { event: LiveEvent; sequence: number }
type StreamEntry =
  | { type: 'event'; event: LiveEvent; sequence: number }
  | { type: 'flow'; key: string; events: StreamEvent[] }

function buildStreamEntries(events: StreamEvent[], showRawFlows: boolean): StreamEntry[] {
  const rows: StreamEntry[] = []
  const groups = new Map<string, Extract<StreamEntry, { type: 'flow' }>>()
  for (const item of events) {
    const { event } = item
    if (showRawFlows || !isRawNetworkFlow(event)) {
      rows.push({ type: 'event', ...item })
      continue
    }
    const key = [
      event.source,
      event.destinationIp ?? event.target ?? '',
      event.protocol ?? '',
      event.direction ?? '',
      event.sourceSensor ?? '',
      Math.floor(event.atMs / 5000),
    ].join('|')
    let group = groups.get(key)
    if (!group) {
      group = { type: 'flow', key, events: [] }
      groups.set(key, group)
      rows.push(group)
    }
    group.events.push(item)
  }
  return rows.flatMap(row => row.type === 'flow' && row.events.length === 1
    ? [{ type: 'event' as const, ...row.events[0] }]
    : [row])
}

function Icon({ name, size = 18 }: { name: 'download' | 'external' | 'search' | 'pause' | 'play' | 'close' | 'overview' | 'findings' | 'events' | 'rules' | 'assets' | 'reports' | 'captures' | 'exposure'; size?: number }) {
  const common = { width: size, height: size, viewBox: '0 0 24 24', fill: 'none', stroke: 'currentColor', strokeWidth: 1.8, strokeLinecap: 'round' as const, strokeLinejoin: 'round' as const, 'aria-hidden': true as const }
  const paths = {
    download: <><path d="M12 4v11m0 0 4-4m-4 4-4-4" /><path d="M5 17v3h14v-3" /></>,
    external: <><path d="M14 4h6v6m-1-5-8 8" /><path d="M18 13v6a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h6" /></>,
    search: <><circle cx="10.8" cy="10.8" r="6.8" /><path d="m16 16 4.5 4.5" /></>,
    pause: <path d="M8 5v14M16 5v14" />,
    play: <path d="m8 5 11 7-11 7V5Z" />,
    close: <path d="m6 6 12 12M18 6 6 18" />,
    overview: <><rect x="4" y="4" width="6" height="6" rx="1" /><rect x="14" y="4" width="6" height="6" rx="1" /><rect x="4" y="14" width="6" height="6" rx="1" /><rect x="14" y="14" width="6" height="6" rx="1" /></>,
    findings: <><path d="M12 3 21 19H3L12 3Z" /><path d="M12 9v4m0 3h.01" /></>,
    events: <path d="M3 12h4l2-5 4 10 3-7 2 2h3" />,
    rules: <><path d="M4 7h10m4 0h2M4 17h2m4 0h10M14 4v6M6 14v6" /></>,
    assets: <><circle cx="12" cy="6" r="3" /><circle cx="6" cy="18" r="3" /><circle cx="18" cy="18" r="3" /><path d="m10 8-3 7m7-7 3 7M9 18h6" /></>,
    exposure: <><path d="M12 3 20 6v5c0 5-3.4 8.4-8 10-4.6-1.6-8-5-8-10V6l8-3Z" /><path d="M9 12h6m-3-3v6" /></>,
    reports: <><path d="M6 3h9l4 4v14H6V3Z" /><path d="M15 3v5h4M9 13h7M9 17h7" /></>,
    captures: <><rect x="3" y="5" width="18" height="15" rx="2" /><path d="M3 9h18M8 5V3h8v2" /></>,
  }
  return <svg {...common}>{paths[name]}</svg>
}

function ActivityChart({ events, findings, now, minutes }: { events: LiveEvent[]; findings: Finding[]; now: number; minutes: number }) {
  const buckets = activityBuckets(events, findings, now, minutes)
  const max = Math.max(1, ...buckets.map(bucket => bucket.http + bucket.tcp + bucket.icmp + bucket.host + bucket.network + bucket.dns))
  const total = buckets.reduce((sum, bucket) => sum + bucket.http + bucket.tcp + bucket.icmp + bucket.host + bucket.network + bucket.dns, 0)
  const baseline = 140
  const chartHeight = 104
  const firstX = 46
  const step = minutes === 8 ? 43 : 55
  const chartWidth = minutes === 8 ? 400 : 900
  const chartEnd = firstX + (minutes - 1) * step + 34

  return <div className="live-chart-wrap">
    <div className="live-chart-summary"><strong>{total.toLocaleString()}</strong><span>{total === 1 ? 'event' : 'events'} in view · latest 1,500 retained</span></div>
    <svg className="live-chart" viewBox={'0 0 ' + chartWidth + ' 184'} role="img" aria-label={'Traffic in the last ' + minutes + ' minutes: ' + total + ' retained events. Mint bars show HTTP, blue bars show TCP, violet bars show ICMP, coral bars show Host events, amber bars show network flows, cyan bars show DNS, and yellow markers show findings.'}>
      <line x1="38" x2={chartEnd} y1="36" y2="36" className="live-chart-grid" />
      <line x1="38" x2={chartEnd} y1="88" y2="88" className="live-chart-grid" />
      <line x1="38" x2={chartEnd} y1={baseline} y2={baseline} className="live-chart-axis" />
      <text x="28" y="40" textAnchor="end" className="live-chart-label">{max}</text>
      <text x="28" y="144" textAnchor="end" className="live-chart-label">0</text>
      {buckets.map((bucket, index) => {
        const x = firstX + index * step
        const httpHeight = bucket.http / max * chartHeight
        const tcpHeight = bucket.tcp / max * chartHeight
        const icmpHeight = bucket.icmp / max * chartHeight
        const hostHeight = bucket.host / max * chartHeight
        const networkHeight = bucket.network / max * chartHeight
        const dnsHeight = bucket.dns / max * chartHeight
        return <g key={bucket.atMs}>
          <title>{shortTimeFormat.format(bucket.atMs) + ' · ' + bucket.http + ' HTTP · ' + bucket.tcp + ' TCP · ' + bucket.icmp + ' ICMP · ' + bucket.host + ' Host events · ' + bucket.network + ' network · ' + bucket.dns + ' DNS · ' + bucket.findings + ' findings'}</title>
          <rect x={x} y={baseline - httpHeight} width="23" height={httpHeight} rx="2" className="live-chart-http" />
          <rect x={x} y={baseline - httpHeight - tcpHeight} width="23" height={tcpHeight} rx="2" className="live-chart-tcp" />
          <rect x={x} y={baseline - httpHeight - tcpHeight - icmpHeight} width="23" height={icmpHeight} rx="2" className="live-chart-icmp" />
          <rect x={x} y={baseline - httpHeight - tcpHeight - icmpHeight - networkHeight - dnsHeight - hostHeight} width="23" height={hostHeight} rx="2" className="live-chart-host" />
          <rect x={x} y={baseline - httpHeight - tcpHeight - icmpHeight - networkHeight} width="23" height={networkHeight} rx="2" className="live-chart-network" />
          <rect x={x} y={baseline - httpHeight - tcpHeight - icmpHeight - networkHeight - dnsHeight} width="23" height={dnsHeight} rx="2" className="live-chart-dns" />
          {bucket.findings > 0 && <circle cx={x + 11.5} cy={Math.max(19, baseline - httpHeight - tcpHeight - icmpHeight - networkHeight - dnsHeight - hostHeight - 9)} r="4.5" className="live-chart-finding" />}
        </g>
      })}
      {[0, Math.floor((minutes - 1) / 2), minutes - 1].map(index => <text key={index} x={firstX + index * step + 11.5} y="169" textAnchor="middle" className="live-chart-label">{shortTimeFormat.format(buckets[index].atMs)}</text>)}
    </svg>
    <div className="live-chart-legend"><span><i className="is-http" />HTTP</span><span><i className="is-tcp" />TCP</span><span><i className="is-icmp" />ICMP</span><span><i className="is-network" />Network</span><span><i className="is-dns" />DNS</span><span><i className="is-host" />Host events</span><span><i className="is-finding" />Finding</span></div>
  </div>
}

export default function LiveLab() {
  const [data, setData] = useState<Snapshot | null>(null)
  const [connected, setConnected] = useState(false)
  const [updatedAt, setUpdatedAt] = useState<number | null>(null)
  const [frozen, setFrozen] = useState<{ snapshot: Snapshot; atMs: number } | null>(null)
  const [query, setQuery] = useState('')
  const [kindFilter, setKindFilter] = useState('all')
  const [resultFilter, setResultFilter] = useState('all')
  const [showRawFlows, setShowRawFlows] = useState(false)
  const [expandedFlowGroup, setExpandedFlowGroup] = useState<string | null>(null)
  const [findingQuery, setFindingQuery] = useState('')
  const [findingSeverity, setFindingSeverity] = useState('all')
  const [findingStatus, setFindingStatus] = useState('all')
  const [openedFindings, setOpenedFindings] = useState(() => {
    try {
      const saved: unknown = JSON.parse(localStorage.getItem(OPENED_FINDINGS_KEY) ?? '[]')
      if (Array.isArray(saved)) return new Set(saved.filter((key): key is string => typeof key === 'string'))
    } catch { /* Storage may be unavailable. */ }
    return new Set<string>()
  })
  const [focusedFindingId, setFocusedFindingId] = useState<string | null>(null)
  const [focusedEvents, setFocusedEvents] = useState<LiveEvent[] | null>(null)
  const [evidenceStatus, setEvidenceStatus] = useState('')
  const [detail, setDetail] = useState<Detail | null>(null)
  const [detailCopyStatus, setDetailCopyStatus] = useState('')
  const [activityPulse, setActivityPulse] = useState(0)
  const [findingPulse, setFindingPulse] = useState(0)
  const [recentBatch, setRecentBatch] = useState<{ first: number; last: number; count: number } | null>(null)
  const [recentFindings, setRecentFindings] = useState<Record<string, 'New' | 'Updated'>>({})
  const [motionEnabled, setMotionEnabled] = useState(() => !window.matchMedia('(prefers-reduced-motion: reduce)').matches)
  const [exporting, setExporting] = useState(false)
  const [evtxExport, setEvtxExport] = useState<EvtxExport | null>(null)
  const [exportStatus, setExportStatus] = useState('')
  const [exportError, setExportError] = useState(false)
  const [captureNotice, setCaptureNotice] = useState('')
  const [activeView, setActiveView] = useState<'overview' | 'operations' | 'hunts' | 'exposure' | 'coverage' | 'reports' | 'captures'>('overview')
  const [newEventCount, setNewEventCount] = useState(0)
  const focusedFindingRef = useRef<string | null>(null)
  const previous = useRef<{ total: number; sessionId?: string; findings: Map<string, string> } | null>(null)
  const closeButton = useRef<HTMLButtonElement>(null)
  const detailPanel = useRef<HTMLElement>(null)
  const workspace = useRef<HTMLDivElement>(null)
  const activeViewRef = useRef(activeView)
  const frozenRef = useRef(frozen)
  frozenRef.current = frozen

  const openDetail = (next: Detail) => {
    if (next.type === 'finding') markFindingOpened(next.value)
    setDetailCopyStatus('')
    setDetail(next)
  }
  const copyEventRecord = async (event: LiveEvent) => {
    try {
      await navigator.clipboard.writeText(JSON.stringify(event, null, 2))
      setDetailCopyStatus('Copied event JSON')
    } catch {
      setDetailCopyStatus('Clipboard unavailable')
    }
  }

  useEffect(() => {
    const previousTitle = document.title
    document.title = 'AuthLens — Live Monitor'
    return () => { document.title = previousTitle }
  }, [])

  useEffect(() => {
    try { localStorage.setItem(OPENED_FINDINGS_KEY, JSON.stringify([...openedFindings])) }
    catch { /* The indicator still works while the page is open. */ }
  }, [openedFindings])

  useEffect(() => {
    let active = true
    let batchTimer: number | undefined
    let findingTimer: number | undefined
    let cursor: Snapshot | null = null
    let refreshing = false
    const abort = new AbortController()
    const refresh = async () => {
      if (refreshing) return
      refreshing = true
      try {
        const params = new URLSearchParams()
        if (cursor?.sessionId && cursor.lastSequence != null && cursor.monitorStartedMs != null) {
          params.set('sessionId', cursor.sessionId)
          params.set('after', String(cursor.lastSequence))
          params.set('monitorStartedMs', String(cursor.monitorStartedMs))
        }
        let response = await fetch('/api/live?' + params, { cache: 'no-store', signal: abort.signal })
        if (!response.ok) throw new Error('Monitor returned ' + response.status)
        let next = await response.json() as Snapshot
        if (next.eventSequences) {
          const retained = new Map(cursor?.events.map(event => [event.sequence, event]))
          for (const event of next.events) retained.set(event.sequence, event)
          const events = next.eventSequences.map(sequence => retained.get(sequence))
          if (events.every(event => event !== undefined)) {
            next = { ...next, events }
          } else {
            response = await fetch('/api/live', { cache: 'no-store', signal: abort.signal })
            if (!response.ok) throw new Error('Monitor returned ' + response.status)
            next = await response.json() as Snapshot
          }
        }
        if (!active) return
        const priorSequence = cursor?.lastSequence
        cursor = next
        const prior = previous.current
        if (next.sessionId) {
          let storedSessionId: string | null = null
          try { storedSessionId = window.sessionStorage.getItem('authlens.captureSession') } catch { /* Storage may be disabled. */ }
          const previousSessionId = prior?.sessionId || storedSessionId
          if (previousSessionId && previousSessionId !== next.sessionId) {
            setCaptureNotice('The active capture changed. The previous capture and its events remain available in Investigations.')
          }
          try { window.sessionStorage.setItem('authlens.captureSession', next.sessionId) } catch { /* Storage may be disabled. */ }
        }
        const sameCapture = Boolean(prior && prior.sessionId === next.sessionId)
        if (sameCapture && prior && next.totalEvents > prior.total) {
          const addedEvents = next.totalEvents - prior.total
          setActivityPulse(value => value + 1)
          if (priorSequence != null && next.lastSequence != null) {
            setRecentBatch({ first: priorSequence + 1, last: next.lastSequence, count: addedEvents })
          }
          if (activeViewRef.current !== 'operations' || frozenRef.current || focusedFindingRef.current) setNewEventCount(count => count + addedEvents)
          window.clearTimeout(batchTimer)
          batchTimer = window.setTimeout(() => setRecentBatch(null), 5000)
        }
        if (prior && sameCapture) {
          const changed: Record<string, 'New' | 'Updated'> = {}
          for (const finding of next.findings) {
            const signature = finding.lastMs + ':' + finding.count
            const before = prior.findings.get(finding.id)
            if (before !== signature) changed[finding.id] = before === undefined ? 'New' : 'Updated'
          }
          if (Object.keys(changed).length) {
            setFindingPulse(value => value + 1)
            setRecentFindings(changed)
            window.clearTimeout(findingTimer)
            findingTimer = window.setTimeout(() => setRecentFindings({}), 5000)
          }
        }
        if (prior && (next.totalEvents < prior.total || Boolean(prior.sessionId && next.sessionId && prior.sessionId !== next.sessionId))) {
          if (next.totalEvents < prior.total && !(prior.sessionId && next.sessionId && prior.sessionId !== next.sessionId)) {
            setCaptureNotice('The event counter reset. This usually means the monitor started a new in-memory capture; it is not a tampering finding.')
          }
          setFrozen(null)
          setNewEventCount(0)
          setRecentBatch(null)
          setRecentFindings({})
          focusedFindingRef.current = null
          setFocusedFindingId(null)
          setFocusedEvents(null)
          setEvidenceStatus('')
        }
        previous.current = { total: next.totalEvents, sessionId: next.sessionId, findings: new Map(next.findings.map(finding => [finding.id, finding.lastMs + ':' + finding.count])) }
        setData(next)
        setConnected(true)
        setUpdatedAt(Date.now())
      } catch {
        if (active) setConnected(false)
      } finally {
        refreshing = false
      }
    }
    void refresh()
    const timer = window.setInterval(() => void refresh(), 1500)
    return () => { active = false; abort.abort(); window.clearInterval(timer); window.clearTimeout(batchTimer); window.clearTimeout(findingTimer) }
  }, [])

  useEffect(() => {
    if (!detail) return
    const priorFocus = document.activeElement as HTMLElement | null
    const priorOverflow = document.body.style.overflow
    document.body.style.overflow = 'hidden'
    closeButton.current?.focus()
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') setDetail(null)
      if (event.key === 'Tab') {
        const focusable = Array.from(detailPanel.current?.querySelectorAll<HTMLElement>('button:not([disabled]), a[href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), summary, [tabindex]:not([tabindex="-1"])') ?? [])
        const first = focusable[0]
        const last = focusable[focusable.length - 1]
        if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last?.focus() }
        else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first?.focus() }
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => { window.removeEventListener('keydown', onKeyDown); document.body.style.overflow = priorOverflow; priorFocus?.focus() }
  }, [detail])

  const visible = frozen?.snapshot ?? data
  const openedFindingKey = (finding: Finding) => visible?.sessionId + ':' + finding.id
  const isUnopened = (finding: Finding) => (finding.triageStatus || 'new') === 'new' && !openedFindings.has(openedFindingKey(finding))

  function markFindingOpened(finding: Finding) {
    if (!visible?.sessionId || !isUnopened(finding)) return
    const key = openedFindingKey(finding)
    setOpenedFindings(current => current.has(key) ? current : new Set([...current, key].slice(-1000)))
  }

  const targetUrl = data?.targetUrl ?? 'Waiting for target address…'
  const targetDisplay = targetUrl.replace(/^https?:\/\//, '').replace(/\/$/, '')
  const latestEvent = visible?.events[0]
  const sources = new Set(visible?.events.map(event => event.source)).size
  const httpErrors = visible?.events.filter(event => activityType(event) === 'HTTP' && (event.status ?? 0) >= 400).length ?? 0
  const highFindings = visible?.findings.filter(finding => finding.severity === 'High').length ?? 0
  const priority = { High: 0, Medium: 1, Info: 2 }
  const triagePriority: Record<string, number> = { new: 0, investigating: 1, acknowledged: 2, resolved: 3, false_positive: 4 }
  const topFindings = [...(visible?.findings ?? [])].sort((a, b) => priority[a.severity] - priority[b.severity] || b.lastMs - a.lastMs).slice(0, 4)
  const normalizedFindingQuery = findingQuery.trim().toLowerCase()
  const filteredFindings = [...(visible?.findings ?? [])]
    .filter(finding => findingSeverity === 'all' || finding.severity.toLowerCase() === findingSeverity)
    .filter(finding => findingStatus === 'all' || (finding.triageStatus || 'new') === findingStatus)
    .filter(finding => !normalizedFindingQuery || [finding.title, finding.source, finding.evidence, finding.technique, finding.techniqueName, finding.assignee].join(' ').toLowerCase().includes(normalizedFindingQuery))
    .sort((a, b) => (triagePriority[a.triageStatus || 'new'] ?? 5) - (triagePriority[b.triageStatus || 'new'] ?? 5) || priority[a.severity] - priority[b.severity] || b.lastMs - a.lastMs)
  const openFindings = visible?.findings.filter(finding => !['resolved', 'false_positive'].includes(finding.triageStatus || 'new')).length ?? 0
  const signalEvents: LiveEvent[] = []
  const sampledKinds = new Set<LiveEvent['kind']>()
  for (const event of visible?.events ?? []) {
    if (sampledKinds.has(event.kind)) continue
    signalEvents.push(event)
    sampledKinds.add(event.kind)
    if (signalEvents.length === 5) break
  }
  const telemetry = (['http', 'connection', 'icmp', 'network', 'dns', 'host'] as const).map(kind => ({ kind, count: visible?.events.filter(event => event.kind === kind).length ?? 0 }))
  const unseen = frozen && data ? Math.max(0, data.totalEvents - frozen.snapshot.totalEvents) : 0
  const normalizedQuery = query.trim().toLowerCase()
  const focusedFinding = visible?.findings.find(finding => finding.id === focusedFindingId)
  const eventsInView = focusedFinding ? focusedEvents ?? [] : visible?.events ?? []
  const shown = eventsInView.map((event, index) => ({ event, sequence: event.sequence ?? (visible?.totalEvents ?? 0) - index })).filter(({ event }) => {
    if (kindFilter !== 'all' && event.kind !== kindFilter && !(kindFilter === 'http' && activityType(event) === 'HTTP')) return false
    if (resultFilter === 'ok' && (event.status === null || event.status >= 400)) return false
    if (resultFilter === 'error' && (event.status === null || event.status < 400)) return false
    if (resultFilter === 'accepted' && event.kind !== 'connection') return false
    if (resultFilter === 'icmp-blocked' && (event.kind !== 'icmp' || event.outcome !== 'Blocked')) return false
    if (resultFilter === 'icmp-allowed' && (event.kind !== 'icmp' || event.outcome !== 'Allowed')) return false
    return !normalizedQuery || matchesQuery(event, normalizedQuery)
  }) ?? []
  const streamEntries = buildStreamEntries(shown, showRawFlows)
  const rawFlowCount = shown.filter(({ event }) => isRawNetworkFlow(event)).length
  const flowBurstCount = streamEntries.filter(entry => entry.type === 'flow').length
  const flowsGrouped = !showRawFlows && rawFlowCount > 0
  const omittedFlows = visible?.networkEventsOmitted ?? 0
  const shownSources = new Set(shown.map(({ event }) => event.source)).size
  const shownAttention = shown.filter(({ event }) => (event.status ?? 0) >= 400 || event.outcome === 'Blocked').length

  async function downloadEvents() {
    if (exporting || (!evtxExport && (!data?.sessionId || !data.totalEvents))) return
    setExporting(true)
    setExportError(false)
    setExportStatus('Reading the capture archive…')
    try {
      let batch = evtxExport
      if (!batch) {
        if (!data?.sessionId) return
        const response = await fetch('/api/capture-sessions/' + encodeURIComponent(data.sessionId), { cache: 'no-store' })
        if (!response.ok) throw new Error('Could not open the capture archive.')
        const capture = await response.json() as ExportCapture
        if (!capture.lastSequence || !capture.eventCount) throw new Error('No archived events are available for this capture.')
        batch = {
          before: capture.lastSequence + 1,
          remaining: capture.eventCount,
          total: capture.eventCount,
          part: 1,
          sessionId: data.sessionId,
          startedAt: new Date().toISOString().replace(/[:.]/g, '-'),
        }
        setEvtxExport(batch)
      }
      const wasm = await import('./wasm/pkg/authlens_analyzer.js')
      await wasm.default()
      const events: LiveEvent[] = []
      let before = batch.before
      const requested = Math.min(EVTX_PART_EVENTS, batch.remaining)
      while (events.length < requested) {
        const params = new URLSearchParams({
          sessionId: batch.sessionId,
          before: String(before),
          limit: String(Math.min(200, requested - events.length)),
        })
        const response = await fetch('/api/events?' + params, { cache: 'no-store' })
        if (!response.ok) throw new Error('Archive returned ' + response.status)
        const page = await response.json() as EventPage
        const lastSequence = page.events.at(-1)?.sequence
        if (!lastSequence || lastSequence >= before) throw new Error('The capture changed. Restart the export to use the current archive.')
        events.push(...page.events)
        before = lastSequence
        if (!page.hasMore && events.length < requested) throw new Error('The capture is missing events. Restart the export to use the current archive.')
      }

      let count = events.length
      let bytes = wasm.export_live_evtx(events)
      while (bytes.length > MAX_EVTX_PART_BYTES && count > 1) {
        count = Math.ceil(count / 2)
        bytes = wasm.export_live_evtx(events.slice(0, count))
      }
      if (bytes.length > MAX_EVTX_PART_BYTES) throw new Error('One event exceeds the 25 MB EVTX file limit.')
      if (new TextDecoder().decode(bytes.slice(0, 8)) !== 'ElfFile\0') throw new Error('Invalid EVTX header')
      const firstSequence = events[count - 1].sequence
      const lastSequence = events[0].sequence
      if (firstSequence == null || lastSequence == null) throw new Error('An archived event is missing its sequence.')
      const blob = new Blob([new Uint8Array(bytes).buffer as ArrayBuffer], { type: 'application/octet-stream' })
      const url = URL.createObjectURL(blob)
      const anchor = document.createElement('a')
      anchor.href = url
      anchor.download = 'authlens-capture-' + batch.sessionId + '-' + batch.startedAt + '-part-' + String(batch.part).padStart(3, '0') + '-' + firstSequence + '-' + lastSequence + '.evtx'
      document.body.append(anchor)
      anchor.click()
      anchor.remove()
      window.setTimeout(() => URL.revokeObjectURL(url), 1000)
      const remaining = batch.remaining - count
      setEvtxExport(remaining ? { ...batch, before: firstSequence, remaining, part: batch.part + 1 } : null)
      const progress = (batch.total - remaining).toLocaleString() + ' of ' + batch.total.toLocaleString() + ' events downloaded'
      setExportStatus('Part ' + batch.part + ' · ' + count.toLocaleString() + ' events · sequences ' + firstSequence + '–' + lastSequence + ' · ' + progress + '.')
    } catch (error) {
      setExportError(true)
      setExportStatus(error instanceof Error ? error.message : 'EVTX download failed. Check the live monitor connection.')
    } finally {
      setExporting(false)
    }
  }

  async function showFindingEvents(finding: Finding) {
    if (!visible?.sessionId) return
    markFindingOpened(finding)
    focusedFindingRef.current = finding.id
    setFocusedFindingId(finding.id)
    setFocusedEvents(null)
    setEvidenceStatus('Loading archived evidence…')
    setQuery('')
    setKindFilter('all')
    setResultFilter('all')
    navigateToView('operations')
    setDetail(null)
    try {
      const response = await fetch('/api/events/by-sequence', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ sessionId: visible.sessionId, eventIds: finding.eventIds }),
      })
      if (!response.ok) throw new Error('Archive returned ' + response.status)
      const events = await response.json() as LiveEvent[]
      setFocusedEvents(events)
      setEvidenceStatus(events.length === finding.eventIds.length
        ? events.length.toLocaleString() + ' archived events loaded'
        : events.length.toLocaleString() + ' of ' + finding.eventIds.length.toLocaleString() + ' archived events loaded')
    } catch (error) {
      setFocusedEvents([])
      setEvidenceStatus(error instanceof Error ? error.message : 'Archived evidence could not be loaded.')
    }
  }

  function clearFindingEvents() {
    focusedFindingRef.current = null
    setFocusedFindingId(null)
    setFocusedEvents(null)
    setEvidenceStatus('')
    setNewEventCount(0)
  }

  function applyFindingUpdate(updated: Finding) {
    setData(current => current ? { ...current, findings: current.findings.map(finding => finding.id === updated.id ? updated : finding) } : current)
    setDetail(current => current?.type === 'finding' && current.value.id === updated.id ? { type: 'finding', value: updated } : current)
  }

  function navigateToView(view: typeof activeView) {
    activeViewRef.current = view
    setActiveView(view)
    if (view === 'operations' && !frozen && !focusedFindingRef.current) setNewEventCount(0)
    if (workspace.current) workspace.current.scrollTop = 0
  }

  const statusLabel = !connected ? data ? 'Reconnecting…' : 'Connecting…'
    : data?.captureDegraded ? 'Capture degraded'
    : frozen ? 'View frozen' : 'Monitoring live'
  const statusShort = !connected ? 'Connecting' : data?.captureDegraded ? 'Degraded' : frozen ? 'Frozen' : 'Live'
  const statusTone = !connected || data?.captureDegraded ? 'is-disconnected' : frozen ? 'is-frozen' : 'is-connected'
  const statusTitle = data?.captureDegraded ? 'One or more configured sensors are unavailable. See Detection & coverage.' : undefined

  return <div className={'live-shell ' + (motionEnabled ? 'motion-on' : 'motion-off')}>
    <header className="live-topbar">
      <div className="live-brand"><span className="live-brand-mark">◇</span><strong>auth<span>lens</span></strong><span className="live-tag">DOCKER LAB</span></div>
      <div className="live-topbar-tools">
        <div className="live-topbar-target">
          <span>DEFENDED TARGET</span>
          {data ? <a href={targetUrl} target="_blank" rel="noreferrer" title={targetUrl} aria-label={'Open defended lab target ' + targetDisplay}><strong>{targetDisplay}</strong><Icon name="external" size={13} /></a> : <strong>{targetDisplay}</strong>}
        </div>
        <span className={'live-status live-topbar-status ' + statusTone} title={statusTitle} role="status">
          <i /><span className="live-status-label">{statusLabel}</span><span className="live-status-short">{statusShort}</span>
        </span>
        <a className="live-file-analysis" href="https://augustx-ln.github.io/authlens/" target="_blank" rel="noreferrer">File analysis <Icon name="external" size={14} /></a>
      </div>
    </header>
    <main className="live-main">
      <div ref={workspace} className={'live-workspace' + (activeView === 'operations' ? ' is-operations' : '')}>
      <div className="live-heading">
        <div><p className="live-kicker">LIVE MONITOR / {activeView === 'operations' ? 'FINDINGS + EVENTS' : activeView === 'coverage' ? 'DETECTION + COVERAGE' : activeView === 'exposure' ? 'ENDPOINT EXPOSURE' : activeView.toUpperCase()}</p><h1>{activeView === 'overview' ? 'Live security overview' : activeView === 'operations' ? 'Findings and live events' : activeView === 'hunts' ? 'Threat hunt' : activeView === 'exposure' ? 'Endpoint exposure' : activeView === 'coverage' ? 'Detection & coverage' : activeView === 'reports' ? 'Investigation reports' : 'Capture sessions'}</h1><p>{activeView === 'overview' ? 'Triage findings, inspect fresh signals, and check capture health.' : activeView === 'operations' ? 'Work the detection queue while the supporting telemetry stays in view.' : activeView === 'hunts' ? 'Investigate a hypothesis, preserve evidence, and record a conclusion.' : activeView === 'exposure' ? 'Review installed software, dependency vulnerabilities, and endpoint security posture.' : activeView === 'coverage' ? 'Configure detection rules alongside sensor health and observed assets.' : activeView === 'reports' ? 'Summarize a full capture for review, export, or printing.' : 'Manage live and saved captures.'}</p></div>
        <div className="live-heading-actions">
          <nav className="live-view-shortcuts" aria-label="Monitor sections">
            {([['overview', 'Overview'], ['operations', 'Findings & events'], ['hunts', 'Threat hunt'], ['exposure', 'Exposure'], ['coverage', 'Detection & coverage'], ['reports', 'Reports'], ['captures', 'Capture sessions']] as const).map(([view, label]) => <button key={view} type="button" aria-current={activeView === view ? 'page' : undefined} onClick={() => navigateToView(view)}><Icon name={view === 'hunts' ? 'search' : view === 'operations' ? 'findings' : view === 'coverage' ? 'rules' : view === 'exposure' ? 'exposure' : view} size={16} /><span>{label}</span>{view === 'operations' && <><small>{visible?.findings.length ?? 0}</small>{newEventCount > 0 && <small className="live-unread-badge" aria-label={newEventCount + ' new events'} title={newEventCount + ' new events'}>{newEventCount > 99 ? '99+' : newEventCount + ' new'}</small>}</>}</button>)}
          </nav>
          <button className="live-download" type="button" onClick={downloadEvents} disabled={(!data?.totalEvents && !evtxExport) || exporting}><Icon name="download" size={16} />{exporting ? 'Preparing capture…' : evtxExport ? 'Download part ' + evtxExport.part + ' .evtx' : 'Download capture .evtx'}</button>
        </div>
      </div>
      {exportStatus && <p className={'live-export-status' + (exportError ? ' is-error' : '')} role={exportError ? 'alert' : 'status'}>
        {exportStatus}{evtxExport && !exporting && <> <button type="button" onClick={() => { setEvtxExport(null); setExportStatus('') }}>Reset export</button></>}
      </p>}
      {captureNotice && <div className="live-capture-notice" role="status"><span>{captureNotice}</span><button type="button" onClick={() => setCaptureNotice('')}>Dismiss</button></div>}
      {activeView === 'overview' && <>
      <div className="live-metrics">
        <div><span>Events observed</span><strong>{(visible?.totalEvents ?? 0).toLocaleString()}</strong><small>Active capture</small></div>
        <div><span>Findings to review</span><strong>{visible?.findings.length ?? 0}</strong><small>{highFindings} high severity</small></div>
        <div><span>Observed sources</span><strong>{sources}</strong><small>Latest {visible?.events.length ?? 0} retained events</small></div>
        <div className={(data?.sensorSequenceGaps ?? 0) > 0 ? 'is-warning' : ''}><span>Sensor sequence gaps</span><strong>{(data?.sensorSequenceGaps ?? 0).toLocaleString()}</strong><small>Unresolved in this capture</small></div>
      </div>
      <div className="live-integrity" aria-label="Capture health">
        <span><small>Capture</small><strong>{data?.sessionId ? data.sessionId.slice(0, 12) : 'Connecting'}</strong></span>
        <span><small>Heartbeat</small><strong>{data?.serverTimeMs ? formatTime(data.serverTimeMs) : 'Waiting'}</strong></span>
        <span><small>Archive</small><strong>{(data?.archivedEvents ?? 0).toLocaleString()} events · {data?.archiveErrors ?? 0} errors{data?.archiveBytes != null ? ' · ' + (data.archiveBytes / 1024 / 1024).toFixed(1) + ' MiB' : ''}</strong></span>
        <span><small>HTTP errors</small><strong>{httpErrors} in retained events</strong></span>
      </div>
      <div className="live-overview-grid">
        <section className="live-panel live-activity-panel" aria-labelledby="activity-title">
          <div className="live-panel-heading"><div><span className="live-kicker">TRAFFIC TIMELINE</span><h2 id="activity-title">Activity · last <span className="live-desktop-only">15</span><span className="live-mobile-only">8</span> minutes</h2></div><span>Latest 1,500 events</span></div>
          <div className="live-flow-heading"><strong>Live detection path</strong><div className="live-flow-controls"><span className={'live-flow-state ' + (connected && !frozen ? 'is-listening' : '')}><i />{frozen ? 'View frozen' : !connected ? 'Reconnecting' : recentBatch ? '+' + recentBatch.count + (recentBatch.count === 1 ? ' new event' : ' new events') : 'Listening for traffic'}</span><button className="live-motion-toggle" type="button" aria-pressed={motionEnabled} onClick={() => setMotionEnabled(value => !value)}>{motionEnabled ? 'Motion on' : 'Motion off'}</button></div></div>
          <div className="live-flow">
            <div className="live-flow-node"><span>OBSERVED SOURCE</span><strong>{latestEvent?.source ?? '—'}</strong></div>
            <div className={'live-flow-route ' + (connected && !frozen ? 'is-listening' : '')}><span className="live-flow-line" />{activityPulse > 0 && !frozen && connected && <span key={activityPulse} className="live-flow-pulse" />}</div>
            <div className={'live-flow-node is-target ' + (findingPulse > 0 && !frozen && connected ? 'has-finding' : '')} key={findingPulse}><span>{latestEvent?.kind === 'host' ? 'REPORTING HOST' : latestEvent?.kind === 'dns' ? 'DNS DESTINATION' : 'LAB TARGET'}</span><strong>{latestEvent?.kind === 'host' ? latestEvent.endpointId || ('EVENT ' + (latestEvent.hostEventId ?? 4104)) : latestEvent?.dnsQuery ?? latestEvent?.destinationIp ?? (latestEvent?.kind === 'icmp' ? 'ICMP' : ':' + (latestEvent?.port ?? '8080–8087'))}</strong></div>
          </div>
          {visible && updatedAt ? <><div className="live-chart-desktop"><ActivityChart events={visible.events} findings={visible.findings} now={frozen?.atMs ?? updatedAt} minutes={15} /></div><div className="live-chart-mobile"><ActivityChart events={visible.events} findings={visible.findings} now={frozen?.atMs ?? updatedAt} minutes={8} /></div></> : <div className="live-chart-loading">Connecting to the lab monitor…</div>}
        </section>
        <section className="live-panel live-triage-panel" aria-labelledby="triage-title">
          <div className="live-panel-heading"><div><span className="live-kicker">TRIAGE QUEUE</span><h2 id="triage-title">Priority findings</h2></div><button type="button" className="live-panel-link" onClick={() => navigateToView('operations')}>View all →</button></div>
          {topFindings.length ? <div className="live-triage-list">{topFindings.map(finding => {
            const unopened = isUnopened(finding)
            return <button className={unopened ? 'is-unopened' : undefined} key={finding.id} type="button" onClick={() => openDetail({ type: 'finding', value: finding })}>
              <span className={'live-severity ' + finding.severity.toLowerCase()}>{finding.severity}</span>
              <strong>{finding.title}</strong>
              <small>{finding.source} · {finding.count} {finding.count === 1 ? 'occurrence' : 'occurrences'}</small>
              <span>{unopened && <span className="live-finding-new">New</span>}Latest {formatTime(finding.lastMs)}</span>
            </button>
          })}</div> : <div className="live-empty">No findings in the active capture.</div>}
        </section>
      </div>
      <div className="live-overview-bottom">
        <section className="live-panel live-signals-panel" aria-labelledby="signals-title">
          <div className="live-panel-heading"><div><span className="live-kicker">RECENT SIGNALS</span><h2 id="signals-title">Latest signal by type</h2></div><button type="button" className="live-panel-link" onClick={() => { clearFindingEvents(); navigateToView('operations') }}>Open live telemetry →</button></div>
          {signalEvents.length ? <div className="live-signal-list">{signalEvents.map(event => <button key={event.sequence ?? event.kind + event.atMs} type="button" onClick={() => openDetail({ type: 'event', value: event })}><span className={'live-signal-kind is-' + event.kind}>{event.kind === 'connection' ? 'TCP' : event.kind === 'network' ? 'FLOW' : event.kind.toUpperCase()}</span><strong>{activityLabel(event)}</strong><small>{event.source} · {formatTime(event.atMs)}</small></button>)}</div> : <div className="live-empty">Waiting for traffic from the lab.</div>}
        </section>
        <section className="live-panel live-coverage-panel" aria-labelledby="coverage-title">
          <div className="live-panel-heading"><div><span className="live-kicker">DATA COVERAGE</span><h2 id="coverage-title">Retained telemetry mix</h2></div><span>{visible?.events.length ?? 0} events</span></div>
          <div className="live-coverage-content"><div className="live-coverage-bar" role="img" aria-label={telemetry.filter(item => item.count).map(item => item.kind + ' ' + item.count).join(', ') || 'No retained events'}>{telemetry.filter(item => item.count).map(item => <span key={item.kind} className={'is-' + item.kind} style={{ flexGrow: item.count }} />)}</div><div className="live-coverage-list">{telemetry.filter(item => item.count).map(item => <span key={item.kind}><i className={'is-' + item.kind} />{item.kind === 'connection' ? 'TCP' : item.kind === 'network' ? 'Flow' : item.kind.toUpperCase()} <strong>{item.count.toLocaleString()}</strong></span>)}</div><p>Counts and source coverage reflect the latest {visible?.events.length ?? 0} retained events. Detection rules use up to 10,000 events from this capture.</p></div>
        </section>
      </div></>}
      {activeView === 'operations' && <section className="live-operations" aria-label="Finding triage and live event stream">
        <section className="live-panel live-stream-panel" aria-labelledby="stream-title">
          <div className="live-panel-heading"><div><span className="live-kicker">LIVE TELEMETRY</span><h2 id="stream-title">Event stream</h2></div><div className="live-stream-meta"><span>{focusedFinding ? shown.length.toLocaleString() + ' related · ' + shownSources + ' sources' : shown.length.toLocaleString() + ' events · ' + (showRawFlows ? rawFlowCount.toLocaleString() + ' raw flows' : flowBurstCount.toLocaleString() + ' flow bursts') + ' · ' + (visible?.events.length.toLocaleString() ?? 0) + ' retained · ' + shownAttention + ' attention'}</span>{!frozen && recentBatch && <strong role="status">{'+' + recentBatch.count + ' new'}</strong>}</div></div>
          <div className="live-stream-toolbar">
            <label className="live-search"><Icon name="search" size={17} /><input value={query} onChange={event => setQuery(event.target.value)} placeholder="Search source:, destination:, actor:, action:, protocol:" aria-label="Search events" /></label>
            <select value={kindFilter} onChange={event => setKindFilter(event.target.value)} aria-label="Filter event type"><option value="all">All types</option><option value="http">HTTP</option><option value="connection">TCP</option><option value="network">Network flows</option><option value="dns">DNS</option><option value="icmp">ICMP</option><option value="host">Host events</option></select>
            <select value={resultFilter} onChange={event => setResultFilter(event.target.value)} aria-label="Filter result"><option value="all">All results</option><option value="ok">HTTP below 400</option><option value="error">HTTP 4xx / 5xx</option><option value="accepted">TCP accepted</option><option value="icmp-blocked">ICMP blocked</option><option value="icmp-allowed">ICMP allowed</option></select>
            <button className={'live-flow-mode ' + (showRawFlows ? 'is-active' : '')} type="button" aria-pressed={showRawFlows} onClick={() => { setShowRawFlows(value => !value); setExpandedFlowGroup(null) }}>{showRawFlows ? 'Group flows' : 'Raw flows (' + rawFlowCount.toLocaleString() + ')'}</button>
            <button className={'live-freeze ' + (frozen ? 'is-frozen' : '')} type="button" onClick={() => { if (frozen && activeViewRef.current === 'operations') setNewEventCount(0); setFrozen(frozen ? null : data ? { snapshot: data, atMs: Date.now() } : null) }} disabled={!data}><Icon name={frozen ? 'play' : 'pause'} size={16} />{frozen ? 'Resume live' + (unseen ? ' · ' + unseen + ' new' : '') : 'Freeze view'}</button>
          </div>
          {(flowsGrouped || omittedFlows > 0) && <div className="live-flow-notices">
            {flowsGrouped && <span>Expand a five-second flow burst to see its records.</span>}
            {omittedFlows > 0 && <span className="live-flow-sample-note" role="status">{omittedFlows.toLocaleString()} additional flow records are available in Threat hunt.</span>}
          </div>}
          {focusedFinding && <div className="live-evidence-filter" role="status"><span><strong>{focusedFinding.title}</strong> · {evidenceStatus}{newEventCount > 0 ? ' · ' + newEventCount.toLocaleString() + ' new live events' : ''}</span><button type="button" onClick={clearFindingEvents}>Show live stream</button></div>}
          <div className="live-table-scroll" role="region" aria-label="Latest live events" tabIndex={0}>
            <table>
              <thead><tr><th>Time</th><th>Type</th><th>Signal</th><th>Source → target</th><th>Result</th></tr></thead>
              <tbody>{streamEntries.length ? streamEntries.map((entry, index) => {
                if (entry.type === 'flow') {
                  const newest = Math.max(...entry.events.map(item => item.event.atMs))
                  const oldest = Math.min(...entry.events.map(item => item.event.atMs))
                  const sample = entry.events[0].event
                  const ports = [...new Set(entry.events.map(item => item.event.port).filter(port => port > 0))].sort((a, b) => a - b)
                  const packetCount = entry.events.reduce((sum, item) => sum + (item.event.packetCount ?? 1), 0)
                  const expanded = expandedFlowGroup === entry.key
                  const isNew = !frozen && recentBatch && entry.events.some(item => item.sequence >= recentBatch.first && item.sequence <= recentBatch.last)
                  const bucketSeconds = Math.max(1, Math.ceil((newest - oldest) / 1000))
                  return <Fragment key={entry.key}>
                    <tr className={'live-flow-summary ' + (isNew ? 'live-row-new' : '')} style={{ animationDelay: Math.min(index, 6) * 55 + 'ms' }}>
                      <td>{formatTime(newest)}<small className="live-flow-time-range">to {formatTime(oldest)}</small></td>
                      <td><span className="live-event-kind is-network">FLOW</span></td>
                      <td><strong className="live-activity-name">{sample.protocol ?? 'Network'} flow burst</strong><small className="live-activity-context">{entry.events.length.toLocaleString()} flows · {ports.length.toLocaleString()} destination ports · {packetCount.toLocaleString()} packets in {bucketSeconds}s</small><small className="live-activity-context">Ports {ports.slice(0, 8).join(', ') || 'not reported'}{ports.length > 8 ? ' · +' + (ports.length - 8).toLocaleString() + ' more' : ''}</small></td>
                      <td><span className="live-event-route"><strong>{sample.source}</strong><i aria-hidden="true">→</i><span title={sample.destinationIp || sample.target || undefined}>{sample.destinationIp || sample.target || '—'}</span></span></td>
                      <td><button className="live-flow-expand" type="button" aria-expanded={expanded} onClick={() => setExpandedFlowGroup(expanded ? null : entry.key)}>{expanded ? 'Hide flows' : 'Inspect ' + entry.events.length.toLocaleString()}</button></td>
                    </tr>
                    {expanded && <tr className="live-flow-expanded-row"><td colSpan={5}><section className="live-flow-expanded"><div className="live-flow-expanded-heading"><strong>Raw flow records</strong><span>{entry.events.length.toLocaleString()} retained · click a record for full details</span></div><div className="live-flow-expanded-list">{entry.events.map(({ event, sequence }) => <button key={sequence} type="button" onClick={() => openDetail({ type: 'event', value: event })}><span>{formatTime(event.atMs)}</span><strong>{event.protocol ?? 'Network'} {event.sourcePort ?? '—'} → {event.port || '—'}</strong><span>{event.outcome ?? resultLabel(event)}</span><span>#{sequence.toLocaleString()}</span></button>)}</div></section></td></tr>}
                  </Fragment>
                }
                const { event, sequence } = entry
                return <tr
                  key={sequence}
                  className={!frozen && recentBatch && sequence >= recentBatch.first && sequence <= recentBatch.last ? 'live-row-new' : ''}
                  style={{ animationDelay: Math.min(index, 6) * 55 + 'ms' }}
                  onClick={() => openDetail({ type: 'event', value: event })}
                  onKeyDown={key => { if (key.key === 'Enter' || key.key === ' ') { key.preventDefault(); openDetail({ type: 'event', value: event }) } }}
                  tabIndex={0}
                  aria-label={'Open full details for ' + activityLabel(event) + ' from ' + event.source}
                >
                  <td>{formatTime(event.atMs)}</td>
                  <td><span className={'live-event-kind is-' + event.kind}>{activityType(event)}</span></td>
                  <td>
                    <strong className="live-activity-name">{activityLabel(event)}</strong>
                    {event.action && <small className="live-activity-request">{event.detail}</small>}
                    {event.sqlInjectionSignal && <small className="live-activity-request">SQL injection pattern matched; values withheld</small>}
                    {event.actor && <small className="live-activity-context">Actor · {event.actor}{event.actorRole ? ' · ' + event.actorRole : ''}{event.target ? ' → ' + event.target : ''}</small>}
                    {!event.actor && event.sourceSensor && <small className="live-activity-context">{event.sourceSensor}</small>}
                  </td>
                  <td><span className="live-event-route"><strong>{event.source}</strong><i aria-hidden="true">→</i><span title={event.destinationIp || event.target || undefined}>{event.destinationIp || event.target || '—'}</span></span></td>
                  <td><div className="live-result-cell"><span className={'live-result ' + ((event.status ?? 0) >= 400 || (event.kind === 'icmp' && event.outcome === 'Blocked') ? 'is-error' : '')}>{resultLabel(event)}</span><span className="live-row-details" aria-hidden="true">›</span></div></td>
                </tr>
              }) : <tr><td colSpan={5} className="live-empty-cell">{focusedFinding && focusedEvents === null ? 'Loading archived evidence…' : focusedFinding ? 'No archived events are available for this finding.' : visible?.events.length ? 'No events match these filters.' : 'Waiting for traffic to the lab target.'}</td></tr>}</tbody>
            </table>
          </div>
        </section>
        <aside className="live-panel live-findings-queue" aria-labelledby="findings-title">
          <div className="live-panel-heading"><div><span className="live-kicker">TRIAGE QUEUE · {openFindings} OPEN</span><h2 id="findings-title">Detection findings</h2></div><span>{filteredFindings.length} / {visible?.findings.length ?? 0}</span></div>
          <div className="live-findings-toolbar">
            <label className="live-search"><Icon name="search" size={17} /><input value={findingQuery} onChange={event => setFindingQuery(event.target.value)} placeholder="Search findings" aria-label="Search findings" /></label>
            <select value={findingSeverity} onChange={event => setFindingSeverity(event.target.value)} aria-label="Filter finding severity"><option value="all">All severities</option><option value="high">High</option><option value="medium">Medium</option><option value="info">Info</option></select>
            <select value={findingStatus} onChange={event => setFindingStatus(event.target.value)} aria-label="Filter triage status"><option value="all">All statuses</option><option value="new">New</option><option value="acknowledged">Acknowledged</option><option value="investigating">Investigating</option><option value="resolved">Resolved</option><option value="false_positive">False positive</option></select>
          </div>
          <p className="live-queue-hint">Select a finding for evidence. Use Review to update triage.</p>
          {filteredFindings.length ? <div className="live-findings" role="list">{filteredFindings.map(finding => {
            const unopened = isUnopened(finding)
            return <article className={'live-finding-entry' + (focusedFindingId === finding.id ? ' is-selected' : '') + (unopened ? ' is-unopened' : '') + (unopened && !frozen && recentFindings[finding.id] ? ' is-recent' : '')} key={finding.id + ':' + finding.lastMs + ':' + finding.count} role="listitem">
              <button className="live-finding" type="button" aria-pressed={focusedFindingId === finding.id} onClick={() => void showFindingEvents(finding)}>
                <span className="live-finding-top">
                  <span className={'live-severity ' + finding.severity.toLowerCase()}>{finding.severity}</span>
                  {unopened && <span className="live-finding-new">New</span>}
                  {finding.triageStatus && finding.triageStatus !== 'new' && <span className="live-finding-state">{triageLabel(finding.triageStatus)}</span>}
                </span>
                <strong>{finding.title}</strong>
                <small>{finding.source + ' · ' + finding.count + (finding.count === 1 ? ' occurrence' : ' occurrences')}</small>
                <span className="live-finding-time">Latest {formatTime(finding.lastMs)}</span>
              </button>
              <button className="live-finding-triage" type="button" onClick={() => openDetail({ type: 'finding', value: finding })} aria-label={'Review triage for ' + finding.title}>Review</button>
            </article>
          })}</div> : <div className="live-empty">{visible?.findings.length ? 'No findings match these filters.' : 'No findings yet. Detection results will appear here when lab traffic matches a rule.'}</div>}
        </aside>
      </section>}
      {activeView === 'hunts' && <ArchiveSearch />}
      {activeView === 'exposure' && <EndpointExposure />}
      {activeView === 'coverage' && <DetectionCoverage />}
      {activeView === 'reports' && <Reports />}
      {activeView === 'captures' && <Investigations activeSessionId={data?.sessionId ?? ''} totalEvents={data?.totalEvents ?? 0} archivedEvents={data?.archivedEvents ?? 0} archiveErrors={data?.archiveErrors ?? 0} />}
      </div>
    </main>
    {detail && <div className="live-detail-backdrop" onClick={() => setDetail(null)}>
      <aside ref={detailPanel} className="live-detail" role="dialog" aria-modal="true" aria-label={detail.type === 'event' ? 'Event details' : 'Finding details'} onClick={event => event.stopPropagation()}>
        <div className="live-detail-heading"><div><span className="live-kicker">{detail.type === 'event' ? 'EVENT DETAILS' : 'FINDING DETAILS'}</span><h2>{detail.type === 'event' ? activityLabel(detail.value) : detail.value.title}</h2></div><div className="live-detail-actions">{detail.type === 'event' && <button className="live-detail-copy" type="button" onClick={() => void copyEventRecord(detail.value)} aria-live="polite">{detailCopyStatus || 'Copy event JSON'}</button>}<button ref={closeButton} type="button" onClick={() => setDetail(null)} aria-label="Close details"><Icon name="close" /></button></div></div>
        {detail.type === 'event' ? <><dl>
          <dt>Observed at</dt><dd>{new Date(detail.value.atMs).toLocaleString()}</dd>
          <dt>Observed source</dt><dd>{detail.value.source}</dd>
          {detail.value.destinationIp && <><dt>Destination IP</dt><dd>{detail.value.destinationIp}</dd></>}
          <dt>Captured by</dt><dd>{detail.value.sourceSensor || 'Docker container'}</dd>
          <dt>Account / actor</dt><dd>{detail.value.actor || 'Unknown'}{detail.value.actorRole ? ' · ' + detail.value.actorRole : ''}</dd>
          <dt>Event sequence</dt><dd>{detail.value.sequence ?? '—'}</dd>
          <dt>Capture session</dt><dd>{detail.value.monitorSessionId || '—'}</dd>
          {detail.value.hostEventId !== undefined && <><dt>Windows event</dt><dd>{detail.value.hostEventId} · record {detail.value.hostRecordId ?? '—'} · {detail.value.hostChannel || 'host channel'}</dd></>}
          <dt>Event code</dt><dd>{detail.value.action || '—'}</dd>
          <dt>Target</dt><dd>{detail.value.target || '—'}</dd>
          {detail.value.amountMinor !== undefined && <><dt>Transfer amount</dt><dd>{formatMoney(detail.value.amountMinor)}</dd></>}
          {detail.value.recordCount !== undefined && <><dt>Exported rows</dt><dd>{detail.value.recordCount}</dd></>}
          {detail.value.credentialPairRef && <><dt>Credential pair signal</dt><dd>Keyed, process-local HMAC fingerprint · {detail.value.credentialPairRef.slice(0, 8)}. Passwords and password hashes were not recorded.</dd></>}
          {detail.value.requestDurationMs !== undefined && <><dt>Response time</dt><dd>{detail.value.requestDurationMs.toLocaleString()} ms</dd></>}
          {detail.value.sqlInjectionSignal && <><dt>Payload signal</dt><dd>SQL injection pattern matched; form values withheld</dd></>}
          {detail.value.dnsQuery && <><dt>DNS name / record</dt><dd>{detail.value.dnsQuery} · {detail.value.dnsType || 'type unknown'}</dd></>}
          {detail.value.direction && <><dt>Flow direction</dt><dd>{detail.value.direction}</dd></>}
          {detail.value.sourcePort !== undefined && <><dt>Source port</dt><dd>{detail.value.sourcePort}</dd></>}
          {detail.value.bytesSent !== undefined && <><dt>Bytes sent</dt><dd>{detail.value.bytesSent.toLocaleString()}</dd></>}
          {detail.value.bytesReceived !== undefined && <><dt>Bytes received</dt><dd>{detail.value.bytesReceived.toLocaleString()}</dd></>}
          <dt>Outcome</dt><dd>{detail.value.outcome || '—'}</dd>
          <dt>Reason</dt><dd>{detail.value.reason || '—'}</dd>
          <dt>Protocol</dt><dd>{detail.value.protocol || (detail.value.kind === 'http' ? 'HTTP' : detail.value.kind === 'icmp' ? 'ICMP' : detail.value.kind === 'host' ? 'Host events' : detail.value.kind === 'dns' ? 'DNS' : 'TCP')}</dd>
          <dt>Request / connection</dt><dd>{detail.value.detail}</dd>
          <dt>Destination port</dt><dd>{detail.value.kind === 'host' || detail.value.kind === 'icmp' ? '—' : detail.value.port || '—'}</dd>
          <dt>HTTP status</dt><dd>{detail.value.status ?? '—'}</dd>
          <dt>User-Agent</dt><dd>{detail.value.userAgent || '—'}</dd>
          {detail.value.sessionRef && <><dt>Session fingerprint</dt><dd>Keyed correlation ID · {detail.value.sessionRef.slice(0, 8)}</dd></>}
          {detail.value.sensorSequence !== undefined && <><dt>Sensor sequence</dt><dd>{detail.value.sensorSequence}{detail.value.sensorSessionId ? ' · ' + detail.value.sensorSessionId.slice(0, 8) : ''}</dd></>}
          {detail.value.cookieAnomaly && <><dt>Cookie signal</dt><dd>Invalid session or unexpected privileged cookie; value withheld</dd></>}
          {detail.value.roleChangeAttempt && <><dt>Role change signal</dt><dd>Role or privilege change parameter observed</dd></>}
          {detail.value.receivedAtMs !== undefined && <><dt>Collector received</dt><dd>{new Date(detail.value.receivedAtMs).toLocaleString()}</dd></>}
          {detail.value.serverTimeMs !== undefined && <><dt>Sensor timestamp</dt><dd>{new Date(detail.value.serverTimeMs).toLocaleString()}</dd></>}
          {detail.value.sensorSequenceGaps !== undefined && <><dt>Sensor sequence gaps</dt><dd>{detail.value.sensorSequenceGaps}</dd></>}
          {detail.value.eventsOutsideRetention !== undefined && <><dt>Events outside retention</dt><dd>{detail.value.eventsOutsideRetention}</dd></>}
        </dl><details className="live-detail-raw"><summary>All captured fields <span>{Object.keys(detail.value).length}</span></summary><pre>{JSON.stringify(detail.value, null, 2)}</pre></details>
        </> : <><span className={'live-severity ' + detail.value.severity.toLowerCase()}>{detail.value.severity}</span><p className="live-detail-evidence">{detail.value.evidence}</p><dl>{detail.value.techniqueName && <><dt>Technique / mapping</dt><dd>{detail.value.technique ? 'ATT&CK ' + detail.value.technique + ' · ' : ''}{detail.value.techniqueName}</dd></>}<dt>Observed source</dt><dd>{detail.value.source}</dd><dt>Occurrences</dt><dd>{detail.value.count}</dd><dt>First observed</dt><dd>{new Date(detail.value.firstMs).toLocaleString()}</dd><dt>Latest observed</dt><dd>{new Date(detail.value.lastMs).toLocaleString()}</dd></dl><FindingTriage key={detail.value.id} finding={detail.value} onSaved={triage => applyFindingUpdate({ ...detail.value, ...triage } as Finding)} /></>}
        {detail.type === 'finding' && <button className="live-evidence-action" type="button" onClick={() => void showFindingEvents(detail.value)}>View related events ({detail.value.eventIds.length})</button>}
        <p className="live-detail-note">{detail.type === 'finding' ? 'Open related events to inspect the observations behind this finding.' : detail.value.sourceSensor ? 'The observed source was recorded by the named local sensor.' : 'Container-only observations may show a Docker gateway address.'}</p>
      </aside>
    </div>}
  </div>
}
