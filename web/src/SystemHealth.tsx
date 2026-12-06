import { useEffect, useMemo, useState } from 'react'
import { activityLabel } from './liveActivity.ts'
import './SystemHealth.css'

type Sensor = { name: string; sensorSessionId: string; source: string; eventCount: number; firstSequence: number; lastSequence: number; sequenceGaps: number; lastSeenMs: number; status: 'active' | 'quiet' | 'stale' }
type Asset = { address: string; roles: string; eventCount: number; firstSeenMs: number; lastSeenMs: number; protocols: string }
type SensorHeartbeat = { sensor: string; receivedMs: number; pendingBatches?: number; oldestQueuedMs?: number; readErrors?: number }
type ObservedEndpoint = { id: string; address: string; lastSeenMs: number }
type Health = { sensors: Sensor[]; assets: Asset[]; endpoints?: ObservedEndpoint[]; archiveErrors: number; activeSessionId: string; sensorHeartbeats?: SensorHeartbeat[]; expectSensors?: boolean }
type SensorFilter = 'all' | Sensor['status']

const observedAt = (value: number) => new Date(value).toLocaleString()
const filters: SensorFilter[] = ['all', 'active', 'quiet', 'stale']

type EndpointEvent = { sequence: number; atMs: number; kind: string; detail: string; action?: string; source: string; destinationIp?: string; actor?: string; outcome?: string; reason?: string }
type EndpointPage = { events: EndpointEvent[]; hasMore: boolean }

function EndpointTimeline({ endpoint }: { endpoint: ObservedEndpoint }) {
  const [mode, setMode] = useState<'host' | 'network'>('host')
  const [before, setBefore] = useState<number>()
  const [refresh, setRefresh] = useState(0)
  const [result, setResult] = useState<EndpointPage | string | null>(null)
  const filter = mode === 'host' ? endpoint.id : endpoint.address

  useEffect(() => {
    const controller = new AbortController()
    const params = new URLSearchParams({ allSessions: 'true', limit: '30' })
    params.set(mode === 'host' ? 'endpointId' : 'flowAddress', filter)
    if (before != null) params.set('before', String(before))
    void fetch(`/api/events?${params}`, { cache: 'no-store', signal: controller.signal })
      .then(response => {
        if (!response.ok) throw new Error(`Could not load the timeline (HTTP ${response.status}).`)
        return response.json() as Promise<EndpointPage>
      })
      .then(page => { if (!controller.signal.aborted) setResult(page) })
      .catch(error => { if (!controller.signal.aborted) setResult(error.message) })
    return () => controller.abort()
  }, [before, filter, mode, refresh])

  const page = typeof result === 'string' ? null : result

  return <>
    <div className="system-sensor-controls system-endpoint-controls">
      <div className="system-sensor-filters" role="group" aria-label="Endpoint evidence">
        <button type="button" aria-pressed={mode === 'host'} onClick={() => { if (mode !== 'host') { setMode('host'); setBefore(undefined); setResult(null) } }}>Host events</button>
        <button type="button" aria-pressed={mode === 'network'} onClick={() => { if (mode !== 'network') { setMode('network'); setBefore(undefined); setResult(null) } }}>Network at {endpoint.address}</button>
      </div>
      <div className="system-sensor-filters" role="group" aria-label="Timeline pages">
        <button type="button" onClick={() => { setBefore(undefined); setResult(null); setRefresh(value => value + 1) }}>Newest</button>
        {page?.hasMore && <button type="button" onClick={() => { setBefore(page.events.at(-1)?.sequence); setResult(null) }}>Older</button>}
      </div>
    </div>
    <div className="system-assets-scroll system-endpoint-events">
      {typeof result === 'string' || !page?.events.length
        ? <p className="system-health-empty" role="status">{result === null ? 'Loading endpoint timeline…' : typeof result === 'string' ? result : 'No archived events match this view.'}</p>
        : page.events.map(event => <details key={event.sequence}>
          <summary><time>{observedAt(event.atMs)}</time><strong>{activityLabel(event)}</strong><span>{event.actor || event.source}</span><span>{event.outcome || `#${event.sequence}`}</span></summary>
          <div className="system-endpoint-event-detail"><span>{event.source}{event.destinationIp && ` → ${event.destinationIp}`} · #{event.sequence}</span><p>{event.detail}</p>{event.reason && <p>{event.reason}</p>}</div>
        </details>)}
    </div>
  </>
}

export default function SystemHealth() {
  const [health, setHealth] = useState<Health | null>(null)
  const [message, setMessage] = useState('')
  const [checking, setChecking] = useState(false)
  const [updatedAt, setUpdatedAt] = useState<number | null>(null)
  const [refreshToken, setRefreshToken] = useState(0)
  const [sensorFilter, setSensorFilter] = useState<SensorFilter>('all')
  const [endpointId, setEndpointId] = useState('')

  useEffect(() => {
    let active = true
    let inFlight = false

    async function refresh() {
      if (inFlight) return
      inFlight = true
      if (active) setChecking(true)
      try {
        const response = await fetch('/api/health', { cache: 'no-store' })
        if (!response.ok) throw new Error((await response.text()).slice(0, 200) || `Health endpoint returned ${response.status}`)
        const data = await response.json() as Health
        if (active) {
          setHealth(data)
          setMessage('')
          setUpdatedAt(Date.now())
        }
      } catch (error) {
        if (active) setMessage(error instanceof Error ? error.message : 'Could not load sensor health.')
      } finally {
        inFlight = false
        if (active) setChecking(false)
      }
    }

    void refresh()
    const timer = window.setInterval(() => void refresh(), 15_000)
    return () => { active = false; window.clearInterval(timer) }
  }, [refreshToken])

  const counts = useMemo(() => ({
    active: health?.sensors.filter(sensor => sensor.status === 'active').length ?? 0,
    quiet: health?.sensors.filter(sensor => sensor.status === 'quiet').length ?? 0,
    stale: health?.sensors.filter(sensor => sensor.status === 'stale').length ?? 0,
  }), [health])
  const visibleSensors = useMemo(() => sensorFilter === 'all'
    ? health?.sensors ?? []
    : health?.sensors.filter(sensor => sensor.status === sensorFilter) ?? [], [health, sensorFilter])
  const gaps = health?.sensors.reduce((sum, sensor) => sum + sensor.sequenceGaps, 0) ?? 0

  if (!health) return <div className="system-health">
    <section className="live-panel system-health-loading">
      <p className="system-health-message" role="status">{message || 'Loading sensor and asset state…'}</p>
      {message && <button type="button" onClick={() => setRefreshToken(value => value + 1)}>Retry</button>}
    </section>
  </div>

  const sensorCount = health.sensors.length
  const endpoint = health.endpoints?.find(item => item.id === endpointId)
  const lastChecked = updatedAt ? new Date(updatedAt).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit', second: '2-digit' }) : '—'

  return <div className="system-health">
    <div className="system-health-metrics">
      <div className={counts.active === 0 && sensorCount > 0 ? 'is-warning' : ''}><span>Active sensors</span><strong>{counts.active}</strong><small>{sensorCount} known · {counts.quiet} quiet · {counts.stale} stale</small></div>
      <div><span>Observed assets</span><strong>{health.assets.length}</strong><small>Across archived captures</small></div>
      <div className={gaps ? 'is-warning' : ''}><span>Sequence gaps</span><strong>{gaps.toLocaleString()}</strong><small>Across archived captures</small></div>
      <div className={health.archiveErrors ? 'is-warning' : ''}><span>Archive errors</span><strong>{health.archiveErrors.toLocaleString()}</strong><small>Current monitor · capture {health.activeSessionId.slice(0, 12)}</small></div>
    </div>

    <section className="live-panel system-sensors" aria-labelledby="sensor-health-title">
      <div className="live-panel-heading">
        <div><span className="live-kicker">COLLECTOR HEALTH</span><h2 id="sensor-health-title">Telemetry sensors</h2></div>
        <div className="system-sensor-refresh"><span role="status">{message || (checking ? `Checking · last update ${lastChecked}` : `Updated ${lastChecked}`)}</span><button type="button" onClick={() => setRefreshToken(value => value + 1)} disabled={checking}>{checking ? 'Refreshing…' : 'Refresh'}</button></div>
      </div>
      {message && <p className="system-health-notice" role="status">Showing the last successful health snapshot. {message}</p>}
      {health.expectSensors && <div className="system-health-notice" aria-label="Collector heartbeats">
        {([['vmnet8', 'VMnet8'], ['windows-events', 'Windows events']] as const).map(([id, label]) => {
          const heartbeat = health.sensorHeartbeats?.find(item => item.sensor === id)
          const stale = !heartbeat || (updatedAt ?? 0) - heartbeat.receivedMs > 60_000
          return <div key={id}>
            <strong>{label}</strong> · {stale ? 'Heartbeat overdue' : 'Heartbeat ' + observedAt(heartbeat.receivedMs)}
            {heartbeat?.pendingBatches != null && <> · {heartbeat.pendingBatches} queued batches</>}
            {heartbeat?.oldestQueuedMs != null && <> · Oldest queued observation {observedAt(heartbeat.oldestQueuedMs)}</>}
            {Boolean(heartbeat?.readErrors) && <> · {heartbeat?.readErrors} channel read errors</>}
          </div>
        })}
      </div>}
      <div className="system-sensor-controls">
        <div className="system-sensor-filters" role="group" aria-label="Filter sensors by status">
          {filters.map(filter => {
            const count = filter === 'all' ? sensorCount : counts[filter]
            const label = filter === 'all' ? 'All' : filter[0].toUpperCase() + filter.slice(1)
            return <button key={filter} type="button" aria-pressed={sensorFilter === filter} onClick={() => setSensorFilter(filter)}>{label}<span>{count}</span></button>
          })}
        </div>
        <span>{visibleSensors.length} of {sensorCount} · archived sensor identities</span>
      </div>
      <div className="system-sensor-list">
        {visibleSensors.length ? <table>
          <thead><tr><th>Sensor</th><th>Last source</th><th>Events</th><th>Last telemetry</th><th>Sequence</th><th>Gaps</th></tr></thead>
          <tbody>{visibleSensors.map(sensor => <tr key={sensor.sensorSessionId}>
            <td><div className="system-sensor-name"><span className={`system-sensor-status is-${sensor.status}`}><i />{sensor.status}</span><strong>{sensor.name}</strong><code>{sensor.sensorSessionId.slice(0, 12)}</code></div></td>
            <td>{sensor.source || '—'}</td>
            <td>{sensor.eventCount.toLocaleString()}</td>
            <td>{observedAt(sensor.lastSeenMs)}</td>
            <td>{sensor.firstSequence.toLocaleString()}–{sensor.lastSequence.toLocaleString()}</td>
            <td className={sensor.sequenceGaps ? 'has-gaps' : ''}>{sensor.sequenceGaps.toLocaleString()}</td>
          </tr>)}</tbody>
        </table> : <p className="system-health-empty">No {sensorFilter === 'all' ? '' : `${sensorFilter} `}sensor identities in archived captures.</p>}
      </div>
    </section>

    <section className="live-panel system-assets" aria-labelledby="asset-inventory-title">
      <div className="live-panel-heading"><div><span className="live-kicker">ASSET INVENTORY</span><h2 id="asset-inventory-title">{endpoint ? endpoint.id : 'Observed network identities'}</h2></div>
        {Boolean(health.endpoints?.length) ? <select className="system-endpoint-picker" aria-label="Browse monitored endpoints" value={endpoint?.id ?? ''} onChange={event => setEndpointId(event.target.value)}>
          <option value="">All network identities</option>{health.endpoints?.map(item => <option key={item.id} value={item.id}>{item.id} · {item.address}</option>)}
        </select> : <span>{health.assets.length} addresses · all archived captures</span>}
      </div>
      {endpoint ? <EndpointTimeline key={`${endpoint.id}:${endpoint.address}`} endpoint={endpoint} />
        : <div className="system-assets-scroll"><table><thead><tr><th>Address</th><th>Observed as</th><th>Protocols</th><th>Events</th><th>First seen</th><th>Last seen</th></tr></thead><tbody>{health.assets.map(asset => <tr key={asset.address}><td><strong>{asset.address}</strong></td><td>{asset.roles.replaceAll(',', ', ')}</td><td>{asset.protocols.replaceAll(',', ', ') || '—'}</td><td>{asset.eventCount.toLocaleString()}</td><td>{observedAt(asset.firstSeenMs)}</td><td>{observedAt(asset.lastSeenMs)}</td></tr>)}</tbody></table></div>}
    </section>
  </div>
}
