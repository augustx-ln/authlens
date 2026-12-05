import { useEffect, useMemo, useState } from 'react'
import './SystemHealth.css'

type Sensor = { name: string; sensorSessionId: string; source: string; eventCount: number; firstSequence: number; lastSequence: number; sequenceGaps: number; lastSeenMs: number; status: 'active' | 'quiet' | 'stale' }
type Asset = { address: string; roles: string; eventCount: number; firstSeenMs: number; lastSeenMs: number; protocols: string }
type SensorHeartbeat = { sensor: string; receivedMs: number; pendingBatches?: number; oldestQueuedMs?: number; readErrors?: number }
type Health = { sensors: Sensor[]; assets: Asset[]; archiveErrors: number; activeSessionId: string; sensorHeartbeats?: SensorHeartbeat[]; expectSensors?: boolean }
type SensorFilter = 'all' | Sensor['status']

const observedAt = (value: number) => new Date(value).toLocaleString()
const filters: SensorFilter[] = ['all', 'active', 'quiet', 'stale']

export default function SystemHealth() {
  const [health, setHealth] = useState<Health | null>(null)
  const [message, setMessage] = useState('')
  const [checking, setChecking] = useState(false)
  const [updatedAt, setUpdatedAt] = useState<number | null>(null)
  const [refreshToken, setRefreshToken] = useState(0)
  const [sensorFilter, setSensorFilter] = useState<SensorFilter>('all')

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
      <div className="live-panel-heading"><div><span className="live-kicker">ASSET INVENTORY</span><h2 id="asset-inventory-title">Observed network identities</h2></div><span>{health.assets.length} addresses · all archived captures</span></div>
      <div className="system-assets-scroll"><table><thead><tr><th>Address</th><th>Observed as</th><th>Protocols</th><th>Events</th><th>First seen</th><th>Last seen</th></tr></thead><tbody>{health.assets.map(asset => <tr key={asset.address}><td><strong>{asset.address}</strong></td><td>{asset.roles.replaceAll(',', ', ')}</td><td>{asset.protocols.replaceAll(',', ', ') || '—'}</td><td>{asset.eventCount.toLocaleString()}</td><td>{observedAt(asset.firstSeenMs)}</td><td>{observedAt(asset.lastSeenMs)}</td></tr>)}</tbody></table></div>
    </section>
  </div>
}
