import { useEffect, useMemo, useRef, useState } from 'react'
import './EndpointExposure.css'

type PostureCheck = {
  key: string
  title: string
  status: 'pass' | 'review' | 'unknown'
  severity: 'High' | 'Medium' | 'Info'
  observed: string
  expected: string
}

type InstalledApp = { name: string; version: string; publisher: string; source: string }
type EndpointInventory = {
  endpointId: string
  hostname: string
  osName: string
  osVersion: string
  osBuild: string
  observedAtMs: number
  installedApps: InstalledApp[]
  checks: PostureCheck[]
}
type ExposureVulnerability = {
  id: string
  aliases: string[]
  summary: string
  severity: 'Critical' | 'High' | 'Medium' | 'Low' | 'Unrated'
  cvss: number | null
  fixedVersion: string | null
}
type ExposurePackage = {
  name: string
  version: string
  ecosystem: string
  sourceFile: string
  vulnerabilities: ExposureVulnerability[]
}
type ExposureScan = {
  scanId: string
  endpointId: string | null
  scannedAtMs: number
  packageCount: number
  packages: ExposurePackage[]
}
type ExposureWorkspace = { inventories: EndpointInventory[]; scans: ExposureScan[] }
type VulnerablePackage = ExposurePackage & { vulnerability: ExposureVulnerability; key: string }
type JsonObject = Record<string, unknown>
type SoftwareRow = { key: string; name: string; version: string; publisher: string; source: string; vulnerabilities: number }

const EMPTY: ExposureWorkspace = { inventories: [], scans: [] }
const severityRank: Record<ExposureVulnerability['severity'], number> = { Critical: 0, High: 1, Medium: 2, Low: 3, Unrated: 4 }

function asObject(value: unknown): JsonObject | null {
  return value && typeof value === 'object' && !Array.isArray(value) ? value as JsonObject : null
}

function asArray(value: unknown): unknown[] { return Array.isArray(value) ? value : [] }
function asText(value: unknown): string { return typeof value === 'string' ? value : '' }
function cleanText(value: unknown, max: number): string {
  return asText(value).replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, max)
}
function pathName(value: string): string { return value.split(/[\\/]/).filter(Boolean).at(-1) ?? '' }
function timeLabel(value: number): string { return new Date(value).toLocaleString() }

function normalizeOsvReport(raw: unknown, endpointId: string | null, scanId: string): ExposureScan {
  const root = asObject(raw)
  if (!root) throw new Error('The file must contain an OSV-Scanner JSON report.')
  const packages = new Map<string, ExposurePackage>()
  const results = asArray(root.results)

  for (const resultValue of results) {
    const result = asObject(resultValue)
    const source = asObject(result?.source)
    const sourceFile = pathName(asText(source?.path))
    for (const packageValue of asArray(result?.packages)) {
      const packageResult = asObject(packageValue)
      const sourcePackage = asObject(packageResult?.package)
      const name = cleanText(sourcePackage?.name, 300)
      const version = cleanText(sourcePackage?.version, 120)
      const ecosystem = cleanText(sourcePackage?.ecosystem, 80)
      if (!name || !version || !ecosystem) continue
      const key = [ecosystem, name, version, sourceFile].join('\u0000')
      let packageRow = packages.get(key)
      if (!packageRow) {
        packageRow = { name, version, ecosystem, sourceFile, vulnerabilities: [] }
        packages.set(key, packageRow)
      }
      const seen = new Set(packageRow.vulnerabilities.map(vulnerability => vulnerability.id))
      for (const vulnerabilityValue of asArray(packageResult?.vulnerabilities)) {
        const vulnerability = asObject(vulnerabilityValue)
        const id = cleanText(vulnerability?.id, 80)
        if (!id || seen.has(id)) continue
        seen.add(id)
        const aliases = [...new Set(asArray(vulnerability?.aliases).map(alias => cleanText(alias, 80)).filter(Boolean))].slice(0, 24)
        const database = asObject(vulnerability?.database_specific)
        const ecosystemSpecific = asObject(vulnerability?.ecosystem_specific)
        const explicitSeverity = cleanText(database?.severity ?? ecosystemSpecific?.severity, 24).toLowerCase()
        const severityEntry = asArray(vulnerability?.severity).map(asObject).find(entry => entry && /cvss/i.test(asText(entry.type)))
        const scoreCandidate = vulnerability?.cvss ?? database?.cvss_score ?? severityEntry?.score
        const numericScore = typeof scoreCandidate === 'number' ? scoreCandidate : typeof scoreCandidate === 'string' && /^\d+(\.\d+)?$/.test(scoreCandidate) ? Number(scoreCandidate) : null
        const severity = explicitSeverity.includes('critical') ? 'Critical'
          : explicitSeverity.includes('high') ? 'High'
            : explicitSeverity.includes('moderate') || explicitSeverity.includes('medium') ? 'Medium'
              : explicitSeverity.includes('low') ? 'Low'
                : numericScore !== null && Number.isFinite(numericScore) ? numericScore >= 9 ? 'Critical' : numericScore >= 7 ? 'High' : numericScore >= 4 ? 'Medium' : 'Low'
                  : 'Unrated'
        const packageName = name.toLowerCase()
        const affected = asArray(vulnerability?.affected).map(asObject).filter(item => {
          const affectedPackage = asObject(item?.package)
          return asText(affectedPackage?.name).toLowerCase() === packageName
        })
        const fixedVersion = affected.flatMap(item => asArray(item?.ranges).map(asObject))
          .flatMap(range => asArray(range?.events).map(asObject))
          .map(event => cleanText(event?.fixed, 120)).find(Boolean) ?? null
        packageRow.vulnerabilities.push({
          id,
          aliases,
          summary: cleanText(vulnerability?.summary ?? vulnerability?.details, 3_000),
          severity,
          cvss: numericScore !== null && Number.isFinite(numericScore) && numericScore >= 0 && numericScore <= 10 ? numericScore : null,
          fixedVersion,
        })
      }
    }
  }

  if (!packages.size) throw new Error('No package records were found. Export OSV-Scanner JSON with --all-packages --format=json.')
  const packageRows = [...packages.values()]
  return { scanId, endpointId, scannedAtMs: Date.now(), packageCount: packageRows.length, packages: packageRows }
}

export default function EndpointExposure() {
  const [data, setData] = useState<ExposureWorkspace>(EMPTY)
  const [loading, setLoading] = useState(true)
  const [refreshing, setRefreshing] = useState(false)
  const [message, setMessage] = useState('')
  const [refreshKey, setRefreshKey] = useState(0)
  const [view, setView] = useState<'vulnerabilities' | 'software' | 'posture'>('vulnerabilities')
  const [search, setSearch] = useState('')
  const [severityFilter, setSeverityFilter] = useState('all')
  const [selectedEndpointId, setSelectedEndpointId] = useState('')
  const [selectedScanId, setSelectedScanId] = useState('')
  const [selectedItem, setSelectedItem] = useState('')
  const [importing, setImporting] = useState(false)
  const [collectorCopied, setCollectorCopied] = useState(false)
  const [installCopied, setInstallCopied] = useState(false)
  const [commandCopied, setCommandCopied] = useState(false)
  const fileInput = useRef<HTMLInputElement>(null)

  useEffect(() => {
    let active = true
    let inFlight = false
    const refresh = async () => {
      if (inFlight) return
      inFlight = true
      if (active) setRefreshing(true)
      try {
        const response = await fetch('/api/exposure', { cache: 'no-store' })
        if (!response.ok) throw new Error((await response.text()).slice(0, 180) || `Exposure endpoint returned ${response.status}`)
        const next = await response.json() as ExposureWorkspace
        if (!active) return
        setData(next)
        setMessage('')
        setSelectedEndpointId(current => current || next.inventories[0]?.endpointId || '')
        setSelectedScanId(current => current || next.scans[0]?.scanId || '')
      } catch (error) {
        if (active) setMessage(error instanceof Error ? error.message : 'Could not load endpoint exposure data.')
      } finally {
        inFlight = false
        if (active) { setLoading(false); setRefreshing(false) }
      }
    }
    void refresh()
    const timer = window.setInterval(() => void refresh(), 30_000)
    return () => { active = false; window.clearInterval(timer) }
  }, [refreshKey])

  const inventory = data.inventories.find(item => item.endpointId === selectedEndpointId) ?? data.inventories[0] ?? null
  const scan = data.scans.find(item => item.scanId === selectedScanId) ?? data.scans[0] ?? null
  const vulnerabilities = useMemo<VulnerablePackage[]>(() => (scan?.packages ?? []).flatMap(packageRow => packageRow.vulnerabilities.map(vulnerability => ({
    ...packageRow,
    vulnerability,
    key: [packageRow.ecosystem, packageRow.name, packageRow.version, vulnerability.id].join('|'),
  }))).sort((left, right) => severityRank[left.vulnerability.severity] - severityRank[right.vulnerability.severity] || left.name.localeCompare(right.name)), [scan])
  const softwareRows = useMemo<SoftwareRow[]>(() => {
    const rows: SoftwareRow[] = (inventory?.installedApps ?? []).map((app, index) => ({
      key: `${inventory?.endpointId}:installed:${index}:${app.name}:${app.version}`,
      name: app.name,
      version: app.version || 'Version not reported',
      publisher: app.publisher || 'Publisher not reported',
      source: app.source,
      vulnerabilities: 0,
    }))
    for (const packageRow of scan?.packages ?? []) rows.push({
      key: `${scan?.scanId}:package:${packageRow.ecosystem}:${packageRow.name}:${packageRow.version}:${packageRow.sourceFile}`,
      name: packageRow.name,
      version: packageRow.version,
      publisher: packageRow.ecosystem,
      source: packageRow.sourceFile || 'OSV-Scanner report',
      vulnerabilities: packageRow.vulnerabilities.length,
    })
    return rows.sort((left, right) => left.name.localeCompare(right.name))
  }, [inventory, scan])
  const checks = inventory?.checks ?? []
  const term = search.trim().toLowerCase()
  const visibleVulnerabilities = vulnerabilities.filter(item => {
    const searchable = [item.name, item.version, item.ecosystem, item.sourceFile, item.vulnerability.id, ...item.vulnerability.aliases, item.vulnerability.summary].join(' ').toLowerCase()
    return (!term || searchable.includes(term)) && (severityFilter === 'all' || item.vulnerability.severity.toLowerCase() === severityFilter)
  })
  const visibleSoftware = softwareRows.filter(item => !term || [item.name, item.version, item.publisher, item.source].join(' ').toLowerCase().includes(term))
  const visibleChecks = checks.filter(item => !term || [item.title, item.status, item.observed, item.expected].join(' ').toLowerCase().includes(term))
  const reviewChecks = checks.filter(check => check.status === 'review').length
  const criticalHigh = vulnerabilities.filter(item => item.vulnerability.severity === 'Critical' || item.vulnerability.severity === 'High').length
  const selectedVulnerability = vulnerabilities.find(item => item.key === selectedItem) ?? null
  const selectedSoftware = softwareRows.find(item => item.key === selectedItem) ?? null
  const selectedCheck = checks.find(item => item.key === selectedItem) ?? null
  const scannerInstallCommand = 'winget install --id Google.OSVScanner --exact --source winget'
  const scannerCommand = 'osv-scanner scan --all-packages --format=json --lockfile Cargo.lock --lockfile web/package-lock.json --output-file "$env:USERPROFILE\\Downloads\\authlens-osv-scan.json"'
  const collectorCommand = 'powershell.exe -ExecutionPolicy Bypass -File .\\scripts\\collect-endpoint-posture.ps1'

  async function copyText(value: string, setCopied: (value: boolean) => void) {
    try {
      await navigator.clipboard.writeText(value)
      setCopied(true)
      window.setTimeout(() => setCopied(false), 1800)
    } catch { setMessage('Clipboard access is unavailable. Select and copy the command shown.') }
  }

  async function importScan(event: React.ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0]
    event.target.value = ''
    if (!file) return
    if (file.size > 5 * 1024 * 1024) { setMessage('Choose an OSV-Scanner JSON report smaller than 5 MB.'); return }
    setImporting(true)
    setMessage('')
    try {
      const text = (await file.text()).replace(/^\uFEFF/, '')
      const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text))
      const scanId = 'osv-' + [...new Uint8Array(digest)].map(byte => byte.toString(16).padStart(2, '0')).join('')
      const report = normalizeOsvReport(JSON.parse(text) as unknown, selectedEndpointId || inventory?.endpointId || null, scanId)
      const response = await fetch('/api/exposure/scans', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(report),
      })
      if (!response.ok) throw new Error((await response.text()).slice(0, 220) || `Report import returned ${response.status}`)
      const saved = await response.json() as ExposureScan
      setSelectedScanId(saved.scanId)
      setData(current => ({ ...current, scans: [saved, ...current.scans.filter(item => item.scanId !== saved.scanId)].sort((left, right) => right.scannedAtMs - left.scannedAtMs).slice(0, 50) }))
      setView('vulnerabilities')
      setSelectedItem('')
      setMessage(`Imported ${saved.packageCount.toLocaleString()} dependency records and ${saved.packages.reduce((sum, item) => sum + item.vulnerabilities.length, 0).toLocaleString()} vulnerability matches.`)
    } catch (error) {
      setMessage(error instanceof Error ? error.message : 'Could not import the scan report.')
    } finally { setImporting(false) }
  }

  return <section className="endpoint-exposure" aria-label="Endpoint vulnerability inventory and security posture">
    <div className="exposure-metrics" aria-label="Exposure summary">
      <div><span>Endpoints inventoried</span><strong>{data.inventories.length}</strong><small>{inventory ? `${inventory.hostname} · ${inventory.osName}` : 'No endpoint report received'}</small></div>
      <div><span>Installed applications</span><strong>{inventory?.installedApps.length.toLocaleString() ?? '0'}</strong><small>{inventory ? `Updated ${timeLabel(inventory.observedAtMs)}` : 'Run the local inventory collector'}</small></div>
      <div className={criticalHigh ? 'is-critical' : ''}><span>High-risk dependencies</span><strong>{scan ? criticalHigh.toLocaleString() : '—'}</strong><small>{scan ? `${vulnerabilities.length.toLocaleString()} matches in selected scan` : 'Import an OSV-Scanner report'}</small></div>
      <div className={reviewChecks ? 'is-review' : ''}><span>Posture checks to review</span><strong>{reviewChecks}</strong><small>{inventory ? `${checks.length} checks reported` : 'No configuration checks yet'}</small></div>
    </div>

    <div className="exposure-context live-panel">
      <div className="exposure-device">
        <span className="live-kicker">LOCAL ENDPOINT</span>
        {data.inventories.length > 1 ? <select aria-label="Select endpoint inventory" value={inventory?.endpointId ?? ''} onChange={event => setSelectedEndpointId(event.target.value)}>{data.inventories.map(item => <option key={item.endpointId} value={item.endpointId}>{item.hostname} · {item.osBuild}</option>)}</select> : <strong>{inventory?.hostname ?? 'Waiting for Windows inventory'}</strong>}
        <small>{inventory ? `${inventory.osName} · ${inventory.osVersion} · build ${inventory.osBuild}` : 'The collector reads installed-app metadata and selected security settings only.'}</small>
      </div>
      <div className="exposure-context-actions">
        {data.scans.length > 0 && <label className="exposure-scan-select">Dependency scan<select aria-label="Selected dependency scan" value={scan?.scanId ?? ''} onChange={event => { setSelectedScanId(event.target.value); setSelectedItem('') }}>{data.scans.map(item => <option key={item.scanId} value={item.scanId}>{timeLabel(item.scannedAtMs)} · {item.packageCount.toLocaleString()} packages</option>)}</select></label>}
        <button type="button" onClick={() => setRefreshKey(value => value + 1)} disabled={refreshing}>{refreshing ? 'Refreshing…' : 'Refresh data'}</button>
        <label className="exposure-import-button">{importing ? 'Importing…' : 'Import OSV report'}<input ref={fileInput} type="file" accept="application/json,.json" onChange={event => void importScan(event)} disabled={importing} /></label>
      </div>
    </div>

    {message && <p className="exposure-message" role="status">{message}</p>}
    {loading && !message ? <section className="live-panel exposure-loading" role="status">Loading endpoint inventory…</section> : <div className="exposure-layout">
      <section className="live-panel exposure-browser" aria-labelledby="exposure-browser-title">
        <div className="live-panel-heading"><div><span className="live-kicker">EXPOSURE REVIEW</span><h2 id="exposure-browser-title">{view === 'vulnerabilities' ? 'Vulnerability matches' : view === 'software' ? 'Software inventory' : 'Security configuration'}</h2></div><span>{view === 'vulnerabilities' ? `${visibleVulnerabilities.length} shown · ${vulnerabilities.length} in scan` : view === 'software' ? `${visibleSoftware.length} shown · ${softwareRows.length} inventoried` : `${visibleChecks.length} shown · ${checks.length} checks`}</span></div>
        <div className="exposure-tabs" role="tablist" aria-label="Exposure data type">
          <button type="button" role="tab" aria-selected={view === 'vulnerabilities'} onClick={() => { setView('vulnerabilities'); setSelectedItem('') }}>Vulnerabilities <span>{vulnerabilities.length}</span></button>
          <button type="button" role="tab" aria-selected={view === 'software'} onClick={() => { setView('software'); setSelectedItem('') }}>Software <span>{softwareRows.length}</span></button>
          <button type="button" role="tab" aria-selected={view === 'posture'} onClick={() => { setView('posture'); setSelectedItem('') }}>Posture checks <span>{checks.length}</span></button>
        </div>
        <div className="exposure-filters">
          <label className="exposure-search"><span aria-hidden="true">⌕</span><input value={search} onChange={event => setSearch(event.target.value)} placeholder={view === 'vulnerabilities' ? 'Search package, CVE, ecosystem, or advisory' : view === 'software' ? 'Search installed apps and packages' : 'Search checks or observed state'} aria-label="Filter exposure data" /></label>
          {view === 'vulnerabilities' && <select aria-label="Filter vulnerability severity" value={severityFilter} onChange={event => setSeverityFilter(event.target.value)}><option value="all">All severities</option><option value="critical">Critical</option><option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option><option value="unrated">Unrated</option></select>}
        </div>
        {view === 'vulnerabilities' && <div className="exposure-results" role="list" aria-label="Vulnerability matches">
          {visibleVulnerabilities.map(item => <button className={'exposure-row exposure-vulnerability-row ' + (selectedItem === item.key ? 'is-selected' : '')} key={item.key} type="button" role="listitem" aria-pressed={selectedItem === item.key} onClick={() => setSelectedItem(item.key)}>
            <span className={'exposure-severity is-' + item.vulnerability.severity.toLowerCase()}>{item.vulnerability.severity}</span><span className="exposure-row-primary"><strong>{item.vulnerability.aliases.find(alias => alias.startsWith('CVE-')) ?? item.vulnerability.id}</strong><small>{item.name} · {item.version} · {item.ecosystem}</small></span><span className="exposure-row-fix">{item.vulnerability.fixedVersion ? `Fix ${item.vulnerability.fixedVersion}` : 'No fix listed'}</span><span className="exposure-row-source">{item.sourceFile || 'OSV-Scanner'}</span>
          </button>)}
          {!visibleVulnerabilities.length && <div className="exposure-empty"><strong>{!scan ? 'No vulnerability scan imported' : vulnerabilities.length ? 'No matches for these filters' : 'No known vulnerabilities in this scan'}</strong><p>{!scan ? 'Import an OSV-Scanner JSON report to review dependency findings. Windows application names are not guessed against CVE records.' : vulnerabilities.length ? 'Change the severity or search filters to see other results.' : 'This result means the selected report contained no OSV-Scanner matches; it is not a guarantee that all installed software is vulnerability-free.'}</p>{!scan && <button type="button" className="exposure-primary-button" onClick={() => fileInput.current?.click()}>Choose OSV report</button>}</div>}
        </div>}
        {view === 'software' && <div className="exposure-results" role="list" aria-label="Software inventory">
          {visibleSoftware.map(item => <button className={'exposure-row exposure-software-row ' + (selectedItem === item.key ? 'is-selected' : '')} key={item.key} type="button" role="listitem" aria-pressed={selectedItem === item.key} onClick={() => setSelectedItem(item.key)}><span className="exposure-software-mark">SW</span><span className="exposure-row-primary"><strong>{item.name}</strong><small>{item.publisher}</small></span><span>{item.version}</span><span>{item.vulnerabilities ? `${item.vulnerabilities} matches` : 'Inventory only'}</span><span className="exposure-row-source">{item.source || '—'}</span></button>)}
          {!visibleSoftware.length && <div className="exposure-empty"><strong>{softwareRows.length ? 'No software matches this search' : 'No software inventory received'}</strong><p>Run the local collector for installed Windows applications. An imported OSV report adds dependency components from project lockfiles.</p></div>}
        </div>}
        {view === 'posture' && <div className="exposure-results exposure-check-results" role="list" aria-label="Security configuration checks">
          {visibleChecks.map(check => <button className={'exposure-row exposure-check-row ' + (selectedItem === check.key ? 'is-selected' : '')} key={check.key} type="button" role="listitem" aria-pressed={selectedItem === check.key} onClick={() => setSelectedItem(check.key)}><span className={'exposure-check-status is-' + check.status}>{check.status === 'pass' ? 'Pass' : check.status === 'review' ? 'Review' : 'Unknown'}</span><span className="exposure-row-primary"><strong>{check.title}</strong><small>{check.observed}</small></span><span className={'exposure-severity is-' + check.severity.toLowerCase()}>{check.severity}</span><span>{check.expected}</span></button>)}
          {!visibleChecks.length && <div className="exposure-empty"><strong>{checks.length ? 'No checks match this search' : 'No posture checks received'}</strong><p>Run the Windows collector to report firewall and Microsoft Defender status. Checks that cannot be read are shown as unknown, not as a pass.</p></div>}
        </div>}
      </section>

      <aside className="live-panel exposure-details" aria-label="Selected exposure details">
        <div className="live-panel-heading"><div><span className="live-kicker">DETAILS & EVIDENCE</span><h2>{selectedVulnerability ? 'Vulnerability detail' : selectedSoftware ? 'Software detail' : selectedCheck ? 'Check detail' : 'Inventory status'}</h2></div></div>
        {selectedVulnerability ? <div className="exposure-detail-body">
          <span className={'exposure-severity is-' + selectedVulnerability.vulnerability.severity.toLowerCase()}>{selectedVulnerability.vulnerability.severity}{selectedVulnerability.vulnerability.cvss !== null ? ` · CVSS ${selectedVulnerability.vulnerability.cvss.toFixed(1)}` : ''}</span>
          <h3>{selectedVulnerability.vulnerability.aliases.find(alias => alias.startsWith('CVE-')) ?? selectedVulnerability.vulnerability.id}</h3>
          <p className="exposure-detail-summary">{selectedVulnerability.vulnerability.summary || 'The advisory does not include a summary in this report.'}</p>
          <dl><dt>Package</dt><dd>{selectedVulnerability.name}</dd><dt>Installed version</dt><dd>{selectedVulnerability.version}</dd><dt>Ecosystem</dt><dd>{selectedVulnerability.ecosystem}</dd><dt>Fixed version</dt><dd>{selectedVulnerability.vulnerability.fixedVersion ?? 'No fixed version listed'}</dd><dt>Source file</dt><dd>{selectedVulnerability.sourceFile || 'OSV-Scanner report'}</dd><dt>Advisory ID</dt><dd>{selectedVulnerability.vulnerability.id}</dd></dl>
          <a className="exposure-advisory-link" href={`https://osv.dev/vulnerability/${encodeURIComponent(selectedVulnerability.vulnerability.id)}`} target="_blank" rel="noreferrer">Open OSV advisory ↗</a>
        </div> : selectedSoftware ? <div className="exposure-detail-body"><span className="live-kicker">INVENTORY RECORD</span><h3>{selectedSoftware.name}</h3><dl><dt>Version</dt><dd>{selectedSoftware.version}</dd><dt>Publisher / ecosystem</dt><dd>{selectedSoftware.publisher}</dd><dt>Collected from</dt><dd>{selectedSoftware.source || 'Unknown'}</dd><dt>Vulnerability matches</dt><dd>{selectedSoftware.vulnerabilities}</dd><dt>Endpoint</dt><dd>{inventory?.hostname ?? 'Not associated'}</dd></dl><p className="exposure-detail-note">Installed application metadata is inventoried separately from dependency vulnerability matches. A name-only match is never treated as a CVE.</p></div>
          : selectedCheck ? <div className="exposure-detail-body"><span className={'exposure-check-status is-' + selectedCheck.status}>{selectedCheck.status === 'pass' ? 'Pass' : selectedCheck.status === 'review' ? 'Review' : 'Unknown'}</span><h3>{selectedCheck.title}</h3><dl><dt>Observed state</dt><dd>{selectedCheck.observed || 'Not reported'}</dd><dt>Expected state</dt><dd>{selectedCheck.expected}</dd><dt>Assessment</dt><dd>{selectedCheck.status === 'unknown' ? 'Could not be read by the collector' : selectedCheck.status === 'review' ? 'Requires analyst review' : 'Matches the local check expectation'}</dd><dt>Endpoint</dt><dd>{inventory?.hostname ?? 'Not associated'}</dd></dl><p className="exposure-detail-note">These local posture checks are investigation signals. AuthLens does not change the endpoint configuration.</p></div>
            : <div className="exposure-detail-body exposure-inventory-summary">
              {inventory ? <><span className="exposure-check-status is-pass">Inventory received</span><h3>{inventory.hostname}</h3><p>{inventory.osName}</p><dl><dt>OS version</dt><dd>{inventory.osVersion}</dd><dt>Build</dt><dd>{inventory.osBuild}</dd><dt>Last inventory</dt><dd>{timeLabel(inventory.observedAtMs)}</dd><dt>Installed apps</dt><dd>{inventory.installedApps.length.toLocaleString()}</dd><dt>Configuration checks</dt><dd>{checks.length}</dd></dl></> : <><span className="live-kicker">FIRST COLLECTION</span><h3>Start with the local host inventory</h3><p>The collector reads registry application metadata, firewall profiles, and Defender status. It does not install an agent or change system settings.</p><div className="exposure-command"><code>{collectorCommand}</code><button type="button" onClick={() => void copyText(collectorCommand, setCollectorCopied)}>{collectorCopied ? 'Copied' : 'Copy command'}</button></div><p className="exposure-privacy-note">The collector sends host name, Windows version/build, installed app names/versions/publishers, and selected check results to this local monitor. A truncated SHA-256 machine identifier is used to update the same device record.</p></>}
              <div className="exposure-scan-help"><span className="live-kicker">DEPENDENCY SCAN</span><p>Install OSV-Scanner, then open a new PowerShell window. Run the scan from the AuthLens project folder and import the JSON report.</p><div className="exposure-command"><code>{scannerInstallCommand}</code><button type="button" onClick={() => void copyText(scannerInstallCommand, setInstallCopied)}>{installCopied ? 'Copied' : 'Copy install command'}</button></div><div className="exposure-command"><code>{scannerCommand}</code><button type="button" onClick={() => void copyText(scannerCommand, setCommandCopied)}>{commandCopied ? 'Copied' : 'Copy scan command'}</button></div><a href="https://google.github.io/osv-scanner/output/" target="_blank" rel="noreferrer">OSV-Scanner report format ↗</a></div>
            </div>}
      </aside>
    </div>}
  </section>
}
