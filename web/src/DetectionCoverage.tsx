import RuleSettings from './RuleSettings.tsx'
import SystemHealth from './SystemHealth.tsx'
import './DetectionCoverage.css'

export default function DetectionCoverage() {
  return <section className="detection-coverage" aria-label="Detection rules, sensor health, and observed assets">
    <SystemHealth />
    <RuleSettings />
  </section>
}
