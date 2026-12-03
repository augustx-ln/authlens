const MINUTE = 60_000

export type ActivityBucket = {
  atMs: number
  http: number
  tcp: number
  icmp: number
  host: number
  network: number
  dns: number
  findings: number
}

export function activityBuckets(
  events: { atMs: number; kind: 'http' | 'connection' | 'icmp' | 'host' | 'network' | 'dns' }[],
  findings: { lastMs: number }[],
  now: number,
  minutes = 15,
): ActivityBucket[] {
  const start = Math.floor(now / MINUTE) * MINUTE - (minutes - 1) * MINUTE
  const buckets = Array.from({ length: minutes }, (_, index) => ({
    atMs: start + index * MINUTE,
    http: 0,
    tcp: 0,
    icmp: 0,
    host: 0,
    network: 0,
    dns: 0,
    findings: 0,
  }))

  for (const event of events) {
    const index = Math.floor((event.atMs - start) / MINUTE)
    if (index >= 0 && index < minutes) buckets[index][event.kind === 'http' ? 'http' : event.kind === 'icmp' ? 'icmp' : event.kind === 'host' ? 'host' : event.kind === 'network' ? 'network' : event.kind === 'dns' ? 'dns' : 'tcp']++
  }
  for (const finding of findings) {
    const index = Math.floor((finding.lastMs - start) / MINUTE)
    if (index >= 0 && index < minutes) buckets[index].findings++
  }
  return buckets
}
