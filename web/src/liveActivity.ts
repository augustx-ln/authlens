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

const actionLabels: Record<string, string> = {
  login_page_view: 'Sign-in page viewed', login_failed: 'Failed sign-in', login_success: 'Successful sign-in',
  csrf_validation_failed: 'CSRF token validation failed',
  session_cookie_tampering: 'Possible session-cookie tampering', role_change_attempt: 'Privileged-role field attempt',
  authentication_required: 'Sign-in required', account_overview_redirect: 'Account overview opened',
  account_lookup_failed: 'Account lookup failed', statement_view: 'Statement viewed',
  cross_account_read: 'Cross-account statement read', admin_dashboard_view: 'Admin workspace viewed',
  authorization_denied: 'Access denied', page_not_found: 'Unknown page requested',
  admin_export: 'Customer accounts exported', money_transfer: 'Money transfer posted',
  transfer_rejected: 'Money transfer rejected', logout: 'Signed out',
  unsupported_method: 'Unsupported method rejected', invalid_request: 'Invalid request rejected',
  proxy_upstream_failure: 'Bank backend failed to respond',
  proxy_request_rejected: 'Request rejected at VMnet8 proxy',
  proxy_slow_response: 'Slow proxied HTTP transaction',
  icmp_echo_request_blocked: 'Blocked ICMP echo request', icmp_echo_reply_blocked: 'Blocked ICMP echo reply',
  icmp_echo_request_allowed: 'Allowed ICMP echo request', icmp_echo_reply_allowed: 'Allowed ICMP echo reply',
  atomic_test_execution: 'Atomic Red Team test observed',
  powershell_encoded_command: 'Encoded PowerShell command pattern',
  powershell_download_cradle: 'PowerShell download cradle pattern',
  powershell_defense_evasion: 'PowerShell Defender preference change',
  powershell_log_clear: 'PowerShell event-log clearing pattern',
  windows_account_created: 'Windows account created',
  windows_privileged_group_member_added: 'Windows group membership changed',
  windows_scheduled_task_created: 'Windows scheduled task created',
  windows_log_cleared: 'Windows security log cleared',
  windows_eventlog_disabled: 'Windows Event Log configuration changed',
  ssh_login_failed: 'Failed SSH sign-in', ssh_login_succeeded: 'Successful SSH sign-in',
  network_flow: 'Network flow observed', dns_query: 'DNS query observed',
  dns_request_flow: 'DNS query flow observed', dns_reply_flow: 'DNS reply observed',
  http_request_observed: 'HTTP request observed',
  http_response_observed: 'HTTP response observed',
  smtp_vrfy_observed: 'SMTP VRFY request',
  smtp_expn_observed: 'SMTP EXPN request',
  smtp_reply_observed: 'SMTP reply observed',
  irc_welcome_observed: 'IRC welcome observed',
  vnc_greeting_observed: 'VNC server greeting observed',
  mysql_greeting_observed: 'MySQL server greeting observed',
  smb_negotiate_observed: 'SMB negotiation requested',
  rpc_program_lookup_observed: 'RPC program lookup requested',
  rpc_program_list_observed: 'RPC program list requested',
  nfs_export_list_observed: 'NFS export list requested',
  icmp_destination_unreachable_allowed: 'Allowed ICMP destination unreachable',
  icmp_time_exceeded_allowed: 'Allowed ICMP time exceeded', icmp_packet_allowed: 'Allowed ICMP packet',
  icmp_destination_unreachable_blocked: 'Blocked ICMP destination unreachable',
  icmp_time_exceeded_blocked: 'Blocked ICMP time exceeded', icmp_packet_blocked: 'Blocked ICMP packet',
}

export function activityLabel(event: { action?: string; detail: string }) {
  return event.action ? actionLabels[event.action] ?? event.action : event.detail
}

const serviceTypes: Record<string, string> = {
  http_request_observed: 'HTTP', http_response_observed: 'HTTP',
  smtp_vrfy_observed: 'SMTP', smtp_expn_observed: 'SMTP', smtp_reply_observed: 'SMTP',
  irc_welcome_observed: 'IRC', vnc_greeting_observed: 'VNC', mysql_greeting_observed: 'MySQL',
  smb_negotiate_observed: 'SMB',
  rpc_program_lookup_observed: 'RPC', rpc_program_list_observed: 'RPC',
  nfs_export_list_observed: 'NFS',
}

export function activityType(event: { action?: string; kind: string }) {
  return (event.action && serviceTypes[event.action]) || (
    event.kind === 'connection' ? 'TCP' : event.kind === 'network' ? 'FLOW' : event.kind.toUpperCase()
  )
}

export function isRawNetworkFlow(event: { action?: string; kind: string }) {
  return event.kind === 'network' && !(event.action && serviceTypes[event.action])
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
