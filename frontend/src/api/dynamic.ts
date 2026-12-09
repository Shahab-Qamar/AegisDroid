// Consumed fields from aegis.runtime; these contracts do not validate server JSON.
export interface ActivityTest {
  test_id: string
  component: string
  type: 'activity_launch'
  caller: 'ADB_SHELL'
  execution: 'NOT_RUN' | ActivityExecution
  security_verdict: 'NOT_ASSESSED'
  permission: string | null
  expected_evidence: string[]
  requires_authorization: boolean
}

export interface ActivityPlan {
  tests: ActivityTest[]
}

export interface DeviceDiscovery {
  status: 'ok' | 'adb_not_installed' | 'adb_error'
  detail?: string
  devices: {
    serial: string
    state: 'device' | 'offline' | 'unauthorized' | 'recovery' | 'sideload' | 'unknown'
  }[]
}

type ActivityExecution = 'BLOCKED' | 'RUNNING' | 'EXECUTED' | 'ERROR'

export interface ActivityRun {
  run_id: string
  serial: string
  started_at: string
  test: ActivityTest
  execution: ActivityExecution
  security_verdict: 'NOT_ASSESSED'
  caller: 'ADB_SHELL'
  cleanup: 'NOT_NEEDED' | 'COMPLETED' | 'MANUAL_CHECK_REQUIRED'
  reason?: string
  observation?: string
  commands: {
    name: string
    exit_code: number
    stdout: string
    stderr: string
  }[]
  limitations: string[]
}

export interface HealthValues {
  battery: { percent: number | null; charging: boolean | null; temperature_c: number | null }
  storage: { total_mb: number | null; available_mb: number | null }
  memory: { total_mb: number | null; available_mb: number | null }
  thermal: { severity: number | null }
  screen: { wakefulness: string | null }
  screen_lock: { locked: boolean | null }
  shell_identity: { uid: number | null }
  device_type: { type: string | null }
  package_manager: { query_available: boolean | null }
  logcat_command: { command_available: boolean | null }
  screenshot_command: { command_available: boolean | null }
}

export interface DeviceHealth {
  serial: string
  observed_at: string
  status: 'BLOCKED' | 'READY' | 'WARNING'
  reason?: string
  checks: {
    [K in keyof HealthValues]?: {
      status: 'DENIED' | 'AVAILABLE' | 'UNKNOWN'
      value: Partial<HealthValues[K]>
      reason: string
      source: string
    }
  }
  warnings: string[]
  limitations: string[]
  capabilities?: {
    caller: 'ROOT_SHELL' | 'ADB_SHELL' | 'UNKNOWN'
    root_shell_observed: boolean | null
    root_escalation: 'NOT_CHECKED'
    drozer: 'NOT_CHECKED'
    frida: 'NOT_CHECKED'
  }
  warning_policy?: {
    min_battery_percent: number
    min_free_storage_mb: number
    meaning: string
  }
}
