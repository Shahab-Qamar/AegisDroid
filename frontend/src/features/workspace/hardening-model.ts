import type { ProtectionObservation } from '../../api/source'
const LIBRARY_OWNERS = new Set(['AndroidFramework', 'GoogleSDK', 'ThirdPartySDK', 'VendorSDK', 'OpenSourceLibrary', 'GeneratedCode'])

export function protectionOwner(row: ProtectionObservation) {
  if (row.owner_type && row.owner_type !== 'Unknown') return row.owner_type
  // Older saved scans have no ownership metadata; label only clear platform path hints.
  if (/^(?:smali(?:_classes\d+)?\/)?(?:androidx|android|kotlin|kotlinx)\//.test((row.file || '').replaceAll('\\', '/'))) return 'Library (path hint)'
  return 'Unknown'
}

export function groupProtectionEvidence<T extends ProtectionObservation>(rows: T[] = []) {
  const groups: { primary: T[]; library: T[]; unaffected: T[] } = { primary: [], library: [], unaffected: [] }
  for (const row of rows) {
    const owner = protectionOwner(row)
    if (LIBRARY_OWNERS.has(owner) || owner === 'Library (path hint)') groups.library.push(row)
    else if (row.state === 'unaffected_at_call') groups.unaffected.push(row)
    else groups.primary.push(row)
  }
  return groups
}

export function protectionArguments(values?: unknown[]) {
  if (!Array.isArray(values) || !values.length) return 'No argument values recorded'
  return values.map((value, i) => `Argument ${i + 1}: ${value == null ? 'unresolved' : value}`).join(' · ')
}
