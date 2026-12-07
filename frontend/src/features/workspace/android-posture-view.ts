import type { ScanResults } from '../../api/results'
// Presentation of retained assessments only; no detector or score is recomputed here.
export function postureCard(key: keyof NonNullable<ScanResults['android_posture']>, results: ScanResults) {
  const saved = results.android_posture?.[key] || {}
  const nc = results.network_config || {}
  let value: string | number | boolean | string[] | null | undefined = saved.value
  let reason = saved.reason || ''
  let risk = ['good', 'warn', 'risk'].includes(saved.risk!) ? saved.risk : 'warn'
  let source: { file: string; label: string; snippet?: string } | null = null
  if (['debuggable', 'allowBackup', 'backupRisk', 'minSdk', 'targetSdk', 'legacyAndroidSupport', 'installationOnOldVersions'].includes(key)) {
    if (results.manifest_xml) source = { file: 'AndroidManifest.xml', label: 'View manifest declaration' }
    if (['legacyAndroidSupport', 'installationOnOldVersions'].includes(key) && results.app_info?.min_sdk == null && results.android_posture?.minSdk?.value == null) value = null
  }
  if (['networkSecurityConfig', 'certificatePinning', 'cleartextTraffic'].includes(key)) {
    const unavailable = nc.unresolved_resource || nc.parse_error || ['error', 'not_assessed'].includes(nc.assessment_status!)
    if (nc.present === true && nc.file && !unavailable) source = { file: nc.file, label: 'View network configuration' }
    else if (results.manifest_xml) source = { file: 'AndroidManifest.xml', label: 'View manifest declaration' }
    if (key === 'networkSecurityConfig') {
      if (nc.declared === false) { value = 'Not declared'; reason = 'No network security configuration is declared in the parsed manifest.' }
      else if (unavailable) { value = null; reason = 'Network configuration could not be assessed.' }
    }
    if (key === 'certificatePinning') {
      if (nc.present !== true || unavailable) value = null
      else if (typeof nc.summary?.has_pinning === 'boolean') value = nc.summary.has_pinning ? 'Pin-set recorded' : 'No pin-set recorded'
      risk = 'warn'
      reason = 'Network configuration pin-sets only. Code-based pinning and runtime enforcement are not established by this card.'
    }
    if (key === 'cleartextTraffic') {
      if (nc.unresolved_resource || nc.parse_error || (nc.declared === true && nc.assessment_status === 'not_assessed')) value = null
      if (!reason || reason === 'Base/global configuration; domain-specific overrides can differ.') {
        reason = 'The base policy can have domain exceptions. Review actual connections separately.'
      }
    }
  }
  if (['rootDetection', 'fridaDetection', 'screenshotProtection'].includes(key)) {
    value = saved.value === true ? 'Label match recorded' : null
    risk = 'warn'
    reason = 'Derived from finding labels; this does not establish implemented or effective runtime protection. Inspect the related findings.'
  }
  if (['signatureScheme', 'janusRisk'].includes(key) && !(results.certificate?.scheme?.length || results.certificate?.schemes?.length)
    && !(key === 'janusRisk' && typeof results.certificate?.janus_risk === 'boolean')) {
    value = null
    reason = 'Signing scheme evidence is not recorded.'
  }
  if (value == null || (Array.isArray(value) && !value.length)) risk = 'warn'
  if (source?.file === 'AndroidManifest.xml' && results.manifest_xml) {
    const attributes: Record<string, string> = {
      debuggable: 'debuggable', allowBackup: 'allowBackup', backupRisk: 'allowBackup',
      minSdk: 'minSdkVersion', legacyAndroidSupport: 'minSdkVersion', installationOnOldVersions: 'minSdkVersion',
      targetSdk: 'targetSdkVersion', networkSecurityConfig: 'networkSecurityConfig',
      certificatePinning: 'networkSecurityConfig', cleartextTraffic: 'usesCleartextTraffic',
    }
    const name = attributes[key]
    const tag = name?.endsWith('SdkVersion') ? 'uses-sdk' : 'application'
    const xml = results.manifest_xml.replace(/<!--[\s\S]*?-->/g, '')
    const declaration = xml.match(new RegExp(`<${tag}\\b[^>]*>`))?.[0]
    const snippet = declaration?.match(new RegExp(`android:${name}\\s*=\\s*(?:"[^"]*"|'[^']*')`))?.[0]
    if (snippet) source.snippet = snippet
    else source.label = 'View manifest'
  }
  return { value, risk, reason, source }
}
