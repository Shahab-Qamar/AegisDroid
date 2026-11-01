"""Manifest permission inventory and existing permission checks."""
import logging
from aegis.static.android.android_namespace import ns

log = logging.getLogger("aegis.android")

DANGEROUS_PERMISSIONS = {
    "android.permission.READ_CONTACTS":         ("high",     "Read access to all contacts"),
    "android.permission.WRITE_CONTACTS":        ("high",     "Write/modify all contacts"),
    "android.permission.READ_SMS":              ("high",     "Read all SMS messages"),
    "android.permission.SEND_SMS":              ("high",     "Send SMS without user confirmation"),
    "android.permission.RECEIVE_SMS":           ("high",     "Intercept incoming SMS messages"),
    "android.permission.READ_CALL_LOG":         ("high",     "Read full call history"),
    "android.permission.WRITE_CALL_LOG":        ("high",     "Modify call history"),
    "android.permission.PROCESS_OUTGOING_CALLS":("high",     "Intercept and redirect outgoing calls"),
    "android.permission.CALL_PHONE":            ("high",     "Initiate calls without user interaction"),
    "android.permission.RECORD_AUDIO":          ("high",     "Access microphone at any time"),
    "android.permission.CAMERA":               ("medium",   "Access device camera"),
    "android.permission.ACCESS_FINE_LOCATION":  ("medium",   "Precise GPS location access"),
    "android.permission.ACCESS_COARSE_LOCATION":("low",      "Approximate network-based location"),
    "android.permission.ACCESS_BACKGROUND_LOCATION":("high", "Location access even when app is in background"),
    "android.permission.READ_PHONE_STATE":      ("medium",   "Read device IMEI, phone number, network info"),
    "android.permission.GET_ACCOUNTS":          ("medium",   "Enumerate all accounts on device"),
    "android.permission.MANAGE_EXTERNAL_STORAGE":("high",    "Full unrestricted access to external storage"),
    "android.permission.WRITE_EXTERNAL_STORAGE":("medium",   "Write to external storage"),
    "android.permission.READ_EXTERNAL_STORAGE": ("low",      "Read from external storage"),
    "android.permission.BODY_SENSORS":          ("high",     "Access heart rate and health sensors"),
    "android.permission.ACTIVITY_RECOGNITION":  ("medium",   "Detect physical activity (walking, running, etc.)"),
    "android.permission.BLUETOOTH_SCAN":        ("medium",   "Scan nearby Bluetooth devices (also reveals location)"),
    "android.permission.BLUETOOTH_CONNECT":     ("medium",   "Connect to paired Bluetooth devices"),
    "android.permission.USE_BIOMETRIC":         ("low",      "Use biometric authentication hardware"),
    "android.permission.READ_MEDIA_IMAGES":     ("low",      "Read photo library"),
    "android.permission.READ_MEDIA_VIDEO":      ("low",      "Read video library"),
    "android.permission.READ_MEDIA_AUDIO":      ("low",      "Read audio library"),
    "android.permission.POST_NOTIFICATIONS":    ("low",      "Send push notifications"),
    "android.permission.REQUEST_INSTALL_PACKAGES":("high",   "Install other packages silently"),
    "android.permission.SYSTEM_ALERT_WINDOW":   ("high",     "Draw over other apps (overlay attack surface)"),
    "android.permission.BIND_ACCESSIBILITY_SERVICE":("high", "Read screen content and simulate user input"),
    "android.permission.BIND_DEVICE_ADMIN":     ("high",     "Device administrator — high privilege"),
    "android.permission.CHANGE_WIFI_STATE":     ("medium",   "Connect/disconnect from Wi-Fi networks"),
    "android.permission.INTERNET":              ("info",     "Internet access (expected but noted)"),
}

# ─── Signature / privileged / system permissions ─────────────────────────────
# AOSP platform permissions whose protectionLevel is signature, signature|privileged,
# signature|system, internal, or development — i.e. NOT grantable to an ordinary
# third-party app (only to apps signed with the platform key, on the system/priv-app
# partition, holding a matching signature, or granted via adb/root). Seeded from the
# AOSP framework AndroidManifest.xml (frameworks/base/core/res). Authoritative lookup
# table, NOT a guess. Bare names (no "android.permission." prefix); match on suffix.
SIGNATURE_OR_SYSTEM_PERMISSIONS = frozenset({
    # Diagnostics / logs / debug
    "DUMP", "READ_LOGS", "READ_FRAME_BUFFER", "CAPTURE_AUDIO_OUTPUT",
    "CAPTURE_VIDEO_OUTPUT", "CAPTURE_SECURE_VIDEO_OUTPUT", "DEVICE_POWER",
    "FACTORY_TEST", "SET_TIME", "SET_TIME_ZONE", "REBOOT", "MASTER_CLEAR",
    # Package / component management
    "INSTALL_PACKAGES", "DELETE_PACKAGES", "CLEAR_APP_USER_DATA",
    "INSTALL_LOCATION_PROVIDER", "MANAGE_DEVICE_ADMINS", "INSTALL_GRANT_RUNTIME_PERMISSIONS",
    "GRANT_RUNTIME_PERMISSIONS", "REVOKE_RUNTIME_PERMISSIONS",
    # Settings / secure config
    "WRITE_SECURE_SETTINGS", "WRITE_APN_SETTINGS", "WRITE_GSERVICES",
    "CHANGE_CONFIGURATION", "MODIFY_PHONE_STATE", "CALL_PRIVILEGED",
    "CONTROL_LOCATION_UPDATES", "STATUS_BAR", "STATUS_BAR_SERVICE",
    # Storage / filesystem / hardware
    "MOUNT_UNMOUNT_FILESYSTEMS", "MOUNT_FORMAT_FILESYSTEMS", "MANAGE_USB",
    "ACCESS_USB", "HARDWARE_TEST", "BRICK", "NET_ADMIN", "MODIFY_NETWORK_ACCOUNTING",
    # Cross-user / privileged process
    "INTERACT_ACROSS_USERS", "INTERACT_ACROSS_USERS_FULL", "MANAGE_USERS",
    "MANAGE_APP_TOKENS", "INJECT_EVENTS", "SET_ACTIVITY_WATCHER",
    "STOP_APP_SWITCHES", "READ_PRIVILEGED_PHONE_STATE",
    # BIND_* service permissions (signature — only the system binds these)
    "BIND_ACCESSIBILITY_SERVICE", "BIND_DEVICE_ADMIN",
    "BIND_NOTIFICATION_LISTENER_SERVICE", "BIND_VPN_SERVICE",
    "BIND_INPUT_METHOD", "BIND_WALLPAPER", "BIND_DEVICE_ADMIN_SERVICE",
    "BIND_APPWIDGET", "BIND_CARRIER_SERVICES", "BIND_TELECOM_CONNECTION_SERVICE",
})

def is_signature_or_system_permission(permission: str) -> bool:
    """True when a permission is signature/privileged/system/internal/development —
    i.e. an ordinary third-party app cannot hold it. Matches on the bare suffix so
    both `android.permission.DUMP` and a stray `DUMP` resolve correctly."""
    if not permission:
        return False
    short = permission.rsplit(".", 1)[-1]
    return short in SIGNATURE_OR_SYSTEM_PERMISSIONS

def _analyze_permissions(apk, results):
    # androguard's apk.get_permissions() returns SET-DERIVED output, so its order changes on
    # every process (PYTHONHASHSEED). Sort once here (L3): the whole permissions surface —
    # all / classified / dangerous, and everything derived from iterating them — is then
    # deterministic and run-to-run reproducible, without changing the SET of permissions.
    declared = set(apk.get_permissions() or [])
    try:
        manifest = apk.get_android_manifest_xml()
        for tag in ("uses-permission", "uses-permission-sdk-23"):
            declared.update(p.get(ns("name")) for p in manifest.findall(tag) if p.get(ns("name")))
    except Exception:
        log.exception("Permission manifest reconciliation failed")
    perms = sorted(declared)
    results["permissions"]["all"] = perms

    # Classify every permission with status + description (iterating the sorted list, so
    # classified/dangerous inherit the same stable order).
    classified = []
    dangerous = []
    for p in perms:
        if p in DANGEROUS_PERMISSIONS:
            sev, desc = DANGEROUS_PERMISSIONS[p]
            entry = {
                "permission": p,
                "short_name": p.split(".")[-1],
                "status":     "dangerous",
                "severity":   sev,
                "description": desc,
            }
            dangerous.append(entry)
            classified.append(entry)
        else:
            # Normal / signature / unknown
            normal_desc = _NORMAL_PERMISSION_DESCS.get(p)
            if normal_desc:
                status = "normal"
            elif p.startswith("android.permission.") or p.startswith("com.google."):
                status = "normal"
                normal_desc = "Standard Android/Google permission."
            else:
                status = "unknown"
                normal_desc = "Unknown permission — may be custom or from a third-party library."
            classified.append({
                "permission": p,
                "short_name": p.split(".")[-1],
                "status":     status,
                "severity":   "info",
                "description": normal_desc or "",
            })

    results["permissions"]["classified"] = classified
    results["permissions"]["dangerous"] = dangerous

    if len(dangerous) >= 8:
        results["findings"].append({
            "rule_id":        "permissions_excessive_dangerous",
            "title":          "Excessive Dangerous Permissions",
            "severity":       "medium",
            "category":       "Permissions",
            "description":    f"App requests {len(dangerous)} dangerous/sensitive permissions. Over-permissioning increases the blast radius of a compromise.",
            "impact":         "If exploited or compromised, attacker gains access to broad device data.",
            "recommendation": "Apply principle of least privilege. Remove permissions not essential to core functionality.",
        })

    has_sms  = "android.permission.READ_SMS" in perms or "android.permission.RECEIVE_SMS" in perms
    has_call = "android.permission.READ_CALL_LOG" in perms or "android.permission.PROCESS_OUTGOING_CALLS" in perms
    if has_sms and has_call:
        results["findings"].append({
            "rule_id":        "permissions_sms_calllog_combo",
            "title":          "SMS + Call Log Access — Spyware-Like Permission Combo",
            "severity":       "high",
            "category":       "Permissions",
            "description":    "App requests both SMS and call log permissions simultaneously.",
            "recommendation": "Audit whether both are genuinely required.",
            "impact":         "App can silently capture all communications metadata.",
        })

_NORMAL_PERMISSION_DESCS = {
    "android.permission.INTERNET":                "Allows full Internet access. Required for any networked app.",
    "android.permission.ACCESS_NETWORK_STATE":    "Allows viewing network connection status.",
    "android.permission.ACCESS_WIFI_STATE":       "Allows viewing Wi-Fi connection info.",
    "android.permission.CHANGE_WIFI_STATE":       "Allows connecting/disconnecting Wi-Fi networks.",
    "android.permission.VIBRATE":                 "Allows control of the vibrator.",
    "android.permission.WAKE_LOCK":               "Prevents phone from sleeping.",
    "android.permission.RECEIVE_BOOT_COMPLETED":  "Allows app to start at boot.",
    "android.permission.FOREGROUND_SERVICE":      "Allows running foreground services.",
    "android.permission.FOREGROUND_SERVICE_LOCATION": "Allows foreground services with location.",
    "android.permission.MODIFY_AUDIO_SETTINGS":   "Allows modification of global audio settings.",
    "android.permission.USE_BIOMETRIC":           "Allows use of biometric hardware.",
    "android.permission.USE_FINGERPRINT":         "Deprecated: use USE_BIOMETRIC instead.",
    "android.permission.POST_NOTIFICATIONS":      "Allows sending push notifications.",
    "android.permission.BLUETOOTH":               "Allows Bluetooth connections.",
    "android.permission.BLUETOOTH_ADMIN":         "Allows Bluetooth device discovery and pairing.",
    "android.permission.NFC":                     "Allows NFC communications.",
    "android.permission.QUERY_ALL_PACKAGES":      "Allows querying all installed apps.",
    "android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS": "Allows requesting battery optimization exemption.",
    "com.google.android.c2dm.permission.RECEIVE": "Allows receiving FCM push notifications.",
    "com.google.android.gms.permission.AD_ID":    "Allows access to Google Advertising ID.",
    "com.google.android.finsky.permission.BIND_GET_INSTALL_REFERRER_SERVICE": "Google Play install referrer.",
}
