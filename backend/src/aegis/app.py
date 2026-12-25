"""Aegis application composition. Feature routes retain their original precedence."""
from .api import context
from .api import identity
from .api import administration
from .api import ai
from .api import health
from .api import scans
from .api import reports
import os

app = context.app
app.include_router(identity.router)
app.include_router(administration.router)
app.include_router(ai.router)
app.include_router(health.router)
app.include_router(scans.router)
app.include_router(reports.router)
if os.environ.get("AEGIS_ENABLE_DYNAMIC_STARTER") == "1":
    from aegis.runtime.api import router as dynamic_router
    app.include_router(dynamic_router)

_ROUTE_ORDER = {'login': 0, 'api_bootstrap_status': 1, 'get_me': 2, 'api_change_password': 3, 'api_list_users': 4, 'api_create_user': 5, 'api_set_user_active': 6, 'api_create_key': 7, 'api_list_keys': 8, 'api_revoke_key': 9, 'api_list_webhooks': 10, 'api_create_webhook': 11, 'api_update_webhook': 12, 'api_delete_webhook': 13, 'api_test_webhook': 14, 'ai_status': 15, 'ai_providers': 16, 'ai_action': 17, 'ai_chat_message': 18, 'ai_list_chats': 19, 'ai_get_chat': 20, 'ai_rename_chat': 21, 'ai_delete_chat': 22, 'ai_enrich_finding': 23, 'ai_enrich_batch': 24, 'api_get_audit': 25, 'api_list_rules': 26, 'api_create_rule': 27, 'api_get_rule': 28, 'api_update_rule': 29, 'api_delete_rule': 30, 'api_get_policy': 31, 'api_set_policy': 32, 'api_check_policy': 33, 'health': 34, 'analyze': 35, 'get_queue_status': 36, 'get_scan_status': 37, 'stream_scan_status': 38, 'list_scans': 39, 'scans_history': 40, 'compare_scans_endpoint': 41, 'scans_cleanup': 42, 'scans_export': 43, 'scans_import': 44, 'get_scan': 45, 'get_findings': 46, 'get_scan_triage': 47, 'set_scan_triage': 48, 'get_notes': 49, 'add_note': 50, 'edit_note': 51, 'delete_note': 52, 'get_collab': 53, 'set_finding_state': 54, 'assign_finding': 55, 'list_finding_comments': 56, 'add_finding_comment': 57, 'delete_finding_comment': 58, 'list_suppressions': 59, 'create_suppression': 60, 'remove_suppression': 61, 'set_scan_share': 62, 'remove_scan': 63, 'remove_scan_artifacts': 64, 'compare': 65, 'list_files': 66, 'get_file': 67, 'get_manifest': 68, 'generate_report': 69, 'generate_compliance_report': 70, 'export_sarif': 71, 'export_sbom': 72, 'export_sarif_from_payload': 73}
app.router.routes.sort(key=lambda route: _ROUTE_ORDER.get(getattr(route, "name", ""), -1))


def __getattr__(name):
    """Preserve established Python entry-point helpers during the package transition."""
    return getattr(context, name)
