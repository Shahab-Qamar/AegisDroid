"""Reports HTTP routes; analysis engines remain independent of HTTP."""
from fastapi import APIRouter
from .context import (
    COMPLIANCE_FRAMEWORKS,
    DB_AVAILABLE,
    Depends,
    FileResponse,
    HTTPException,
    REPORT_DIR,
    Request,
    Response,
    _require_auth,
    generate_compliance_pdf,
    generate_pdf,
    generate_sbom_json,
    get_scan_results,
    log,
    results_to_sarif_json,
    uuid,
)

from .access import authorize_resources

router = APIRouter(dependencies=[Depends(authorize_resources)])

@router.post("/api/report")
async def generate_report(payload: dict, _user: dict = Depends(_require_auth)):
    try:
        results = payload.get("results")
        theme = payload.get("theme", "light")
        prepared_by = payload.get("prepared_by", "")
        # Phase 3: default to the high-signal, application-only report. Clients
        # can request the full export with findings_scope="all".
        findings_scope = payload.get("findings_scope", "application")

        if not results:
            raise HTTPException(400, detail="Missing results payload")

        scan_id = uuid.uuid4().hex
        report_path = REPORT_DIR / f"aegis_droid_{scan_id}.pdf"
        generate_pdf(results, str(report_path), theme=theme, prepared_by=prepared_by,
                     findings_scope=findings_scope)

        app_name = results.get("app_name", "report")
        filename = f"aegis_droid_{app_name}_{theme}.pdf"
        return FileResponse(str(report_path), media_type="application/pdf", filename=filename)
    except HTTPException:
        raise
    except Exception as e:
        log.error("Report error (%s)", type(e).__name__)
        raise HTTPException(500, detail="Report generation failed")


@router.post("/api/report/compliance")
async def generate_compliance_report(payload: dict, _user: dict = Depends(_require_auth)):
    """
    Generate a compliance-mapped PDF.
    Body: { results, framework, theme, prepared_by }
    framework: 'masvs' | 'pci_dss' | 'owasp_mobile'
    """
    try:
        results     = payload.get("results")
        framework   = payload.get("framework", "masvs")
        theme       = payload.get("theme", "light")
        prepared_by = payload.get("prepared_by", "")

        if not results:
            raise HTTPException(400, detail="Missing results payload")
        if framework not in COMPLIANCE_FRAMEWORKS:
            raise HTTPException(400, detail=f"Unknown framework '{framework}'. Valid: {list(COMPLIANCE_FRAMEWORKS)}")

        scan_id     = uuid.uuid4().hex
        report_path = REPORT_DIR / f"aegis_droid_compliance_{framework}_{scan_id}.pdf"
        generate_compliance_pdf(results, str(report_path), framework=framework, theme=theme, prepared_by=prepared_by)

        app_name = results.get("app_name", "report")
        fw_name  = COMPLIANCE_FRAMEWORKS[framework]["name"].replace(" ", "_").replace("/", "-")
        filename = f"aegis_droid_{app_name}_{fw_name}.pdf"
        return FileResponse(str(report_path), media_type="application/pdf", filename=filename)
    except HTTPException:
        raise
    except Exception:
        log.error("Compliance report error")
        raise HTTPException(500, detail="Compliance report generation failed")


@router.get("/api/scans/{scan_id}/sarif")
async def export_sarif(scan_id: str, _user: dict = Depends(_require_auth)):
    """
    Export scan results as SARIF 2.1.0.

    Compatible with:
      - GitHub Code Scanning (upload-sarif action)
      - VS Code SARIF Viewer extension
      - Any CI/CD tool supporting SARIF
    """
    if not DB_AVAILABLE:
        raise HTTPException(503, detail="Database unavailable")

    results = get_scan_results(scan_id)
    if not results:
        raise HTTPException(404, detail=f"Scan {scan_id} not found")

    try:
        sarif_json = results_to_sarif_json(results)
        app_name   = results.get("app_name", "scan")
        filename   = f"aegis_droid_{app_name}_{scan_id[:8]}.sarif.json"
        return Response(
            content=sarif_json,
            media_type="application/json",
            headers={
                "Content-Disposition": f'attachment; filename="{filename}"',
                "X-Aegis-Droid-Scan-Id": scan_id,
            },
        )
    except Exception as e:
        log.error("SARIF export error (%s)", type(e).__name__)
        raise HTTPException(500, detail="SARIF export failed")


@router.post("/api/sbom")
async def export_sbom(request: Request, _user: dict = Depends(_require_auth)):
    """
    Generate a CycloneDX 1.5 JSON SBOM from a results payload.
    Body: { results: {...} }
    """
    try:
        payload  = await request.json()
        results  = payload.get("results") or payload
        sbom_str = generate_sbom_json(results)
        app_name = results.get("app_name", "scan")
        scan_id  = (results.get("scan_id") or "unknown")[:8]
        filename = f"aegis_droid_{app_name}_{scan_id}.cdx.json"
        return Response(
            content=sbom_str,
            media_type="application/vnd.cyclonedx+json",
            headers={
                "Content-Disposition": f'attachment; filename="{filename}"',
            },
        )
    except Exception as e:
        log.error("SBOM export error (%s)", type(e).__name__)
        raise HTTPException(500, detail="SBOM export failed")


@router.post("/api/sarif")
async def export_sarif_from_payload(request: Request, _user: dict = Depends(_require_auth)):
    """
    Generate SARIF from a results payload directly (no DB lookup).
    Used by the frontend to download SARIF from the current scan.
    """
    try:
        payload = await request.json()
        results = payload.get("results") or payload
        sarif_json = results_to_sarif_json(results)
        app_name   = results.get("app_name", "scan")
        scan_id    = results.get("scan_id", "unknown")
        filename   = f"aegis_droid_{app_name}_{scan_id[:8]}.sarif.json"
        return Response(
            content=sarif_json,
            media_type="application/json",
            headers={
                "Content-Disposition": f'attachment; filename="{filename}"',
            },
        )
    except Exception as e:
        log.error("SARIF payload export error (%s)", type(e).__name__)
        raise HTTPException(500, detail="SARIF export failed")

