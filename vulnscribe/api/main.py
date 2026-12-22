from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles

from vulnscribe import __version__
from vulnscribe.api.errors import validation_error
from vulnscribe.api.middleware import RequestBodyLimitMiddleware
from vulnscribe.models import CodeScanRequest, HttpScanRequest, ScanResult
from vulnscribe.reporting import to_markdown
from vulnscribe.security.access import LocalAccessMiddleware
from vulnscribe.security.limits import AnalysisLimitError
from vulnscribe.services import ScanCapacityError, ScanService, protect_result

STATIC_DIR = Path(__file__).resolve().parent.parent / "static"

app = FastAPI(
    title="VulnScribe",
    version=__version__,
    docs_url=None,
    redoc_url=None,
    description="Local-first, evidence-first vulnerability analysis preview. "
    "Do not expose publicly without authentication and hardening.",
)

app.add_middleware(
    RequestBodyLimitMiddleware,
    max_body_size=1_048_576,
)
app.add_middleware(LocalAccessMiddleware)
app.add_exception_handler(RequestValidationError, validation_error)
service = ScanService()


@app.middleware("http")
async def response_privacy(request, call_next):
    response = await call_next(request)
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    return response


@app.exception_handler(ScanCapacityError)
async def capacity_error(request, exc):
    return JSONResponse({"detail": "Analysis capacity unavailable"}, status_code=503)


@app.exception_handler(AnalysisLimitError)
async def analysis_limit_error(request, exc):
    return JSONResponse({"detail": "Input exceeds analysis limits"}, status_code=413)


@app.get("/health")
def health():
    return {"status": "ok", "service": "vulnscribe", "version": __version__}


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
def web_ui():
    index = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
    return HTMLResponse(
        content=index,
        headers={
            "Content-Security-Policy": (
                "default-src 'self'; script-src 'self'; style-src 'self'; "
                "connect-src 'self'; img-src 'self' data:; object-src 'none'; "
                "base-uri 'none'; frame-ancestors 'none'"
            ),
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "no-referrer",
            "Cache-Control": "no-store",
        },
    )


@app.post("/api/v1/scans/code")
def scan_code(request: CodeScanRequest, format: str = "json"):
    if format not in {"json", "markdown"}:
        raise HTTPException(status_code=400, detail="format must be json or markdown")
    result = service.scan_code(request)
    if format == "markdown":
        return PlainTextResponse(to_markdown(result), media_type="text/markdown")
    return result


@app.post("/api/v1/scans/http")
def scan_http(request: HttpScanRequest, format: str = "json"):
    if format not in {"json", "markdown"}:
        raise HTTPException(status_code=400, detail="format must be json or markdown")
    result = service.scan_http(request)
    if format == "markdown":
        return PlainTextResponse(to_markdown(result), media_type="text/markdown")
    return result


@app.post("/api/v1/reports/markdown", response_class=PlainTextResponse)
def report_markdown(result: ScanResult):
    """Render externally supplied results without asserting authenticity."""
    result = protect_result(result, origin="client_supplied")
    return PlainTextResponse(to_markdown(result), media_type="text/markdown")


app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
