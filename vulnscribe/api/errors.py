"""Safe public validation responses."""

from fastapi.responses import JSONResponse


async def validation_error(request, exc):
    return JSONResponse(
        {"detail": "Invalid request"},
        status_code=422,
        headers={"Cache-Control": "no-store"},
    )
