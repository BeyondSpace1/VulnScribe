"""Read-only Windows primary token preflight for a broker-owned process."""

import ctypes as ct
import sys

from vulnscribe.security.worker_probe import PilotError

_QUERY = 0x0008
_ELEVATION = 20
_UI_ACCESS = 26
_APP_CONTAINER = 29
_CAPABILITIES = 30
_WORD = ct.c_uint32
_HANDLE = ct.c_void_p


def _flag(api, token, kind):
    value = _WORD(0xFFFFFFFF)
    size = _WORD()
    ok = api.GetTokenInformation(
        token, kind, ct.pointer(value), ct.sizeof(value), ct.pointer(size)
    )
    if not ok or size.value != ct.sizeof(value) or value.value not in (0, 1):
        raise PilotError("Unverified token information")
    return value.value


def _inspect(api, kernel, process):
    token = _HANDLE()
    if not api.OpenProcessToken(process, _QUERY, ct.pointer(token)) or not token.value:
        raise PilotError("Token unavailable")
    try:
        if not api.IsTokenRestricted(token):
            raise PilotError("Restricting SIDs required")
        if _flag(api, token, _ELEVATION) or _flag(api, token, _UI_ACCESS):
            raise PilotError("Elevated or UI-access token")
        if not _flag(api, token, _APP_CONTAINER):
            raise PilotError("AppContainer required")
        # A zero-group TOKEN_GROUPS contains only the count and possible padding.
        groups = (_WORD * 2)(0xFFFFFFFF, 0)
        length = _WORD()
        if (
            not api.GetTokenInformation(
                token, _CAPABILITIES, groups, ct.sizeof(groups), ct.pointer(length)
            )
            or length.value not in (4, 8)
            or groups[0] != 0
        ):
            raise PilotError("Expected a verified empty capability list")
    finally:
        if not kernel.CloseHandle(token):
            raise PilotError("Token cleanup failed")


def check_worker_token(process_handle):
    """Borrow a real process handle. The broker must supply a handle, never a PID."""
    if sys.platform != "win32" or ct.sizeof(_HANDLE) != 8:
        raise PilotError("64-bit Windows required")
    if type(process_handle) is not int or not 0 < process_handle < 2**63:
        raise PilotError("Invalid process handle")
    api = ct.WinDLL("advapi32.dll")
    kernel = ct.WinDLL("kernel32.dll")
    api.OpenProcessToken.argtypes = [_HANDLE, _WORD, ct.POINTER(_HANDLE)]
    api.IsTokenRestricted.argtypes = [_HANDLE]
    api.GetTokenInformation.argtypes = [_HANDLE, ct.c_int, ct.c_void_p, _WORD, ct.POINTER(_WORD)]
    kernel.CloseHandle.argtypes = [_HANDLE]
    _inspect(api, kernel, process_handle)
