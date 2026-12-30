/* Fixed allocation probe. A holder signals readiness and waits for release. */
#include <windows.h>

int wmain(int argc, wchar_t **argv) {
    if (argc != 1 && argc != 3) return 10;
    const SIZE_T bytes = 32u << 20;
    BYTE *region = VirtualAlloc(NULL, bytes, MEM_RESERVE, PAGE_READWRITE);
    if (!region) return 11;
    volatile BYTE *pages = VirtualAlloc(region, bytes, MEM_COMMIT, PAGE_READWRITE);
    int result = 0;
    if (!pages) {
        DWORD error = GetLastError();
        MEMORY_BASIC_INFORMATION info = {0};
        if ((error == ERROR_NOT_ENOUGH_MEMORY || error == ERROR_COMMITMENT_LIMIT ||
             error == ERROR_NOT_ENOUGH_QUOTA) &&
            VirtualQuery(region, &info, sizeof(info)) == sizeof(info) &&
            info.State == MEM_RESERVE && info.RegionSize == bytes)
            result = 41;
        else result = 12;
    } else {
        for (SIZE_T i = 0; i < bytes; i += 4096) pages[i] = 1;
        if (argc == 3) {
            HANDLE ready = OpenEventW(EVENT_MODIFY_STATE, FALSE, argv[1]);
            HANDLE release = OpenEventW(SYNCHRONIZE, FALSE, argv[2]);
            if (!ready || !release || !SetEvent(ready) ||
                WaitForSingleObject(release, 8000) != WAIT_OBJECT_0) result = 13;
            if (ready) CloseHandle(ready);
            if (release) CloseHandle(release);
        }
        if (pages[0] != 1 || pages[bytes - 4096] != 1) result = 14;
    }
    if (!VirtualFree(region, 0, MEM_RELEASE)) return 15;
    return result;
}
