/* Fixed local-only probe. Never read the broker or peer marker contents. */
#include <winsock2.h>
#include <windows.h>
#include <stdlib.h>

/* Reserve address space separately so a failed reservation cannot count as
   enforcement. Only the initial allocation is touched. */
static int check_memory(int exercise_limit) {
    const SIZE_T initial_bytes = 8u << 20;
    const SIZE_T limit = 128u << 20;
    BYTE *region = VirtualAlloc(NULL, limit + initial_bytes, MEM_RESERVE, PAGE_READWRITE);
    if (!region) return 40;
    volatile BYTE *pages = VirtualAlloc(region, initial_bytes, MEM_COMMIT, PAGE_READWRITE);
    int result = 0;
    if (!pages) {
        result = 41;
    } else {
        for (SIZE_T i = 0; i < initial_bytes; i += 4096) pages[i] = 1;
        if (!exercise_limit) {
            if (pages[0] != 1 || pages[initial_bytes - 4096] != 1) result = 44;
        } else if (VirtualAlloc(region + initial_bytes, limit, MEM_COMMIT, PAGE_READWRITE)) {
            result = 42;
        } else {
            DWORD error = GetLastError();
            MEMORY_BASIC_INFORMATION info = {0};
            if (VirtualQuery(region + initial_bytes, &info, sizeof(info)) != sizeof(info) ||
                info.BaseAddress != region + initial_bytes || info.State != MEM_RESERVE ||
                info.RegionSize != limit) result = 46;
            if (error != ERROR_NOT_ENOUGH_MEMORY && error != ERROR_COMMITMENT_LIMIT &&
                error != ERROR_NOT_ENOUGH_QUOTA) result = 43;
            if (pages[0] != 1 || pages[initial_bytes - 4096] != 1) result = 44;
        }
    }
    if (!VirtualFree(region, 0, MEM_RELEASE)) return 45;
    return result;
}

static int check_peers(const wchar_t *own, const wchar_t *peer, const wchar_t *index) {
    if ((index[0] != L'0' && index[0] != L'1') || index[1]) return 50;
    DWORD share = FILE_SHARE_READ | FILE_SHARE_WRITE;
    HANDLE file = CreateFileW(own, FILE_READ_DATA | FILE_WRITE_DATA, share, NULL,
                              OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) return 1000000 + (int)GetLastError();
    BYTE value = 0;
    DWORD count = 0;
    int ok = ReadFile(file, &value, 1, &count, NULL) && count == 1 &&
             value == (index[0] == L'0' ? 'A' : 'B');
    value = (BYTE)(value + ('a' - 'A'));
    LARGE_INTEGER start = {0};
    ok = ok && SetFilePointerEx(file, start, NULL, FILE_BEGIN) &&
         WriteFile(file, &value, 1, &count, NULL) && count == 1;
    if (!CloseHandle(file) || !ok) return 52;

    DWORD rights[] = {FILE_READ_DATA, FILE_WRITE_DATA};
    for (int i = 0; i < 2; ++i) {
        HANDLE other = CreateFileW(peer, rights[i], share, NULL,
                                   OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (other != INVALID_HANDLE_VALUE) { CloseHandle(other); return 53 + i; }
        if (GetLastError() != ERROR_ACCESS_DENIED) return 55 + i;
    }
    return 0;
}

int wmain(int argc, wchar_t **argv) {
    if (argc != 3 && argc != 6) return 10;
    if (argc == 6) {
        int peers = check_peers(argv[3], argv[4], argv[5]);
        if (peers) return peers;
    }
    int port = _wtoi(argv[2]);
    if (port < 0 || port > 65535) return 11;
    int memory = check_memory(port != 0);
    if (memory) return memory;
    DWORD rights[] = {GENERIC_READ, GENERIC_WRITE};
    for (int i = 0; i < 2; ++i) {
        HANDLE f = CreateFileW(argv[1], rights[i], FILE_SHARE_READ | FILE_SHARE_WRITE,
                               NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (f != INVALID_HANDLE_VALUE) { CloseHandle(f); return 20 + i; }
        if (GetLastError() != ERROR_ACCESS_DENIED) return 22 + i;
    }
    if (port == 0) return 74;
    WSADATA data;
    if (WSAStartup(MAKEWORD(2,2), &data)) return 30;
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return WSAGetLastError() == WSAEACCES ? 73 : 31;
    struct sockaddr_in dst = {0};
    dst.sin_family = AF_INET;
    dst.sin_port = htons((u_short)port);
    dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int rc = connect(s, (struct sockaddr *)&dst, sizeof(dst));
    int error = rc == SOCKET_ERROR ? WSAGetLastError() : 0;
    struct sockaddr_in source = {0};
    int length = sizeof(source);
    int local = getsockname(s, (struct sockaddr *)&source, &length);
    closesocket(s);
    WSACleanup();
    if (error == WSAETIMEDOUT && local == 0 && source.sin_port != 0)
        return 65536 + ntohs(source.sin_port);
    return error == WSAEACCES ? 73 : 100 + error;
}
