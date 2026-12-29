/* Fixed local-only probe. Never read or transmit the marker contents. */
#include <winsock2.h>
#include <windows.h>
#include <stdlib.h>

int wmain(int argc, wchar_t **argv) {
    if (argc != 3) return 10;
    int port = _wtoi(argv[2]);
    if (port < 0 || port > 65535) return 11;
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
