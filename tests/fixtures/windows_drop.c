/* Read-only Windows Filtering Platform evidence for the fixed loopback pilot. */
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <windows.h>
#include <fwpmu.h>
#include <stdlib.h>

#define REQUIRED (FWPM_NET_EVENT_FLAG_IP_VERSION_SET | FWPM_NET_EVENT_FLAG_IP_PROTOCOL_SET | \
    FWPM_NET_EVENT_FLAG_LOCAL_ADDR_SET | FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET | \
    FWPM_NET_EVENT_FLAG_LOCAL_PORT_SET | FWPM_NET_EVENT_FLAG_REMOTE_PORT_SET)

static int matches(const FWPM_NET_EVENT0 *event, UINT16 dst, UINT16 src) {
    const FWPM_NET_EVENT_HEADER0 *h = &event->header;
    return event->type == FWPM_NET_EVENT_TYPE_CLASSIFY_DROP &&
        event->classifyDrop && event->classifyDrop->filterId &&
        (h->flags & REQUIRED) == REQUIRED &&
        h->ipVersion == FWP_IP_VERSION_V4 && h->ipProtocol == IPPROTO_TCP &&
        h->localAddrV4 == INADDR_LOOPBACK && h->remoteAddrV4 == INADDR_LOOPBACK &&
        h->localPort == dst && h->remotePort == src;
}

static int self_test(void) {
    FWPM_NET_EVENT0 e = {0};
    FWPM_NET_EVENT_CLASSIFY_DROP0 drop = {0};
    e.type = FWPM_NET_EVENT_TYPE_CLASSIFY_DROP;
    e.classifyDrop = &drop;
    drop.filterId = 55;
    e.header.flags = REQUIRED;
    e.header.ipVersion = FWP_IP_VERSION_V4;
    e.header.ipProtocol = IPPROTO_TCP;
    e.header.localAddrV4 = e.header.remoteAddrV4 = INADDR_LOOPBACK;
    e.header.localPort = 1234;
    e.header.remotePort = 5678;
    if (!matches(&e, 1234, 5678) || matches(&e, 1235, 5678) ||
        matches(&e, 1234, 5679)) return 1;
    drop.filterId = 0;
    if (matches(&e, 1234, 5678)) return 2;
    drop.filterId = 55;
    e.header.ipProtocol = IPPROTO_UDP;
    if (matches(&e, 1234, 5678)) return 3;
    e.header.ipProtocol = IPPROTO_TCP;
    e.header.remoteAddrV4 = 0;
    return matches(&e, 1234, 5678) ? 4 : 0;
}

int wmain(int argc, wchar_t **argv) {
    if (argc == 1) return self_test();
    if (argc != 4) return 10;
    int dst = _wtoi(argv[1]), src = _wtoi(argv[2]);
    ULARGE_INTEGER start, end;
    start.QuadPart = _wcstoui64(argv[3], NULL, 10);
    FWPM_NET_EVENT_ENUM_TEMPLATE0 query = {0};
    GetSystemTimeAsFileTime(&query.endTime);
    end.LowPart = query.endTime.dwLowDateTime;
    end.HighPart = query.endTime.dwHighDateTime;
    if (dst < 1 || dst > 65535 || src < 1 || src > 65535 ||
        start.QuadPart >= end.QuadPart || end.QuadPart - start.QuadPart > 600000000ULL)
        return 11;
    query.startTime.dwLowDateTime = start.LowPart;
    query.startTime.dwHighDateTime = start.HighPart;
    HANDLE engine = NULL, cursor = NULL;
    DWORD status = FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, NULL, &engine);
    if (status) return 12;
    int result = 13;
    status = FwpmNetEventCreateEnumHandle0(engine, &query, &cursor);
    if (!status) {
        result = 14;
        for (int page = 0; page < 32; ++page) {
            FWPM_NET_EVENT0 **events = NULL;
            UINT32 count = 0;
            status = FwpmNetEventEnum0(engine, cursor, 128, &events, &count);
            if (status) { result = 15; break; }
            for (UINT32 i = 0; i < count; ++i) {
                if (matches(events[i], (UINT16)dst, (UINT16)src)) {
                    result = 0;
                    break;
                }
            }
            if (events) FwpmFreeMemory0((void **)&events);
            if (!result || count < 128) break;
        }
        if (FwpmNetEventDestroyEnumHandle0(engine, cursor)) result = 16;
    }
    if (FwpmEngineClose0(engine)) result = 17;
    return result;
}
