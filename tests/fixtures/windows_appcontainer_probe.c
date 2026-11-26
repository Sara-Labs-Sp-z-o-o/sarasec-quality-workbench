/* Harmless Win32 fixture for the capability-free AppContainer. */
#include <winsock2.h>
#include <windows.h>
#include <sddl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "%s failed (Win32 error %lu)\n", #condition, GetLastError()); \
        return 1; \
    } \
} while (0)

static BOOL denied(const wchar_t *path, DWORD access, DWORD disposition)
{
    HANDLE file = CreateFileW(path, access, 0, NULL, disposition, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (file == INVALID_HANDLE_VALUE) {
        return GetLastError() == ERROR_ACCESS_DENIED;
    }
    CloseHandle(file);
    return FALSE;
}

static int check_network(const wchar_t *port, BOOL sandboxed)
{
    WSADATA winsock;
    SOCKET connection;
    struct sockaddr_in endpoint = {0};
    int result, socket_error;

    result = WSAStartup(MAKEWORD(2, 2), &winsock);
    if (sandboxed && result == WSASYSCALLFAILURE) {
        /* An LPAC can be denied access to the Winsock provider at initialization. */
        return 0;
    }
    if (result != 0) {
        fprintf(stderr, "WSAStartup failed (%d)\n", result);
        return 1;
    }
    connection = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (connection == INVALID_SOCKET) {
        socket_error = WSAGetLastError();
        WSACleanup();
        if (sandboxed && socket_error == WSAEACCES) {
            return 0;
        }
        fprintf(stderr, "socket failed (%d)\n", socket_error);
        return 1;
    }
    endpoint.sin_family = AF_INET;
    endpoint.sin_port = htons((u_short)_wtoi(port));
    endpoint.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    result = connect(connection, (const struct sockaddr *)&endpoint, sizeof(endpoint));
    socket_error = WSAGetLastError();
    closesocket(connection);
    WSACleanup();
    if (sandboxed ? (result != SOCKET_ERROR || socket_error != WSAEACCES) : result != 0) {
        fprintf(stderr, "Unexpected loopback result (result %d, socket error %d)\n",
                result, socket_error);
        return 1;
    }
    return 0;
}

static int check_token(const wchar_t *capability)
{
    HANDLE token, impersonation;
    DWORD appcontainer, size, granted;
    TOKEN_GROUPS *capabilities;
    PSECURITY_DESCRIPTOR descriptor;
    PSID expected;
    PRIVILEGE_SET privileges;
    GENERIC_MAPPING mappings = {0};
    BOOL allowed;

    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &token));
    CHECK(GetTokenInformation(token, TokenIsAppContainer,
                              &appcontainer, sizeof(appcontainer), &size) && appcontainer);
    CHECK(!GetTokenInformation(token, TokenCapabilities, NULL, 0, &size) &&
          GetLastError() == ERROR_INSUFFICIENT_BUFFER && size > 0 && size <= 65536);
    capabilities = malloc(size);
    CHECK(capabilities != NULL);
    CHECK(GetTokenInformation(token, TokenCapabilities, capabilities, size, &size));
    if (capability == NULL) {
        CHECK(capabilities->GroupCount == 0);
    } else {
        CHECK(capabilities->GroupCount == 1);
        CHECK(ConvertStringSidToSidW(capability, &expected));
        CHECK(EqualSid(capabilities->Groups[0].Sid, expected));
        LocalFree(expected);
    }
    free(capabilities);
    CHECK(DuplicateToken(token, SecurityIdentification, &impersonation));
    CloseHandle(token);

    /* AppContainer and LPAC accounts get different rights from this descriptor. */
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(
        L"O:SYG:SYD:(A;;0x3;;;WD)(A;;0x1;;;S-1-15-2-1)(A;;0x2;;;S-1-15-2-2)",
        SDDL_REVISION_1, &descriptor, NULL));
    size = sizeof(privileges);
    CHECK(AccessCheck(descriptor, impersonation, MAXIMUM_ALLOWED, &mappings,
                      &privileges, &size, &granted, &allowed));
    CHECK(allowed && granted == 2);
    LocalFree(descriptor);
    CloseHandle(impersonation);
    return 0;
}

static HANDLE broker_handle(const wchar_t *key)
{
    wchar_t value[32], *end;
    DWORD length = GetEnvironmentVariableW(key, value, ARRAYSIZE(value));
    unsigned long long handle;
    if (length == 0 || length >= ARRAYSIZE(value)) {
        return NULL;
    }
    handle = _wcstoui64(value, &end, 10);
    if (*end != L'\0' || handle == 0 || handle >= UINTPTR_MAX) {
        return NULL;
    }
    return (HANDLE)(uintptr_t)handle;
}

static int read_pipe(HANDLE pipe, void *buffer, DWORD size)
{
    DWORD offset = 0, read;
    while (offset < size) {
        CHECK(ReadFile(pipe, (char *)buffer + offset, size - offset, &read, NULL));
        CHECK(read > 0);
        offset += read;
    }
    return 0;
}

static int broker_request(HANDLE requests, HANDLE responses, const wchar_t *authority,
                          const char *expected)
{
    char request[384], reply[2048];
    unsigned char frame[4] = {0};
    DWORD written, size;
    int length = snprintf(request, sizeof(request), "GET http://%ls/health HTTP/1.1\r\n"
                          "Host: %ls\r\n\r\n", authority, authority);
    CHECK(length > 0 && (size_t)length < sizeof(request));
    frame[2] = (unsigned char)((unsigned int)length >> 8);
    frame[3] = (unsigned char)length;
    CHECK(WriteFile(requests, frame, (DWORD)sizeof(frame), &written, NULL));
    CHECK(written == sizeof(frame));
    CHECK(WriteFile(requests, request, (DWORD)length, &written, NULL));
    CHECK(written == (DWORD)length);
    CHECK(read_pipe(responses, frame, (DWORD)sizeof(frame)) == 0);
    size = ((DWORD)frame[0] << 24) | ((DWORD)frame[1] << 16) | ((DWORD)frame[2] << 8) | frame[3];
    CHECK(size >= 12 && size <= sizeof(reply));
    CHECK(read_pipe(responses, reply, size) == 0);
    CHECK(memcmp(reply, "HTTP/1.", 7) == 0 && reply[8] == ' ');
    CHECK(memcmp(reply + 9, expected, 3) == 0);
    return 0;
}

static int check_broker(const wchar_t *allowed, const wchar_t *denied, const wchar_t *capability)
{
    const wchar_t *port = wcsrchr(allowed, L':');
    HANDLE requests = broker_handle(L"SARASEC_BROKER_WRITE_HANDLE");
    HANDLE responses = broker_handle(L"SARASEC_BROKER_READ_HANDLE");
    CHECK(port != NULL && port[1] != L'\0');
    CHECK(requests != NULL && responses != NULL && requests != responses);
    CHECK(requests != GetStdHandle(STD_OUTPUT_HANDLE) && requests != GetStdHandle(STD_ERROR_HANDLE));
    CHECK(responses != GetStdHandle(STD_INPUT_HANDLE));
    CHECK(check_token(capability) == 0);
    CHECK(broker_request(requests, responses, allowed, "200") == 0);
    CHECK(broker_request(requests, responses, denied, "403") == 0);
    CHECK(check_network(port + 1, TRUE) == 0);
    CHECK(puts("broker probe complete") >= 0);
    return 0;
}

int wmain(int argc, const wchar_t *argv[])
{
    HANDLE file;
    DWORD size, length, written;
    wchar_t appdata[32768];
    char byte;

    if (argc == 2 && wcscmp(argv[1], L"--no-broker") == 0) {
        CHECK(GetEnvironmentVariableW(L"SARASEC_BROKER_READ_HANDLE", NULL, 0) == 0);
        CHECK(GetLastError() == ERROR_ENVVAR_NOT_FOUND);
        CHECK(GetEnvironmentVariableW(L"SARASEC_BROKER_WRITE_HANDLE", NULL, 0) == 0);
        CHECK(GetLastError() == ERROR_ENVVAR_NOT_FOUND);
        CHECK(ReadFile(GetStdHandle(STD_INPUT_HANDLE), &byte, 1, &length, NULL));
        CHECK(length == 0);
        return 0;
    }
    if (argc == 2) {
        return check_network(argv[1], FALSE);
    }
    if (argc == 5 && wcscmp(argv[1], L"--broker") == 0) {
        return check_broker(argv[2], argv[3], argv[4]);
    }
    CHECK(argc == 8 || argc == 9);
    if (check_token(argv[8]) != 0) {
        return 1;
    }

    length = GetEnvironmentVariableW(L"LOCALAPPDATA", appdata, ARRAYSIZE(appdata));
    CHECK(length > 0 && length < ARRAYSIZE(appdata));
    CHECK(CompareStringOrdinal(appdata, (int)wcslen(argv[5]), argv[5], -1, TRUE) == CSTR_EQUAL);
    CHECK(appdata[wcslen(argv[5])] == L'\0' || appdata[wcslen(argv[5])] == L'\\');
    file = CreateFileW(argv[1], GENERIC_READ, FILE_SHARE_READ, NULL,
                       OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(file != INVALID_HANDLE_VALUE);
    CHECK(ReadFile(file, &byte, 1, &size, NULL) && size == 1 && byte == 'i');
    CloseHandle(file);
    CHECK(denied(argv[1], GENERIC_WRITE, OPEN_EXISTING));
    CHECK(denied(argv[1], WRITE_DAC, OPEN_EXISTING));
    CHECK(denied(argv[1], DELETE, OPEN_EXISTING));
    CHECK(denied(argv[7], FILE_DELETE_CHILD, OPEN_EXISTING));
    CHECK(denied(argv[7], WRITE_DAC, OPEN_EXISTING));
    CHECK(denied(argv[2], GENERIC_WRITE, CREATE_NEW));
    CHECK(denied(argv[3], GENERIC_READ, OPEN_EXISTING));
    CHECK(denied(argv[3], GENERIC_WRITE, OPEN_EXISTING));

    file = CreateFileW(argv[4], GENERIC_WRITE, 0, NULL,
                       CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(file != INVALID_HANDLE_VALUE);
    CHECK(WriteFile(file, "private", 7, &written, NULL) && written == 7);
    CloseHandle(file);

    return check_network(argv[6], TRUE);
}
