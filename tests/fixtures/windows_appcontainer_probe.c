/* Harmless Win32 fixture for the capability-free AppContainer. */
#include <winsock2.h>
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "%s failed (Win32 error %lu)\n", #condition, GetLastError()); \
        return 1; \
    } \
} while (0)

static BOOL denied(const wchar_t *path, DWORD access, DWORD disposition)
{
    HANDLE file = CreateFileW(path, access, 0, NULL, disposition, FILE_ATTRIBUTE_NORMAL, NULL);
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
    CHECK(connection != INVALID_SOCKET);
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

int wmain(int argc, const wchar_t *argv[])
{
    HANDLE token, file;
    DWORD lpac, size, length, written;
    TOKEN_GROUPS capabilities;
    wchar_t appdata[32768];
    char byte;

    if (argc == 2) {
        return check_network(argv[1], FALSE);
    }
    CHECK(argc == 7);
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token));
    CHECK(GetTokenInformation(token, TokenIsLessPrivilegedAppContainer,
                              &lpac, sizeof(lpac), &size) && lpac);
    CHECK(GetTokenInformation(token, TokenCapabilities,
                              &capabilities, sizeof(capabilities), &size));
    CHECK(capabilities.GroupCount == 0);
    CloseHandle(token);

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
