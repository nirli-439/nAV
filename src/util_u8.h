#ifndef AKAV_UTIL_U8_H
#define AKAV_UTIL_U8_H
/* util_u8.h -- UTF-8 aware wrappers for narrow-path Win32 file APIs.
 *
 * The public API takes "const char*" paths. Callers (pyakav, the agent, the
 * UTF-8-manifested CLI) pass UTF-8. Paths that are not valid UTF-8 are assumed
 * to be in the ANSI code page, so legacy callers keep working. All file access
 * then goes through the wide (W) APIs so non-ASCII names (Hebrew, etc.) work.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <string>

static inline std::wstring akav_u8_to_wide(const char* s)
{
    if (!s) return std::wstring();
    UINT cp = CP_UTF8;
    DWORD flags = MB_ERR_INVALID_CHARS;
    int n = MultiByteToWideChar(cp, flags, s, -1, NULL, 0);
    if (n <= 0) {
        cp = CP_ACP;
        flags = 0;
        n = MultiByteToWideChar(cp, flags, s, -1, NULL, 0);
        if (n <= 0) return std::wstring();
    }
    std::wstring w((size_t)n, L'\0');
    MultiByteToWideChar(cp, flags, s, -1, &w[0], n);
    w.resize((size_t)n - 1);
    return w;
}

static inline HANDLE akav_CreateFileU8(const char* path, DWORD access, DWORD share,
                                       LPSECURITY_ATTRIBUTES sa, DWORD disposition,
                                       DWORD flags, HANDLE templ)
{
    std::wstring w = akav_u8_to_wide(path);
    return CreateFileW(w.c_str(), access, share, sa, disposition, flags, templ);
}

static inline BOOL akav_DeleteFileU8(const char* path)
{
    std::wstring w = akav_u8_to_wide(path);
    return DeleteFileW(w.c_str());
}

static inline DWORD akav_GetFileAttributesU8(const char* path)
{
    std::wstring w = akav_u8_to_wide(path);
    return GetFileAttributesW(w.c_str());
}

#endif /* AKAV_UTIL_U8_H */
