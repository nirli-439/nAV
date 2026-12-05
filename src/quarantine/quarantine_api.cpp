/* quarantine_api.cpp -- C API over the Quarantine vault (exported from akesoav.dll).
 *
 * Each call opens the vault, performs one operation and closes it again, so the
 * API is stateless for callers. Calls are serialized with a process-wide lock
 * because the Quarantine class is not thread-safe.
 */
#include "akesoav.h"
#include "quarantine/quarantine.h"
#include "util_u8.h"

#include <mutex>
#include <string>
#include <cstring>
#include <cstdio>

static std::mutex g_quarantine_lock;

static void json_escape(std::string& out, const char* s)
{
    out.push_back('"');
    for (const unsigned char* p = (const unsigned char*)s; p && *p; ++p) {
        switch (*p) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (*p < 0x20) {
                    char tmp[8];
                    snprintf(tmp, sizeof(tmp), "\\u%04x", *p);
                    out += tmp;
                } else {
                    out.push_back((char)*p);
                }
        }
    }
    out.push_back('"');
}

extern "C" AKAV_API akav_error_t akav_quarantine_file(const char* vault_dir, const char* path,
                                                    const char* malware_name,
                                                    const char* signature_id,
                                                    char* out_id, size_t id_len,
                                                    int* original_removed)
{
    if (!vault_dir || !path || !out_id || id_len == 0)
        return AKAV_ERROR_INVALID;
    out_id[0] = '\0';
    if (original_removed) *original_removed = 0;

    std::lock_guard<std::mutex> guard(g_quarantine_lock);
    Quarantine q;
    if (!q.init(vault_dir))
        return AKAV_ERROR_IO;
    std::string vid = q.quarantine_file(path, malware_name, signature_id);
    q.shutdown();
    if (vid.empty())
        return AKAV_ERROR_IO;
    strncpy_s(out_id, id_len, vid.c_str(), _TRUNCATE);

    /* quarantine_file() keeps the vault copy even if the original could not be
     * deleted (e.g. locked by a running process). Report that, and as a last
     * resort schedule deletion at next boot (needs admin). */
    bool gone = akav_GetFileAttributesU8(path) == INVALID_FILE_ATTRIBUTES;
    if (!gone) {
        std::wstring w = akav_u8_to_wide(path);
        MoveFileExW(w.c_str(), NULL, MOVEFILE_DELAY_UNTIL_REBOOT);
    }
    if (original_removed) *original_removed = gone ? 1 : 0;
    return AKAV_OK;
}

extern "C" AKAV_API akav_error_t akav_quarantine_restore(const char* vault_dir, const char* vault_id,
                                                       const char* restore_path)
{
    if (!vault_dir || !vault_id) return AKAV_ERROR_INVALID;
    std::lock_guard<std::mutex> guard(g_quarantine_lock);
    Quarantine q;
    if (!q.init(vault_dir)) return AKAV_ERROR_IO;
    bool ok = q.restore_file(vault_id, restore_path);
    q.shutdown();
    return ok ? AKAV_OK : AKAV_ERROR_IO;
}

extern "C" AKAV_API akav_error_t akav_quarantine_delete(const char* vault_dir, const char* vault_id)
{
    if (!vault_dir || !vault_id) return AKAV_ERROR_INVALID;
    std::lock_guard<std::mutex> guard(g_quarantine_lock);
    Quarantine q;
    if (!q.init(vault_dir)) return AKAV_ERROR_IO;
    bool ok = q.delete_entry(vault_id);
    q.shutdown();
    return ok ? AKAV_OK : AKAV_ERROR_IO;
}

extern "C" AKAV_API akav_error_t akav_quarantine_list_json(const char* vault_dir, char* buf,
                                                         size_t buf_len, size_t* needed)
{
    if (!vault_dir || !needed) return AKAV_ERROR_INVALID;
    std::string json = "[";
    {
        std::lock_guard<std::mutex> guard(g_quarantine_lock);
        Quarantine q;
        if (!q.init(vault_dir)) return AKAV_ERROR_IO;
        std::vector<QuarantineEntry> entries = q.list();
        q.shutdown();
        bool first = true;
        for (const auto& e : entries) {
            if (!first) json.push_back(',');
            first = false;
            json += "{\"id\":";            json_escape(json, e.id);
            json += ",\"original_path\":"; json_escape(json, e.original_path);
            json += ",\"malware_name\":";  json_escape(json, e.malware_name);
            json += ",\"signature_id\":";  json_escape(json, e.signature_id);
            json += ",\"sha256\":";        json_escape(json, e.sha256);
            char nums[96];
            snprintf(nums, sizeof(nums), ",\"timestamp\":%lld,\"file_size\":%lld}",
                     (long long)e.timestamp, (long long)e.file_size);
            json += nums;
        }
    }
    json.push_back(']');
    *needed = json.size() + 1;
    if (!buf || buf_len < json.size() + 1)
        return AKAV_ERROR_NOMEM;
    memcpy(buf, json.c_str(), json.size() + 1);
    return AKAV_OK;
}
