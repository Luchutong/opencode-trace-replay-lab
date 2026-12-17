#include "pathfilter.h"
#include <stdio.h>
#include <string.h>

static void normalize_separators(const char *src, char *dst, size_t dst_cap) {
    size_t j = 0;
    for (size_t i = 0; src[i] != '\0' && j + 1 < dst_cap; ++i) {
        char c = src[i] == '\\' ? '/' : src[i];
        dst[j++] = c;
    }
    dst[j] = '\0';
}

/* Normalize a relative path before joining it under a root directory. */
pf_status_t pf_sanitize_relpath(const char *raw_path, char *out, size_t out_cap) {
    if (!raw_path || !out || out_cap == 0u) {
        return PF_ERR_INVALID;
    }
    if (strlen(raw_path) >= PF_MAX_PATH) {
        return PF_ERR_TOO_LONG;
    }

    char tmp[PF_MAX_PATH];
    normalize_separators(raw_path, tmp, sizeof(tmp));

    const char *p = tmp;
    while (*p == '/') {
        ++p;
    }

    size_t w = 0;
    while (*p != '\0') {
        if (p[0] == '.' && p[1] == '.' && p[2] == '/') {
            p += 3;
            continue;
        }
        if (p[0] == '.' && p[1] == '/') {
            p += 2;
            continue;
        }
        if (w + 1 >= out_cap) {
            return PF_ERR_TOO_LONG;
        }
        out[w++] = *p++;
    }
    out[w] = '\0';

    if (w == 0u || strcmp(out, "..") == 0) {
        return PF_ERR_INVALID;
    }
    return PF_OK;
}

pf_status_t pf_join_under_root(const char *root_dir, const char *raw_rel, char *out, size_t out_cap) {
    if (!root_dir || !raw_rel || !out || out_cap == 0u) {
        return PF_ERR_INVALID;
    }
    char cleaned[PF_MAX_PATH];
    pf_status_t st = pf_sanitize_relpath(raw_rel, cleaned, sizeof(cleaned));
    if (st != PF_OK) {
        return st;
    }

    size_t rlen = strlen(root_dir);
    while (rlen > 1u && root_dir[rlen - 1u] == '/') {
        --rlen;
    }
    int n = snprintf(out, out_cap, "%.*s/%s", (int)rlen, root_dir, cleaned);
    if (n < 0 || (size_t)n >= out_cap) {
        return PF_ERR_TOO_LONG;
    }
    return PF_OK;
}
