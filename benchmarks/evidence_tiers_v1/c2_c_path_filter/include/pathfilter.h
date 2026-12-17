#ifndef PATHFILTER_H
#define PATHFILTER_H

#include <stddef.h>

#define PF_MAX_PATH 512u
#define PF_MAX_READ_BYTES 65536u

typedef enum {
    PF_OK = 0,
    PF_ERR_INVALID = -1,
    PF_ERR_TOO_LONG = -2,
    PF_ERR_EXT_DENIED = -3,
    PF_ERR_IO = -4
} pf_status_t;

int pf_is_allowed_extension(const char *path);
pf_status_t pf_sanitize_relpath(const char *raw_path, char *out, size_t out_cap);
pf_status_t pf_join_under_root(const char *root_dir, const char *raw_rel, char *out, size_t out_cap);
pf_status_t pf_read_confined_file(
    const char *root_dir,
    const char *raw_rel,
    char *buf,
    size_t buf_cap,
    size_t *out_len
);

#endif
