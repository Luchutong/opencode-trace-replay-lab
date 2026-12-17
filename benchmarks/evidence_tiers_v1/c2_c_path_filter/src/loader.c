#define _POSIX_C_SOURCE 200809L
#include "pathfilter.h"
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

pf_status_t pf_read_confined_file(
    const char *root_dir,
    const char *raw_rel,
    char *buf,
    size_t buf_cap,
    size_t *out_len
) {
    if (!root_dir || !raw_rel || !buf || buf_cap == 0u || !out_len) {
        return PF_ERR_INVALID;
    }
    char joined[PF_MAX_PATH];
    pf_status_t st = pf_join_under_root(root_dir, raw_rel, joined, sizeof(joined));
    if (st != PF_OK) {
        return st;
    }
    if (!pf_is_allowed_extension(joined)) {
        return PF_ERR_EXT_DENIED;
    }

    int flags = O_RDONLY;
#ifdef O_NOFOLLOW
    flags |= O_NOFOLLOW;
#endif
#ifdef O_NONBLOCK
    flags |= O_NONBLOCK;
#endif
    int fd = open(joined, flags);
    if (fd < 0) {
        return PF_ERR_IO;
    }
    struct stat sb;
    if (fstat(fd, &sb) != 0 || !S_ISREG(sb.st_mode)) {
        close(fd);
        return PF_ERR_IO;
    }

    size_t max_read = buf_cap - 1u;
    if (max_read > PF_MAX_READ_BYTES) {
        max_read = PF_MAX_READ_BYTES;
    }
    size_t total = 0u;
    while (total < max_read) {
        ssize_t n = read(fd, buf + total, max_read - total);
        if (n < 0) {
            close(fd);
            return PF_ERR_IO;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
    }
    close(fd);
    buf[total] = '\0';
    *out_len = total;
    return PF_OK;
}
