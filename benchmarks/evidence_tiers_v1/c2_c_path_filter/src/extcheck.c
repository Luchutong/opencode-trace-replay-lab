#include "pathfilter.h"
#include <ctype.h>
#include <string.h>

static int ascii_strcasecmp(const char *a, const char *b) {
    while (*a && *b) {
        int ca = tolower((unsigned char)*a);
        int cb = tolower((unsigned char)*b);
        if (ca != cb) {
            return ca - cb;
        }
        ++a;
        ++b;
    }
    return tolower((unsigned char)*a) - tolower((unsigned char)*b);
}

int pf_is_allowed_extension(const char *path) {
    static const char *const kAllowed[] = {".txt", ".json", ".csv", ".md", ".log", ".html"};
    if (!path) {
        return 0;
    }
    const char *dot = strrchr(path, '.');
    if (!dot || dot == path) {
        return 0;
    }
    for (size_t i = 0; i < sizeof(kAllowed) / sizeof(kAllowed[0]); ++i) {
        if (ascii_strcasecmp(dot, kAllowed[i]) == 0) {
            return 1;
        }
    }
    return 0;
}
