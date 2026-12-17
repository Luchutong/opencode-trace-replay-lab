#include "ingresspolicy.h"
#include <ctype.h>
#include <string.h>

int ipol_parse_ipv4(const char *text, uint32_t *out_ip) {
    if (!text || !out_ip) {
        return 0;
    }
    uint32_t octets[4] = {0, 0, 0, 0};
    const char *p = text;
    for (int i = 0; i < 4; ++i) {
        if (!isdigit((unsigned char)*p)) {
            return 0;
        }
        uint32_t val = 0;
        int digits = 0;
        while (isdigit((unsigned char)*p)) {
            val = val * 10u + (uint32_t)(*p - '0');
            if (val > 255u || ++digits > 3) {
                return 0;
            }
            ++p;
        }
        octets[i] = val;
        if (i < 3) {
            if (*p != '.') {
                return 0;
            }
            ++p;
        }
    }
    if (*p != '\0') {
        return 0;
    }
    *out_ip = (octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3];
    return 1;
}

int ipol_parse_cidr(const char *cidr_text, ipol_cidr_t *out_cidr) {
    if (!cidr_text || !out_cidr) {
        return 0;
    }
    const char *slash = strchr(cidr_text, '/');
    if (!slash) {
        return 0;
    }
    size_t ip_len = (size_t)(slash - cidr_text);
    if (ip_len == 0u || ip_len >= IPOL_IP_STR_CAP) {
        return 0;
    }
    char ip_buf[IPOL_IP_STR_CAP];
    memcpy(ip_buf, cidr_text, ip_len);
    ip_buf[ip_len] = '\0';

    uint32_t ip = 0;
    if (!ipol_parse_ipv4(ip_buf, &ip)) {
        return 0;
    }

    const char *p = slash + 1;
    if (!isdigit((unsigned char)*p)) {
        return 0;
    }
    uint32_t prefix = 0;
    while (isdigit((unsigned char)*p)) {
        prefix = prefix * 10u + (uint32_t)(*p - '0');
        if (prefix > 32u) {
            return 0;
        }
        ++p;
    }
    if (*p != '\0') {
        return 0;
    }
    uint32_t mask = prefix == 0u ? 0u : (0xFFFFFFFFu << (32u - prefix));
    out_cidr->network = ip & mask;
    out_cidr->mask = mask;
    return 1;
}

int ipol_cidr_contains(const ipol_cidr_t *cidr, uint32_t ip) {
    if (!cidr) {
        return 0;
    }
    return (ip & cidr->mask) == cidr->network;
}
