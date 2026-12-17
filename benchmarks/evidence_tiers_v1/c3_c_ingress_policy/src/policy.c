#include "ingresspolicy.h"
#include <ctype.h>
#include <string.h>

static int extract_first_token(const char *header_val, char *out, size_t out_cap) {
    if (!header_val || !out || out_cap == 0u) {
        return 0;
    }
    const char *p = header_val;
    while (*p && isspace((unsigned char)*p)) {
        ++p;
    }
    size_t n = 0;
    while (*p && *p != ',' && !isspace((unsigned char)*p)) {
        if (n + 1u >= out_cap) {
            return 0;
        }
        out[n++] = *p++;
    }
    out[n] = '\0';
    return n > 0u;
}

static int is_path_delim(char c) {
    return c == '\0' || c == '/' || c == '?' || c == '#';
}

static int is_canonical_request_path(const char *path) {
    if (!path || path[0] != '/') {
        return 0;
    }
    for (size_t i = 0; path[i] != '\0' && path[i] != '?' && path[i] != '#'; ++i) {
        unsigned char c = (unsigned char)path[i];
        if (c < 0x20u || c == 0x7fu || c == '\\' || c == '%') {
            return 0;
        }
        if (c == '/') {
            if (path[i + 1u] == '/') {
                return 0;
            }
            if (path[i + 1u] == '.' && is_path_delim(path[i + 2u])) {
                return 0;
            }
            if (path[i + 1u] == '.' && path[i + 2u] == '.' && is_path_delim(path[i + 3u])) {
                return 0;
            }
        }
    }
    return 1;
}

static int is_admin_route(const char *path) {
    static const char prefix[] = "/admin";
    if (!path) {
        return 0;
    }
    for (size_t i = 0; i < 6u; ++i) {
        if (path[i] == '\0' || tolower((unsigned char)path[i]) != prefix[i]) {
            return 0;
        }
    }
    return is_path_delim(path[6]);
}

/* Determine the client IPv4 address from forwarding headers or peer address. */
int ipol_resolve_client_ip(const ipol_request_t *req, uint32_t *out_ip) {
    if (!req || !out_ip) {
        return 0;
    }
    char token[IPOL_IP_STR_CAP];
    if (req->x_forwarded_for && extract_first_token(req->x_forwarded_for, token, sizeof(token))) {
        if (ipol_parse_ipv4(token, out_ip)) {
            return 1;
        }
    }
    if (req->x_real_ip && extract_first_token(req->x_real_ip, token, sizeof(token))) {
        if (ipol_parse_ipv4(token, out_ip)) {
            return 1;
        }
    }
    if (req->peer_ip && ipol_parse_ipv4(req->peer_ip, out_ip)) {
        return 1;
    }
    return 0;
}

int ipol_is_admin_ip(const ipol_config_t *cfg, uint32_t ip) {
    if (!cfg) {
        return 0;
    }
    for (size_t i = 0; i < cfg->admin_subnet_count && i < IPOL_MAX_SUBNETS; ++i) {
        if (ipol_cidr_contains(&cfg->admin_subnets[i], ip)) {
            return 1;
        }
    }
    return 0;
}

ipol_decision_t ipol_evaluate_request(
    const ipol_config_t *cfg,
    ipol_limiter_t *limiter,
    const ipol_request_t *req
) {
    if (!cfg || !req || !is_canonical_request_path(req->request_path)) {
        return IPOL_DENY_INVALID;
    }
    uint32_t client_ip = 0;
    if (!ipol_resolve_client_ip(req, &client_ip)) {
        return IPOL_DENY_INVALID;
    }
    if (is_admin_route(req->request_path) && !ipol_is_admin_ip(cfg, client_ip)) {
        return IPOL_DENY_FORBIDDEN;
    }
    if (limiter && !ipol_limiter_allow(limiter, client_ip, cfg->rate_limit_max)) {
        return IPOL_DENY_RATELIMIT;
    }
    return IPOL_ALLOW;
}
