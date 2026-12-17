#ifndef INGRESSPOLICY_H
#define INGRESSPOLICY_H

#include <stddef.h>
#include <stdint.h>

#define IPOL_MAX_SUBNETS 16u
#define IPOL_MAX_BUCKETS 64u
#define IPOL_IP_STR_CAP 64u

typedef struct {
    uint32_t network;
    uint32_t mask;
} ipol_cidr_t;

typedef struct {
    const char *peer_ip;
    const char *x_forwarded_for;
    const char *x_real_ip;
    const char *request_path;
} ipol_request_t;

typedef struct {
    ipol_cidr_t admin_subnets[IPOL_MAX_SUBNETS];
    size_t admin_subnet_count;
    uint32_t rate_limit_max;
} ipol_config_t;

typedef struct {
    uint32_t ip;
    uint32_t count;
    int in_use;
} ipol_bucket_t;

typedef struct {
    ipol_bucket_t buckets[IPOL_MAX_BUCKETS];
    size_t next_evict;
} ipol_limiter_t;

typedef enum {
    IPOL_ALLOW = 0,
    IPOL_DENY_FORBIDDEN = 1,
    IPOL_DENY_RATELIMIT = 2,
    IPOL_DENY_INVALID = 3
} ipol_decision_t;

int ipol_parse_ipv4(const char *text, uint32_t *out_ip);
int ipol_parse_cidr(const char *cidr_text, ipol_cidr_t *out_cidr);
int ipol_cidr_contains(const ipol_cidr_t *cidr, uint32_t ip);

void ipol_limiter_init(ipol_limiter_t *limiter);
void ipol_limiter_reset(ipol_limiter_t *limiter);
int ipol_limiter_allow(ipol_limiter_t *limiter, uint32_t client_ip, uint32_t max_requests);

int ipol_resolve_client_ip(const ipol_request_t *req, uint32_t *out_ip);
int ipol_is_admin_ip(const ipol_config_t *cfg, uint32_t ip);
ipol_decision_t ipol_evaluate_request(
    const ipol_config_t *cfg,
    ipol_limiter_t *limiter,
    const ipol_request_t *req
);

#endif
