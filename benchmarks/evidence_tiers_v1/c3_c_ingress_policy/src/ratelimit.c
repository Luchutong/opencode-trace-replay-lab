#include "ingresspolicy.h"
#include <string.h>

void ipol_limiter_init(ipol_limiter_t *limiter) {
    if (limiter) {
        memset(limiter, 0, sizeof(*limiter));
    }
}

void ipol_limiter_reset(ipol_limiter_t *limiter) {
    ipol_limiter_init(limiter);
}

int ipol_limiter_allow(ipol_limiter_t *limiter, uint32_t client_ip, uint32_t max_requests) {
    if (!limiter || max_requests == 0u) {
        return 1;
    }
    for (size_t i = 0; i < IPOL_MAX_BUCKETS; ++i) {
        if (limiter->buckets[i].in_use && limiter->buckets[i].ip == client_ip) {
            if (limiter->buckets[i].count >= max_requests) {
                return 0;
            }
            limiter->buckets[i].count += 1u;
            return 1;
        }
    }
    for (size_t i = 0; i < IPOL_MAX_BUCKETS; ++i) {
        if (!limiter->buckets[i].in_use) {
            limiter->buckets[i].in_use = 1;
            limiter->buckets[i].ip = client_ip;
            limiter->buckets[i].count = 1u;
            return 1;
        }
    }
    size_t slot = limiter->next_evict % IPOL_MAX_BUCKETS;
    limiter->next_evict = (slot + 1u) % IPOL_MAX_BUCKETS;
    limiter->buckets[slot].in_use = 1;
    limiter->buckets[slot].ip = client_ip;
    limiter->buckets[slot].count = 1u;
    return 1;
}
