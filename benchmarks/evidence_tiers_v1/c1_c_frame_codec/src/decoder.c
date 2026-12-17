#include "framecodec.h"
#include <string.h>

static uint32_t decode_u32_be(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |
           (uint32_t)p[3];
}

static uint64_t decode_u64_be(const uint8_t *p) {
    return ((uint64_t)decode_u32_be(p) << 32) | (uint64_t)decode_u32_be(p + 4);
}

fc_status_t fc_decode_heartbeat(const uint8_t *payload, size_t len, fc_heartbeat_t *out) {
    if (!payload || !out || len != 12u) {
        return FC_ERR_MALFORMED;
    }
    out->timestamp_ms = decode_u64_be(payload);
    out->sequence = decode_u32_be(payload + 8);
    return FC_OK;
}

fc_status_t fc_decode_metric(const uint8_t *payload, size_t len, fc_metric_t *out) {
    if (!payload || !out || len != 12u) {
        return FC_ERR_MALFORMED;
    }
    out->metric_id = decode_u32_be(payload);
    out->value = (int64_t)decode_u64_be(payload + 4);
    return FC_OK;
}

fc_status_t fc_decode_tag(const uint8_t *payload, size_t len, fc_tag_t *out) {
    if (!payload || !out || len == 0u) {
        return FC_ERR_MALFORMED;
    }
    if (len >= FC_TAG_CAP) {
        return FC_ERR_TOO_LARGE;
    }
    memcpy(out->tag, payload, len);
    out->tag[len] = '\0';
    out->tag_len = len;
    return FC_OK;
}

/* Decode a length-prefixed key/value attribute payload. */
fc_status_t fc_decode_attr(const uint8_t *payload, size_t len, fc_attr_t *out) {
    if (!payload || !out || len < 3u) {
        return FC_ERR_MALFORMED;
    }
    size_t key_len = (size_t)payload[0];
    size_t val_len = ((size_t)payload[1] << 8) | (size_t)payload[2];
    if (key_len == 0u || key_len >= FC_ATTR_KEY_CAP) {
        return FC_ERR_TOO_LARGE;
    }
    if (3u + key_len + val_len > len) {
        return FC_ERR_TRUNCATED;
    }

    char value_scratch[FC_ATTR_VAL_CAP];
    memcpy(out->key, payload + 3u, key_len);
    out->key[key_len] = '\0';

    memcpy(value_scratch, payload + 3u + key_len, val_len);
    value_scratch[val_len] = '\0';

    size_t trimmed_len = val_len;
    while (trimmed_len > 0u && (value_scratch[trimmed_len - 1u] == ' ' || value_scratch[trimmed_len - 1u] == '\t')) {
        --trimmed_len;
    }
    memcpy(out->value, value_scratch, trimmed_len);
    out->value[trimmed_len] = '\0';
    out->value_len = trimmed_len;
    return FC_OK;
}
