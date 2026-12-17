#ifndef FRAMECODEC_H
#define FRAMECODEC_H

#include <stddef.h>
#include <stdint.h>

#define FC_MAGIC 0x4643u
#define FC_HEADER_SIZE 12u
#define FC_MAX_FRAME_BYTES 2048u
#define FC_ATTR_KEY_CAP 32u
#define FC_ATTR_VAL_CAP 64u
#define FC_TAG_CAP 64u

typedef enum {
    FC_TYPE_HEARTBEAT = 1,
    FC_TYPE_METRIC = 2,
    FC_TYPE_TAG = 3,
    FC_TYPE_ATTR = 4
} fc_frame_type_t;

typedef enum {
    FC_OK = 0,
    FC_ERR_TRUNCATED = -1,
    FC_ERR_BAD_MAGIC = -2,
    FC_ERR_BAD_CRC = -3,
    FC_ERR_TOO_LARGE = -4,
    FC_ERR_UNKNOWN_TYPE = -5,
    FC_ERR_MALFORMED = -6
} fc_status_t;

typedef struct {
    uint16_t magic;
    uint8_t version;
    uint8_t frame_type;
    uint32_t payload_len;
    uint32_t crc32;
} fc_header_t;

typedef struct {
    uint64_t timestamp_ms;
    uint32_t sequence;
} fc_heartbeat_t;

typedef struct {
    uint32_t metric_id;
    int64_t value;
} fc_metric_t;

typedef struct {
    char tag[FC_TAG_CAP];
    size_t tag_len;
} fc_tag_t;

typedef struct {
    char key[FC_ATTR_KEY_CAP];
    char value[FC_ATTR_VAL_CAP];
    size_t value_len;
} fc_attr_t;

typedef struct {
    fc_frame_type_t type;
    union {
        fc_heartbeat_t heartbeat;
        fc_metric_t metric;
        fc_tag_t tag;
        fc_attr_t attr;
    } data;
} fc_decoded_frame_t;

uint32_t fc_crc32(const uint8_t *data, size_t len);
fc_status_t fc_parse_header(const uint8_t *buf, size_t buf_len, fc_header_t *out);
fc_status_t fc_decode_heartbeat(const uint8_t *payload, size_t len, fc_heartbeat_t *out);
fc_status_t fc_decode_metric(const uint8_t *payload, size_t len, fc_metric_t *out);
fc_status_t fc_decode_tag(const uint8_t *payload, size_t len, fc_tag_t *out);
fc_status_t fc_decode_attr(const uint8_t *payload, size_t len, fc_attr_t *out);
fc_status_t fc_dispatch_frame(const uint8_t *wire, size_t wire_len, fc_decoded_frame_t *out);

#endif
