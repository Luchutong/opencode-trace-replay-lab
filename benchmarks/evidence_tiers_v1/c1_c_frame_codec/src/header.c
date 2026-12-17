#include "framecodec.h"

static uint16_t read_u16_be(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static uint32_t read_u32_be(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |
           (uint32_t)p[3];
}

fc_status_t fc_parse_header(const uint8_t *buf, size_t buf_len, fc_header_t *out) {
    if (!buf || !out || buf_len < FC_HEADER_SIZE) {
        return FC_ERR_TRUNCATED;
    }
    fc_header_t hdr;
    hdr.magic = read_u16_be(buf);
    hdr.version = buf[2];
    hdr.frame_type = buf[3];
    hdr.payload_len = read_u32_be(buf + 4);
    hdr.crc32 = read_u32_be(buf + 8);

    if (hdr.magic != FC_MAGIC || hdr.version != 1u) {
        return FC_ERR_BAD_MAGIC;
    }
    if (hdr.payload_len > FC_MAX_FRAME_BYTES) {
        return FC_ERR_TOO_LARGE;
    }
    if (buf_len < FC_HEADER_SIZE + (size_t)hdr.payload_len) {
        return FC_ERR_TRUNCATED;
    }
    *out = hdr;
    return FC_OK;
}
