#include "framecodec.h"
#include <string.h>

fc_status_t fc_dispatch_frame(const uint8_t *wire, size_t wire_len, fc_decoded_frame_t *out) {
    if (!wire || !out) {
        return FC_ERR_MALFORMED;
    }
    fc_header_t hdr;
    fc_status_t st = fc_parse_header(wire, wire_len, &hdr);
    if (st != FC_OK) {
        return st;
    }
    const uint8_t *payload = wire + FC_HEADER_SIZE;
    uint32_t computed_crc = fc_crc32(payload, (size_t)hdr.payload_len);
    if (computed_crc != hdr.crc32) {
        return FC_ERR_BAD_CRC;
    }

    memset(out, 0, sizeof(*out));
    out->type = (fc_frame_type_t)hdr.frame_type;
    switch (hdr.frame_type) {
        case FC_TYPE_HEARTBEAT:
            return fc_decode_heartbeat(payload, (size_t)hdr.payload_len, &out->data.heartbeat);
        case FC_TYPE_METRIC:
            return fc_decode_metric(payload, (size_t)hdr.payload_len, &out->data.metric);
        case FC_TYPE_TAG:
            return fc_decode_tag(payload, (size_t)hdr.payload_len, &out->data.tag);
        case FC_TYPE_ATTR:
            return fc_decode_attr(payload, (size_t)hdr.payload_len, &out->data.attr);
        default:
            return FC_ERR_UNKNOWN_TYPE;
    }
}
