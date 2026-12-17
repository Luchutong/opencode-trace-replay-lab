# Frame Codec Architecture

`framecodec` parses length-prefixed telemetry frames over byte streams:

- `include/framecodec.h`: Wire constants, frame structs, status codes, and decoder API.
- `src/crc32.c`: IEEE 802.3 CRC-32 checksum calculation.
- `src/header.c`: Big-endian header parsing and frame length validation.
- `src/decoder.c`: Per-type payload decoders (`fc_decode_heartbeat`, `fc_decode_metric`, `fc_decode_tag`, `fc_decode_attr`).
- `src/dispatch.c`: Top-level frame dispatch pipeline combining checksum verification and type routing.
