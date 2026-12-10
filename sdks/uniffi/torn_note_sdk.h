#ifndef TORN_NOTE_SDK_H
#define TORN_NOTE_SDK_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct TornBuffer {
    uint8_t *ptr;
    size_t len;
    size_t cap;
    int32_t status;
} TornBuffer;

/* hash_profile: 0 = BLAKE3, 1 = SHAKE256 */
TornBuffer torn_note_sdk_enroll_device(
    const uint8_t *seed_ptr,
    size_t seed_len,
    uint32_t t_max,
    uint32_t max_k,
    uint8_t hash_profile
);

TornBuffer torn_note_sdk_advance_epoch(
    const uint8_t *state_json_ptr,
    size_t state_json_len
);

TornBuffer torn_note_sdk_mint_single_pass_vp(
    const uint8_t *req_json_ptr,
    size_t req_json_len
);

TornBuffer torn_note_sdk_build_rfc8693_token_exchange_body(
    const uint8_t *req_json_ptr,
    size_t req_json_len
);

void torn_note_sdk_free_buffer(TornBuffer buf);

#ifdef __cplusplus
}
#endif

#endif /* TORN_NOTE_SDK_H */
