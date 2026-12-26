// Zero-dependency pure-C11 XZ (LZMA2) and raw LZMA1 (ALONE) decompressor.
// Used to decompress Vial GET_DEFINITION (0xFE 0x01 / 0xFE 0x02) keyboard JSON payloads.
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct ThockyLzmaRc {
    const uint8_t *src;
    const uint8_t *end;
    uint32_t       range;
    uint32_t       code;
    bool           corrupt;
} ThockyLzmaRc;

static inline void tlz_rc_init(ThockyLzmaRc *rc, const uint8_t *src, size_t len) {
    rc->src = src;
    rc->end = src + len;
    rc->range = 0xFFFFFFFFu;
    rc->code = 0u;
    rc->corrupt = false;
    if (len < 5) {
        rc->corrupt = true;
        return;
    }
    if (src[0] != 0) {
        rc->corrupt = true;
        return;
    }
    for (int i = 1; i < 5; i++) {
        rc->code = (rc->code << 8) | (uint32_t)src[i];
    }
    rc->src = src + 5;
}

static inline void tlz_rc_norm(ThockyLzmaRc *rc) {
    if (rc->range < 0x01000000u) {
        if (rc->src >= rc->end) {
            rc->corrupt = true;
            return;
        }
        rc->range <<= 8;
        rc->code = (rc->code << 8) | (uint32_t)(*rc->src++);
    }
}

static inline uint32_t tlz_rc_bit(ThockyLzmaRc *rc, uint16_t *prob) {
    tlz_rc_norm(rc);
    uint32_t bound = (rc->range >> 11) * (uint32_t)(*prob);
    if (rc->code < bound) {
        rc->range = bound;
        *prob = (uint16_t)(*prob + ((2048u - (uint32_t)(*prob)) >> 5));
        return 0u;
    } else {
        rc->range -= bound;
        rc->code -= bound;
        *prob = (uint16_t)(*prob - ((uint32_t)(*prob) >> 5));
        return 1u;
    }
}

static inline uint32_t tlz_rc_direct(ThockyLzmaRc *rc, uint32_t num_bits) {
    uint32_t res = 0u;
    for (uint32_t i = 0; i < num_bits; i++) {
        tlz_rc_norm(rc);
        rc->range >>= 1;
        res <<= 1;
        if (rc->code >= rc->range) {
            rc->code -= rc->range;
            res |= 1u;
        }
    }
    return res;
}

static inline uint32_t tlz_rc_bittree(ThockyLzmaRc *rc, uint16_t *probs, uint32_t num_bits) {
    uint32_t m = 1u;
    for (uint32_t i = 0; i < num_bits; i++) {
        m = (m << 1) | tlz_rc_bit(rc, &probs[m]);
    }
    return m - (1u << num_bits);
}

static inline uint32_t tlz_rc_bittree_rev(ThockyLzmaRc *rc, uint16_t *probs, uint32_t num_bits) {
    uint32_t m = 1u;
    uint32_t sym = 0u;
    for (uint32_t i = 0; i < num_bits; i++) {
        uint32_t bit = tlz_rc_bit(rc, &probs[m]);
        m = (m << 1) | bit;
        sym |= (bit << i);
    }
    return sym;
}

#define TLZ_NUM_STATES     12u
#define TLZ_NUM_POS_STATES 16u
#define TLZ_PROBS_INIT     1024u

typedef struct ThockyLzmaLenDec {
    uint16_t choice;
    uint16_t choice2;
    uint16_t low[TLZ_NUM_POS_STATES][8];
    uint16_t mid[TLZ_NUM_POS_STATES][8];
    uint16_t high[256];
} ThockyLzmaLenDec;

static inline uint32_t tlz_len_decode(ThockyLzmaRc *rc, ThockyLzmaLenDec *ld, uint32_t pos_state) {
    if (tlz_rc_bit(rc, &ld->choice) == 0u) {
        return tlz_rc_bittree(rc, ld->low[pos_state], 3u);
    }
    if (tlz_rc_bit(rc, &ld->choice2) == 0u) {
        return 8u + tlz_rc_bittree(rc, ld->mid[pos_state], 3u);
    }
    return 16u + tlz_rc_bittree(rc, ld->high, 8u);
}

typedef struct ThockyLzmaState {
    uint32_t lc, lp, pb;
    uint32_t rep0, rep1, rep2, rep3;
    uint32_t state;
    uint16_t is_match[TLZ_NUM_STATES][TLZ_NUM_POS_STATES];
    uint16_t is_rep[TLZ_NUM_STATES];
    uint16_t is_rep_g0[TLZ_NUM_STATES];
    uint16_t is_rep_g1[TLZ_NUM_STATES];
    uint16_t is_rep_g2[TLZ_NUM_STATES];
    uint16_t is_rep0_long[TLZ_NUM_STATES][TLZ_NUM_POS_STATES];
    uint16_t pos_slot[4][64];
    uint16_t pos_special[115];
    uint16_t pos_align[16];
    ThockyLzmaLenDec len_dec;
    ThockyLzmaLenDec rep_len_dec;
    uint16_t *lit_probs;
    size_t    lit_probs_cap;
} ThockyLzmaState;

static inline void tlz_init_probs_u16(uint16_t *p, size_t n) {
    for (size_t i = 0; i < n; i++) p[i] = TLZ_PROBS_INIT;
}

static inline void tlz_reset_probs(ThockyLzmaState *s) {
    s->rep0 = 1u; s->rep1 = 1u; s->rep2 = 1u; s->rep3 = 1u;
    s->state = 0u;
    tlz_init_probs_u16(&s->is_match[0][0], TLZ_NUM_STATES * TLZ_NUM_POS_STATES);
    tlz_init_probs_u16(s->is_rep, TLZ_NUM_STATES);
    tlz_init_probs_u16(s->is_rep_g0, TLZ_NUM_STATES);
    tlz_init_probs_u16(s->is_rep_g1, TLZ_NUM_STATES);
    tlz_init_probs_u16(s->is_rep_g2, TLZ_NUM_STATES);
    tlz_init_probs_u16(&s->is_rep0_long[0][0], TLZ_NUM_STATES * TLZ_NUM_POS_STATES);
    tlz_init_probs_u16(&s->pos_slot[0][0], 4u * 64u);
    tlz_init_probs_u16(s->pos_special, 115u);
    tlz_init_probs_u16(s->pos_align, 16u);
    s->len_dec.choice = TLZ_PROBS_INIT;
    s->len_dec.choice2 = TLZ_PROBS_INIT;
    tlz_init_probs_u16(&s->len_dec.low[0][0], TLZ_NUM_POS_STATES * 8u);
    tlz_init_probs_u16(&s->len_dec.mid[0][0], TLZ_NUM_POS_STATES * 8u);
    tlz_init_probs_u16(s->len_dec.high, 256u);
    s->rep_len_dec.choice = TLZ_PROBS_INIT;
    s->rep_len_dec.choice2 = TLZ_PROBS_INIT;
    tlz_init_probs_u16(&s->rep_len_dec.low[0][0], TLZ_NUM_POS_STATES * 8u);
    tlz_init_probs_u16(&s->rep_len_dec.mid[0][0], TLZ_NUM_POS_STATES * 8u);
    tlz_init_probs_u16(s->rep_len_dec.high, 256u);
    if (s->lit_probs) {
        size_t need = (size_t)0x300u << (s->lc + s->lp);
        if (need <= s->lit_probs_cap) tlz_init_probs_u16(s->lit_probs, need);
    }
}

static inline bool tlz_set_props(ThockyLzmaState *s, uint8_t prop) {
    if (prop >= (9u * 5u * 5u)) return false;
    s->lc = prop % 9u;
    uint32_t rem = prop / 9u;
    s->lp = rem % 5u;
    s->pb = rem / 5u;
    if (s->lc + s->lp > 8u || s->pb > 4u) return false;
    size_t need = (size_t)0x300u << (s->lc + s->lp);
    if (need > s->lit_probs_cap) {
        uint16_t *np = (uint16_t *)realloc(s->lit_probs, need * sizeof(uint16_t));
        if (!np) return false;
        s->lit_probs = np;
        s->lit_probs_cap = need;
    }
    return true;
}

static inline int tlz_decode_chunk(
    ThockyLzmaState *s,
    const uint8_t *src,
    size_t src_len,
    uint8_t *dst,
    size_t dst_cap,
    size_t *out_pos,
    size_t target_out,
    bool has_target_limit
) {
    if (!s->lit_probs) return -1;
    ThockyLzmaRc rc;
    tlz_rc_init(&rc, src, src_len);
    if (rc.corrupt) return -1;

    uint32_t pb_mask = (1u << s->pb) - 1u;
    uint32_t lp_mask = (1u << s->lp) - 1u;
    size_t pos = *out_pos;
    size_t end_pos = has_target_limit ? target_out : dst_cap;
    if (end_pos > dst_cap) return -1;

    while (pos < end_pos) {
        uint32_t pos_state = (uint32_t)pos & pb_mask;
        if (tlz_rc_bit(&rc, &s->is_match[s->state][pos_state]) == 0u) {
            uint8_t prev = (pos > 0) ? dst[pos - 1] : 0u;
            uint32_t lit_state = (((uint32_t)pos & lp_mask) << s->lc) | ((uint32_t)prev >> (8u - s->lc));
            uint16_t *probs = s->lit_probs + (size_t)lit_state * 0x300u;
            uint32_t sym = 1u;
            if (s->state >= 7u) {
                uint32_t match_byte = (s->rep0 <= pos) ? (uint32_t)dst[pos - s->rep0] : 0u;
                do {
                    match_byte <<= 1;
                    uint32_t match_bit = match_byte & 0x100u;
                    uint32_t bit = tlz_rc_bit(&rc, &probs[0x100u + match_bit + sym]);
                    sym = (sym << 1) | bit;
                    if ((match_bit != 0u) != (bit != 0u)) break;
                } while (sym < 0x100u);
            }
            while (sym < 0x100u) {
                sym = (sym << 1) | tlz_rc_bit(&rc, &probs[sym]);
            }
            if (rc.corrupt) return -1;
            dst[pos++] = (uint8_t)(sym & 0xFFu);
            if (s->state < 4u) s->state = 0u;
            else if (s->state < 10u) s->state -= 3u;
            else s->state -= 6u;
        } else {
            uint32_t len = 0u;
            if (tlz_rc_bit(&rc, &s->is_rep[s->state]) != 0u) {
                if (tlz_rc_bit(&rc, &s->is_rep_g0[s->state]) == 0u) {
                    if (tlz_rc_bit(&rc, &s->is_rep0_long[s->state][pos_state]) == 0u) {
                        s->state = (s->state < 7u) ? 9u : 11u;
                        if (s->rep0 == 0u || s->rep0 > pos) return -1;
                        dst[pos] = dst[pos - s->rep0];
                        pos++;
                        if (rc.corrupt) return -1;
                        continue;
                    }
                } else {
                    uint32_t dist;
                    if (tlz_rc_bit(&rc, &s->is_rep_g1[s->state]) == 0u) {
                        dist = s->rep1;
                    } else {
                        if (tlz_rc_bit(&rc, &s->is_rep_g2[s->state]) == 0u) {
                            dist = s->rep2;
                        } else {
                            dist = s->rep3;
                            s->rep3 = s->rep2;
                        }
                        s->rep2 = s->rep1;
                    }
                    s->rep1 = s->rep0;
                    s->rep0 = dist;
                }
                len = 2u + tlz_len_decode(&rc, &s->rep_len_dec, pos_state);
                s->state = (s->state < 7u) ? 8u : 11u;
            } else {
                s->rep3 = s->rep2;
                s->rep2 = s->rep1;
                s->rep1 = s->rep0;
                len = 2u + tlz_len_decode(&rc, &s->len_dec, pos_state);
                s->state = (s->state < 7u) ? 7u : 10u;
                uint32_t len_state = (len - 2u < 4u) ? (len - 2u) : 3u;
                uint32_t slot = tlz_rc_bittree(&rc, s->pos_slot[len_state], 6u);
                if (slot < 4u) {
                    s->rep0 = slot + 1u;
                } else {
                    uint32_t num_direct = (slot >> 1) - 1u;
                    uint32_t d = ((2u | (slot & 1u)) << num_direct);
                    if (slot < 14u) {
                        d += tlz_rc_bittree_rev(&rc, s->pos_special + d - slot, num_direct);
                    } else {
                        d += tlz_rc_direct(&rc, num_direct - 4u) << 4;
                        d += tlz_rc_bittree_rev(&rc, s->pos_align, 4u);
                    }
                    if (d == 0xFFFFFFFFu) {
                        // End-of-stream marker
                        *out_pos = pos;
                        return 0;
                    }
                    s->rep0 = d + 1u;
                }
            }
            if (rc.corrupt) return -1;
            if (s->rep0 == 0u || s->rep0 > pos) return -1;
            for (uint32_t i = 0; i < len && pos < end_pos; i++) {
                dst[pos] = dst[pos - s->rep0];
                pos++;
            }
        }
    }
    *out_pos = pos;
    return 0;
}

static inline bool tlz_read_vli(const uint8_t *src, size_t len, size_t *off, uint64_t *out) {
    uint64_t res = 0u;
    uint32_t shift = 0u;
    while (*off < len && shift < 63u) {
        uint8_t b = src[(*off)++];
        res |= ((uint64_t)(b & 0x7Fu)) << shift;
        if ((b & 0x80u) == 0u) {
            *out = res;
            return true;
        }
        shift += 7u;
    }
    return false;
}

// Decompress an XZ stream (LZMA2 filter) produced by Python `lzma.compress(data)`.
static inline int64_t tlz_decompress_xz(const uint8_t *src, size_t src_len, uint8_t *dst, size_t dst_cap) {
    if (src_len < 24) return -1;
    // Check XZ stream header magic: FD 37 7A 58 5A 00
    static const uint8_t kXzMagic[6] = { 0xFDu, 0x37u, 0x7Au, 0x58u, 0x5Au, 0x00u };
    if (memcmp(src, kXzMagic, 6) != 0) return -1;

    uint8_t check_type = src[7] & 0x0Fu;
    size_t check_size = 0;
    if (check_type == 1u) check_size = 4u;       // CRC32
    else if (check_type == 4u) check_size = 8u;  // CRC64
    else if (check_type == 10u) check_size = 32u; // SHA-256
    else if (check_type != 0u) return -1;

    size_t pos = 12u;
    size_t out_pos = 0u;

    ThockyLzmaState st;
    memset(&st, 0, sizeof(st));
    bool props_valid = false;
    int64_t ret = -1;

    while (pos < src_len) {
        uint8_t hdr_size_b = src[pos];
        if (hdr_size_b == 0u) {
            ret = (int64_t)out_pos;
            break;
        }
        size_t blk_hdr_len = ((size_t)hdr_size_b + 1u) * 4u;
        if (pos + blk_hdr_len > src_len) { ret = -1; break; }

        size_t bh = pos + 1u;
        size_t bh_end = pos + blk_hdr_len - 4u; // excluding CRC32
        if (bh >= bh_end) { ret = -1; break; }
        uint8_t blk_flags = src[bh++];
        uint32_t num_filters = (uint32_t)(blk_flags & 0x03u) + 1u;
        if (num_filters != 1u) { ret = -1; break; }
        if (blk_flags & 0x40u) {
            uint64_t tmp = 0;
            if (!tlz_read_vli(src, bh_end, &bh, &tmp)) { ret = -1; break; }
        }
        if (blk_flags & 0x80u) {
            uint64_t tmp = 0;
            if (!tlz_read_vli(src, bh_end, &bh, &tmp)) { ret = -1; break; }
        }
        uint64_t filter_id = 0, props_len = 0;
        if (!tlz_read_vli(src, bh_end, &bh, &filter_id)
            || !tlz_read_vli(src, bh_end, &bh, &props_len)) {
            ret = -1; break;
        }
        if (filter_id != 0x21u || props_len != 1u || bh >= bh_end) {
            ret = -1; break;
        }
        pos += blk_hdr_len;
        size_t data_start = pos;

        // Decode LZMA2 chunks until 0x00 end-of-payload marker
        bool ok = true;
        bool block_done = false;
        while (pos < src_len) {
            uint8_t ctrl = src[pos++];
            if (ctrl == 0u) {
                block_done = true;
                break;
            }
            if (ctrl == 1u || ctrl == 2u) {
                if (pos + 2u > src_len) { ok = false; break; }
                size_t uncomp = (((size_t)src[pos] << 8) | (size_t)src[pos + 1u]) + 1u;
                pos += 2u;
                if (pos + uncomp > src_len || out_pos + uncomp > dst_cap) { ok = false; break; }
                memcpy(dst + out_pos, src + pos, uncomp);
                pos += uncomp;
                out_pos += uncomp;
            } else if (ctrl >= 0x80u) {
                if (pos + 4u > src_len) { ok = false; break; }
                uint32_t mode = (ctrl >> 5) & 0x03u;
                size_t uncomp = ((((size_t)(ctrl & 0x1Fu)) << 16)
                               | ((size_t)src[pos] << 8)
                               | (size_t)src[pos + 1u]) + 1u;
                size_t comp = (((size_t)src[pos + 2u] << 8) | (size_t)src[pos + 3u]) + 1u;
                pos += 4u;
                if (mode >= 2u) {
                    if (pos >= src_len) { ok = false; break; }
                    if (!tlz_set_props(&st, src[pos++])) { ok = false; break; }
                    props_valid = true;
                }
                if (!props_valid) { ok = false; break; }
                if (mode >= 1u) {
                    tlz_reset_probs(&st);
                }
                if (pos + comp > src_len || out_pos + uncomp > dst_cap) { ok = false; break; }
                size_t target = out_pos + uncomp;
                if (tlz_decode_chunk(&st, src + pos, comp, dst, dst_cap, &out_pos, target, true) != 0) {
                    ok = false; break;
                }
                pos += comp;
            } else {
                ok = false;
                break;
            }
        }
        if (!ok || !block_done) { ret = -1; break; }

        // Skip block padding to 4-byte boundary + integrity check bytes
        size_t data_len = pos - data_start;
        size_t pad = (4u - (data_len & 3u)) & 3u;
        if (pos + pad + check_size > src_len) { ret = -1; break; }
        pos += pad + check_size;
        ret = (int64_t)out_pos;
    }

    free(st.lit_probs);
    return ret;
}

// Decompress raw LZMA1 (ALONE format: 1-byte props, 4-byte LE dict, 8-byte LE size).
static inline int64_t tlz_decompress_alone(const uint8_t *src, size_t src_len, uint8_t *dst, size_t dst_cap) {
    if (src_len < 18) return -1;
    uint8_t prop = src[0];
    uint64_t uncomp = 0u;
    for (int i = 0; i < 8; i++) {
        uncomp |= ((uint64_t)src[5 + i]) << (i * 8);
    }
    bool has_limit = (uncomp != 0xFFFFFFFFFFFFFFFFULL);
    if (has_limit && uncomp > dst_cap) return -1;

    ThockyLzmaState st;
    memset(&st, 0, sizeof(st));
    if (!tlz_set_props(&st, prop)) return -1;
    tlz_reset_probs(&st);

    size_t out_pos = 0u;
    int rc = tlz_decode_chunk(
        &st, src + 13u, src_len - 13u, dst, dst_cap,
        &out_pos, has_limit ? (size_t)uncomp : dst_cap, has_limit
    );
    free(st.lit_probs);
    return (rc == 0) ? (int64_t)out_pos : -1;
}

static inline int64_t thocky_lzma_decompress_impl(
    const uint8_t *src,
    size_t src_len,
    uint8_t *dst,
    size_t dst_cap
) {
    if (!src || src_len < 6 || !dst || dst_cap == 0) return -1;
    static const uint8_t kXzMagic[6] = { 0xFDu, 0x37u, 0x7Au, 0x58u, 0x5Au, 0x00u };
    if (memcmp(src, kXzMagic, 6) == 0) {
        return tlz_decompress_xz(src, src_len, dst, dst_cap);
    }
    return tlz_decompress_alone(src, src_len, dst, dst_cap);
}

#ifdef __cplusplus
}
#endif
