// Argon2d (RFC 9106, version 0x13) memory fill for one pass and one lane, the
// IronDAG Stream B parameters. One work-group of 32 work-items fills the memory of
// one hash. The host computes H0 and the first two blocks and passes them in
// `seeds`. It also turns the last block into the tag.
//
// Pass 0 with one lane: block i (i >= 2) is G(B[i-1], B[ref]). ref is taken from
// the low 32 bits of B[i-1] over the i - 1 blocks before B[i-1]. Pass 0 does not
// XOR into the old block, so each block is written once.

#define LANE_BLOCKS 65536u
#define BLOCK_WORDS 128u

inline ulong fblamka(ulong x, ulong y) {
    const ulong lo = 0xFFFFFFFFul;
    return x + y + 2ul * ((x & lo) * (y & lo));
}

inline ulong rotr64(ulong w, uint c) {
    return rotate(w, (ulong)(64u - c));
}

#define GB(a, b, c, d)              \
    a = fblamka(a, b);              \
    d = rotr64(d ^ a, 32u);         \
    c = fblamka(c, d);              \
    b = rotr64(b ^ c, 24u);         \
    a = fblamka(a, b);              \
    d = rotr64(d ^ a, 16u);         \
    c = fblamka(c, d);              \
    b = rotr64(b ^ c, 63u);

// Apply GB to four words of W in local memory, given their indices.
#define GB_AT(W, i0, i1, i2, i3)                                        \
    {                                                                   \
        ulong a = W[i0], b = W[i1], c = W[i2], d = W[i3];               \
        GB(a, b, c, d);                                                 \
        W[i0] = a; W[i1] = b; W[i2] = c; W[i3] = d;                     \
    }

// Word q (0..15) of column j: two adjacent words from each of the eight rows.
#define COL(j, q) (2u * (j) + ((q) & 1u) + 16u * ((q) >> 1))

// Fills blocks [start, end) of each hash's lane. start == 0 also copies the two
// seed blocks in. When end == LANE_BLOCKS the last block goes to `out`. The memory
// of hash h is in buffer h / per_buf, at slot h % per_buf. Four buffers, because
// one OpenCL allocation is capped at a fraction of the card's memory.
__kernel __attribute__((reqd_work_group_size(32, 1, 1)))
void argon2d_fill(__global ulong* m0, __global ulong* m1, __global ulong* m2,
                  __global ulong* m3, uint per_buf, __global const ulong* seeds,
                  __global ulong* out, uint start, uint end)
{
    const uint h = get_group_id(0);
    const uint t = get_local_id(0);
    const uint buf = h / per_buf;
    __global ulong* base = buf == 0u ? m0 : buf == 1u ? m1 : buf == 2u ? m2 : m3;
    __global ulong* mem = base + (ulong)(h % per_buf) * LANE_BLOCKS * BLOCK_WORDS;

    __local ulong prev[BLOCK_WORDS];
    __local ulong R[BLOCK_WORDS];
    __local ulong W[BLOCK_WORDS];

    uint i = start;
    if (start == 0u) {
        for (uint k = t; k < 2u * BLOCK_WORDS; k += 32u) {
            mem[k] = seeds[(ulong)h * 2u * BLOCK_WORDS + k];
        }
        for (uint k = t; k < BLOCK_WORDS; k += 32u) {
            prev[k] = seeds[(ulong)h * 2u * BLOCK_WORDS + BLOCK_WORDS + k];
        }
        i = 2u;
    } else {
        // Each work-item reads back only the words it wrote, so no fence is needed
        // between launches beyond the kernel boundary itself.
        for (uint k = t; k < BLOCK_WORDS; k += 32u) {
            prev[k] = mem[(ulong)(i - 1u) * BLOCK_WORDS + k];
        }
    }
    barrier(CLK_LOCAL_MEM_FENCE);

    const uint row = (t >> 2) * 16u;
    const uint col = t >> 2;
    const uint k4 = t & 3u;

    for (; i < end; i++) {
        const ulong j1 = prev[0] & 0xFFFFFFFFul;
        const ulong area = (ulong)i - 1ul;
        const ulong x = (j1 * j1) >> 32;
        const ulong ref = area - 1ul - ((area * x) >> 32);
        __global const ulong* rb = mem + ref * BLOCK_WORDS;

        for (uint k = t; k < BLOCK_WORDS; k += 32u) {
            const ulong r = prev[k] ^ rb[k];
            R[k] = r;
            W[k] = r;
        }
        barrier(CLK_LOCAL_MEM_FENCE);

        // Rows: words 16r .. 16r+15 form one Blake2b state.
        GB_AT(W, row + k4, row + 4u + k4, row + 8u + k4, row + 12u + k4);
        barrier(CLK_LOCAL_MEM_FENCE);
        GB_AT(W, row + k4, row + 4u + ((k4 + 1u) & 3u), row + 8u + ((k4 + 2u) & 3u),
              row + 12u + ((k4 + 3u) & 3u));
        barrier(CLK_LOCAL_MEM_FENCE);

        // Columns.
        GB_AT(W, COL(col, k4), COL(col, 4u + k4), COL(col, 8u + k4), COL(col, 12u + k4));
        barrier(CLK_LOCAL_MEM_FENCE);
        GB_AT(W, COL(col, k4), COL(col, 4u + ((k4 + 1u) & 3u)),
              COL(col, 8u + ((k4 + 2u) & 3u)), COL(col, 12u + ((k4 + 3u) & 3u)));
        barrier(CLK_LOCAL_MEM_FENCE);

        for (uint k = t; k < BLOCK_WORDS; k += 32u) {
            const ulong v = W[k] ^ R[k];
            prev[k] = v;
            mem[(ulong)i * BLOCK_WORDS + k] = v;
        }
        barrier(CLK_LOCAL_MEM_FENCE);
    }

    if (end == LANE_BLOCKS) {
        for (uint k = t; k < BLOCK_WORDS; k += 32u) {
            out[(ulong)h * BLOCK_WORDS + k] = prev[k];
        }
    }
}
