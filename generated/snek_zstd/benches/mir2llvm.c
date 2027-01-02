#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <zstd.h>

typedef struct {
    const uint8_t *ptr;
    size_t len;
} Slice;

typedef struct {
    uint8_t *ptr;
    size_t len;
} MutSlice;

typedef struct {
    uint64_t tag;
    uint64_t val;
} Res;

extern void snek_zstd_decode_decode(Res *res, const Slice *src, const MutSlice *dst, size_t max_out);
extern void snek_zstd_encode_encode(Res *res, const Slice *src, const MutSlice *dst, const MutSlice *scratch, uint8_t level);
extern void snek_zstd_encode_encode_bound(Res *res, size_t input_len);
extern void snek_zstd_encode_encode_scratch_size(Res *res, size_t input_len, uint8_t level);

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

static void *xmalloc(size_t n) {
    void *p = malloc(n ? n : 1);
    if (!p) {
        fprintf(stderr, "oom (%zu bytes)\n", n);
        exit(1);
    }
    return p;
}

static uint8_t *read_file(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (!f) {
        perror(path);
        exit(1);
    }
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    if (sz < 0) {
        perror("ftell");
        exit(1);
    }
    fseek(f, 0, SEEK_SET);
    uint8_t *buf = xmalloc((size_t)sz);
    if (fread(buf, 1, (size_t)sz, f) != (size_t)sz) {
        perror("fread");
        exit(1);
    }
    fclose(f);
    *out_len = (size_t)sz;
    return buf;
}

static int cmp_double(const void *a, const void *b) {
    double da = *(const double *)a, db = *(const double *)b;
    return (da > db) - (da < db);
}

static void report(const char *label, double *vals, int n, size_t plain_bytes) {
    double sorted[32];
    memcpy(sorted, vals, (size_t)n * sizeof(double));
    qsort(sorted, (size_t)n, sizeof(double), cmp_double);
    double med = sorted[n / 2];
    double lo = sorted[0], hi = sorted[n - 1];
    double mbps = ((double)plain_bytes / (1024.0 * 1024.0)) / (med / 1000.0);
    printf("%-20s median=%8.2f ms  spread=[%8.2f .. %8.2f] ms  (%7.1f MiB/s)  runs:",
           label, med, lo, hi, mbps);
    for (int i = 0; i < n; i++) printf(" %.2f", vals[i]);
    printf("\n");
    fflush(stdout);
}

static size_t c_decode_all(const uint8_t *frame, size_t frame_len, uint8_t *dst, size_t dst_cap) {
    ZSTD_DStream *ds = ZSTD_createDStream();
    ZSTD_initDStream(ds);
    ZSTD_inBuffer in = { frame, frame_len, 0 };
    ZSTD_outBuffer out = { dst, dst_cap, 0 };
    while (in.pos < in.size) {
        size_t r = ZSTD_decompressStream(ds, &out, &in);
        if (ZSTD_isError(r)) {
            fprintf(stderr, "c_decode error: %s\n", ZSTD_getErrorName(r));
            exit(1);
        }
        if (r == 0 && in.pos < in.size) {
            ZSTD_initDStream(ds);
        }
    }
    ZSTD_freeDStream(ds);
    return out.pos;
}

static void verify_c_decode_exact(const uint8_t *frame, size_t frame_len, const uint8_t *plain, size_t plain_len) {
    ZSTD_DStream *ds = ZSTD_createDStream();
    ZSTD_initDStream(ds);
    uint8_t *tmp = xmalloc(1 << 20);
    ZSTD_inBuffer in = { frame, frame_len, 0 };
    size_t offset = 0;
    size_t last_r = 1;
    while (in.pos < in.size) {
        ZSTD_outBuffer out = { tmp, 1 << 20, 0 };
        last_r = ZSTD_decompressStream(ds, &out, &in);
        if (ZSTD_isError(last_r)) {
            fprintf(stderr, "libzstd failed to decode our frame: %s\n", ZSTD_getErrorName(last_r));
            exit(1);
        }
        if (offset + out.pos > plain_len || memcmp(plain + offset, tmp, out.pos) != 0) {
            fprintf(stderr, "libzstd decoded bytes differ at offset %zu\n", offset);
            exit(1);
        }
        offset += out.pos;
    }
    if (last_r != 0 || offset != plain_len) {
        fprintf(stderr, "libzstd EOF mismatch: last_r=%zu offset=%zu plain=%zu\n", last_r, offset, plain_len);
        exit(1);
    }
    free(tmp);
    ZSTD_freeDStream(ds);
}

int main(int argc, char **argv) {
    if (argc < 4) {
        fprintf(stderr, "usage: %s (plain|zst) PATH RUNS [PLAIN_SIZE] [--decode-only]\n", argv[0]);
        return 2;
    }
    int is_zst = strcmp(argv[1], "zst") == 0;
    const char *path = argv[2];
    int runs = atoi(argv[3]);
    if (runs < 1 || runs > 32) return 2;
    int decode_only = 0;
    size_t declared_plain = 0;
    for (int i = 4; i < argc; i++) {
        if (strcmp(argv[i], "--decode-only") == 0) decode_only = 1;
        else declared_plain = (size_t)strtoull(argv[i], NULL, 10);
    }

    size_t file_len = 0;
    uint8_t *file_data = read_file(path, &file_len);
    uint8_t *frame = NULL, *plain = NULL;
    size_t frame_len = 0, plain_len = 0;

    if (is_zst) {
        frame = file_data;
        frame_len = file_len;
        plain_len = declared_plain;
        plain = xmalloc(plain_len);
        size_t got = c_decode_all(frame, frame_len, plain, plain_len);
        if (got != plain_len) {
            fprintf(stderr, "expected %zu plain bytes, got %zu\n", plain_len, got);
            return 1;
        }
    } else {
        plain = file_data;
        plain_len = file_len;
        size_t bound = ZSTD_compressBound(plain_len);
        frame = xmalloc(bound);
        ZSTD_CCtx *cctx = ZSTD_createCCtx();
        ZSTD_CCtx_setParameter(cctx, ZSTD_c_compressionLevel, 3);
        ZSTD_CCtx_setParameter(cctx, ZSTD_c_checksumFlag, 1);
        size_t r = ZSTD_compress2(cctx, frame, bound, plain, plain_len);
        if (ZSTD_isError(r)) {
            fprintf(stderr, "c compress: %s\n", ZSTD_getErrorName(r));
            return 1;
        }
        ZSTD_freeCCtx(cctx);
        frame_len = r;
    }

    printf("=== %s (plain=%zu B, C-lvl3-frame=%zu B, zstd=%s, runs=%d) ===\n",
           path, plain_len, frame_len, ZSTD_versionString(), runs);
    fflush(stdout);

    uint8_t *dst = xmalloc(plain_len);
    double c_dec[32], m_dec[32];

    for (int i = 0; i < runs; i++) {
        for (int turn = 0; turn < 2; turn++) {
            int run_m = (i % 2 == 0) ? (turn == 1) : (turn == 0);
            if (!run_m) {
                double t0 = now_ms();
                size_t got = c_decode_all(frame, frame_len, dst, plain_len);
                double t1 = now_ms();
                if (got != plain_len) {
                    fprintf(stderr, "c_decode len mismatch\n");
                    return 1;
                }
                c_dec[i] = t1 - t0;
            } else {
                Slice s = { frame, frame_len };
                MutSlice d = { dst, plain_len };
                Res res = { 99, 0 };
                double t0 = now_ms();
                snek_zstd_decode_decode(&res, &s, &d, plain_len);
                double t1 = now_ms();
                if (res.tag != 0 || res.val != plain_len) {
                    fprintf(stderr, "mir2llvm decode err tag=%lu val=%lu\n",
                            (unsigned long)res.tag, (unsigned long)res.val);
                    return 1;
                }
                m_dec[i] = t1 - t0;
            }
            if (i == 0 && memcmp(dst, plain, plain_len) != 0) {
                fprintf(stderr, "decoded bytes differ!\n");
                return 1;
            }
        }
    }
    report("c_decode", c_dec, runs, plain_len);
    report("mir2llvm_decode", m_dec, runs, plain_len);
    {
        double s1[32], s2[32];
        memcpy(s1, c_dec, (size_t)runs * sizeof(double));
        memcpy(s2, m_dec, (size_t)runs * sizeof(double));
        qsort(s1, (size_t)runs, sizeof(double), cmp_double);
        qsort(s2, (size_t)runs, sizeof(double), cmp_double);
        printf("decode_ratio (mir2llvm / C): %.3fx\n", s2[runs / 2] / s1[runs / 2]);
    }
    free(dst);

    if (!decode_only) {
        Res bres = { 99, 0 }, sres = { 99, 0 };
        snek_zstd_encode_encode_bound(&bres, plain_len);
        snek_zstd_encode_encode_scratch_size(&sres, plain_len, 3);
        if (bres.tag != 0 || sres.tag != 0) {
            fprintf(stderr, "bound/scratch err\n");
            return 1;
        }
        size_t enc_cap = bres.val;
        if (ZSTD_compressBound(plain_len) > enc_cap) enc_cap = ZSTD_compressBound(plain_len);
        uint8_t *enc_dst = xmalloc(enc_cap);
        uint8_t *scratch = xmalloc(sres.val);
        double c_enc[32], m_enc[32];
        size_t c_bytes = 0, m_bytes = 0;

        for (int i = 0; i < runs; i++) {
            for (int turn = 0; turn < 2; turn++) {
                int run_m = (i % 2 == 0) ? (turn == 1) : (turn == 0);
                if (!run_m) {
                    ZSTD_CCtx *cctx = ZSTD_createCCtx();
                    ZSTD_CCtx_setParameter(cctx, ZSTD_c_compressionLevel, 3);
                    ZSTD_CCtx_setParameter(cctx, ZSTD_c_checksumFlag, 1);
                    double t0 = now_ms();
                    size_t r = ZSTD_compress2(cctx, enc_dst, enc_cap, plain, plain_len);
                    double t1 = now_ms();
                    ZSTD_freeCCtx(cctx);
                    if (ZSTD_isError(r)) {
                        fprintf(stderr, "c_encode err\n");
                        return 1;
                    }
                    c_bytes = r;
                    c_enc[i] = t1 - t0;
                } else {
                    Slice s = { plain, plain_len };
                    MutSlice d = { enc_dst, bres.val };
                    MutSlice sc = { scratch, sres.val };
                    Res res = { 99, 0 };
                    double t0 = now_ms();
                    snek_zstd_encode_encode(&res, &s, &d, &sc, 3);
                    double t1 = now_ms();
                    if (res.tag != 0) {
                        fprintf(stderr, "mir2llvm encode err tag=%lu val=%lu\n",
                                (unsigned long)res.tag, (unsigned long)res.val);
                        return 1;
                    }
                    m_bytes = res.val;
                    m_enc[i] = t1 - t0;
                    if (i == 0) verify_c_decode_exact(enc_dst, m_bytes, plain, plain_len);
                }
            }
        }
        report("c_encode", c_enc, runs, plain_len);
        report("mir2llvm_encode", m_enc, runs, plain_len);
        printf("encoded_bytes: mir2llvm=%zu  C=%zu  size_ratio=%.3fx\n",
               m_bytes, c_bytes, (double)m_bytes / (double)c_bytes);
        free(enc_dst);
        free(scratch);
    }

    free(plain);
    free(frame);
    return 0;
}
