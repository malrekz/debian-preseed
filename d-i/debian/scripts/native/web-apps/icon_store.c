/* Safe, bounded local icon ingestion and rasterization for Web Apps Manager.
 * Accepts ONLY local PNG, JPEG, or WebP images (<= 2 MiB, <= 2048x2048).
 * Rejects SVG/XML/vector/animation/unknown formats before any pixel decode.
 * Checks header dimensions before pixel buffer allocation, scales cleanly with
 * premultiplied-alpha filtering to 128x128 RGBA, and encodes a bounded PNG. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/openat2.h>
#include <math.h>
#include <png.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <jpeglib.h>
#include <webp/decode.h>

#define ICON_MAX_INPUT  (2U * 1024U * 1024U)
#define ICON_MAX_DIM    2048U
#define ICON_OUT_DIM    128U
#define ICON_MAX_OUTPUT (256U * 1024U)

static int icon_user_ok(uint32_t uid) {
    return uid != 0 && uid == getuid() && uid == geteuid();
}

static int icon_leaf_ok(const char *name) {
    if (!name || !*name || strlen(name) > NAME_MAX ||
        !strcmp(name, ".") || !strcmp(name, "..")) return 0;
    for (const unsigned char *p = (const unsigned char *)name; *p; ++p)
        if (*p == '/' || *p < 32 || *p == 127) return 0;
    return 1;
}

static int icon_open_below(int parent, const char *path, uint64_t flags, int xdev) {
    struct open_how how;
    memset(&how, 0, sizeof how);
    how.flags = flags;
    how.resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS |
                  (xdev ? RESOLVE_NO_XDEV : 0);
    return (int)syscall(SYS_openat2, parent, path, &how, sizeof how);
}

static int icon_read_reg_fd(int fd, uint32_t uid, uint8_t *out, size_t cap, size_t *out_len) {
    struct stat before, after;
    if (fstat(fd, &before) != 0 || !S_ISREG(before.st_mode) ||
        before.st_uid != uid || before.st_size <= 0 ||
        (uint64_t)before.st_size > ICON_MAX_INPUT ||
        (size_t)before.st_size > cap) {
        return -1;
    }
    size_t want = (size_t)before.st_size;
    size_t off = 0;
    while (off < want) {
        ssize_t n = read(fd, out + off, want - off);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        off += (size_t)n;
    }
    uint8_t extra = 0;
    ssize_t tail;
    do { tail = read(fd, &extra, 1); } while (tail < 0 && errno == EINTR);
    if (tail != 0) return -1;
    if (fstat(fd, &after) != 0 || after.st_dev != before.st_dev ||
        after.st_ino != before.st_ino || after.st_size != before.st_size) {
        return -1;
    }
    *out_len = off;
    return 0;
}

/* Read an icon file strictly relative to the verified account home directory
 * (openat2 RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV). */
int webapp_icon_read_home(const char *home, const char *relative, uint32_t uid,
                          uint8_t *out, size_t cap, size_t *out_len) {
    if (!icon_user_ok(uid) || !home || home[0] != '/' || !home[1] ||
        !relative || !*relative || relative[0] == '/' || strlen(relative) >= PATH_MAX ||
        !out || cap < ICON_MAX_INPUT || !out_len) return -1;

    struct open_how hhow;
    memset(&hhow, 0, sizeof hhow);
    hhow.flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC;
    hhow.resolve = RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS;
    int dir = (int)syscall(SYS_openat2, AT_FDCWD, home, &hhow, sizeof hhow);
    if (dir < 0) return -1;
    struct stat hst;
    if (fstat(dir, &hst) != 0 || !S_ISDIR(hst.st_mode) || hst.st_uid != uid || (hst.st_mode & 0022)) {
        close(dir);
        return -1;
    }

    const char *part = relative;
    int rc = -1;
    for (;;) {
        const char *slash = strchr(part, '/');
        size_t n = slash ? (size_t)(slash - part) : strlen(part);
        if (!n || n > NAME_MAX) break;
        char leaf[NAME_MAX + 1];
        memcpy(leaf, part, n);
        leaf[n] = '\0';
        if (!icon_leaf_ok(leaf)) break;
        if (!slash) {
            int ffd = icon_open_below(dir, leaf, O_RDONLY | O_NONBLOCK | O_CLOEXEC, 1);
            if (ffd >= 0) {
                rc = icon_read_reg_fd(ffd, uid, out, cap, out_len);
                close(ffd);
            }
            break;
        }
        int next = icon_open_below(dir, leaf, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 1);
        if (next < 0) break;
        struct stat dst;
        if (fstat(next, &dst) != 0 || !S_ISDIR(dst.st_mode) || dst.st_uid != uid || (dst.st_mode & 0022)) {
            close(next);
            break;
        }
        close(dir);
        dir = next;
        part = slash + 1;
    }
    close(dir);
    return rc;
}

/* Read an icon file exported via XDG Document Portal under /run/user/<uid>/doc/<id>/<leaf>. */
int webapp_icon_read_portal_doc(const char *runtime_dir, const char *doc_id, const char *leaf,
                                uint32_t uid, uint8_t *out, size_t cap, size_t *out_len) {
    if (!icon_user_ok(uid) || !runtime_dir || runtime_dir[0] != '/' ||
        !icon_leaf_ok(doc_id) || !icon_leaf_ok(leaf) ||
        !out || cap < ICON_MAX_INPUT || !out_len) return -1;

    struct open_how rhow;
    memset(&rhow, 0, sizeof rhow);
    rhow.flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC;
    rhow.resolve = RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS;
    int rfd = (int)syscall(SYS_openat2, AT_FDCWD, runtime_dir, &rhow, sizeof rhow);
    if (rfd < 0) return -1;
    struct stat rst;
    if (fstat(rfd, &rst) != 0 || !S_ISDIR(rst.st_mode) || rst.st_uid != uid || (rst.st_mode & 0077)) {
        close(rfd);
        return -1;
    }
    /* /run/user/<uid>/doc is a FUSE mount owned by uid; do not pass RESOLVE_NO_XDEV on doc itself. */
    int docfd = icon_open_below(rfd, "doc", O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    close(rfd);
    if (docfd < 0) return -1;
    struct stat dst;
    if (fstat(docfd, &dst) != 0 || !S_ISDIR(dst.st_mode) || dst.st_uid != uid) {
        close(docfd);
        return -1;
    }
    int idfd = icon_open_below(docfd, doc_id, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 1);
    close(docfd);
    if (idfd < 0) return -1;
    int ffd = icon_open_below(idfd, leaf, O_RDONLY | O_NONBLOCK | O_CLOEXEC, 1);
    close(idfd);
    if (ffd < 0) return -1;
    int rc = icon_read_reg_fd(ffd, uid, out, cap, out_len);
    close(ffd);
    return rc;
}

/* ---- PNG Decode ---- */
typedef struct {
    const uint8_t *data;
    size_t len;
    size_t pos;
} PngMemReader;

static void png_mem_read_cb(png_structp png_ptr, png_bytep dst, png_size_t count) {
    PngMemReader *r = (PngMemReader *)png_get_io_ptr(png_ptr);
    if (!r || count > r->len - r->pos) png_error(png_ptr, "truncated png");
    memcpy(dst, r->data + r->pos, count);
    r->pos += count;
}

static void png_silent_error(png_structp png_ptr, png_const_charp msg) {
    (void)msg;
    longjmp(png_jmpbuf(png_ptr), 1);
}

static void png_silent_warn(png_structp png_ptr, png_const_charp msg) {
    (void)png_ptr;
    (void)msg;
}

static int decode_png_rgba(const uint8_t *in, size_t in_len,
                           uint8_t **out_rgba, uint32_t *out_w, uint32_t *out_h) {
    if (in_len < 8 || png_sig_cmp((png_const_bytep)in, 0, 8) != 0) return -1;
    png_structp png_ptr = png_create_read_struct(PNG_LIBPNG_VER_STRING, NULL,
                                                 png_silent_error, png_silent_warn);
    if (!png_ptr) return -1;
    png_infop info_ptr = png_create_info_struct(png_ptr);
    if (!info_ptr) {
        png_destroy_read_struct(&png_ptr, NULL, NULL);
        return -1;
    }

    uint8_t *volatile pixels = NULL;
    png_bytep *volatile rows = NULL;

    if (setjmp(png_jmpbuf(png_ptr))) {
        free(rows);
        free(pixels);
        png_destroy_read_struct(&png_ptr, &info_ptr, NULL);
        return -1;
    }

    png_set_user_limits(png_ptr, ICON_MAX_DIM, ICON_MAX_DIM);
    PngMemReader reader = { in, in_len, 0 };
    png_set_read_fn(png_ptr, &reader, png_mem_read_cb);
    png_read_info(png_ptr, info_ptr);

    png_uint_32 w = 0, h = 0;
    int bit_depth = 0, color_type = 0;
    png_get_IHDR(png_ptr, info_ptr, &w, &h, &bit_depth, &color_type, NULL, NULL, NULL);
    if (w == 0 || h == 0 || w > ICON_MAX_DIM || h > ICON_MAX_DIM) {
        png_destroy_read_struct(&png_ptr, &info_ptr, NULL);
        return -1;
    }

    if (bit_depth == 16) png_set_strip_16(png_ptr);
    if (color_type == PNG_COLOR_TYPE_PALETTE) png_set_palette_to_rgb(png_ptr);
    if (color_type == PNG_COLOR_TYPE_GRAY && bit_depth < 8) png_set_expand_gray_1_2_4_to_8(png_ptr);
    if (png_get_valid(png_ptr, info_ptr, PNG_INFO_tRNS)) png_set_tRNS_to_alpha(png_ptr);
    if (color_type == PNG_COLOR_TYPE_GRAY || color_type == PNG_COLOR_TYPE_GRAY_ALPHA)
        png_set_gray_to_rgb(png_ptr);
    if (color_type == PNG_COLOR_TYPE_RGB || color_type == PNG_COLOR_TYPE_GRAY ||
        color_type == PNG_COLOR_TYPE_PALETTE)
        png_set_filler(png_ptr, 0xFF, PNG_FILLER_AFTER);
    png_read_update_info(png_ptr, info_ptr);

    if (png_get_rowbytes(png_ptr, info_ptr) != (size_t)w * 4U) {
        png_destroy_read_struct(&png_ptr, &info_ptr, NULL);
        return -1;
    }

    if (w == 0 || h == 0 || (size_t)w > SIZE_MAX / 4U / (size_t)h ||
        (size_t)h > SIZE_MAX / sizeof(png_bytep)) {
        png_destroy_read_struct(&png_ptr, &info_ptr, NULL);
        return -1;
    }
    size_t total = (size_t)w * (size_t)h * 4U;
    pixels = (uint8_t *)malloc(total);
    rows = (png_bytep *)malloc((size_t)h * sizeof(png_bytep));
    if (!pixels || !rows) {
        free(rows);
        free(pixels);
        png_destroy_read_struct(&png_ptr, &info_ptr, NULL);
        return -1;
    }
    for (png_uint_32 y = 0; y < h; ++y) rows[y] = pixels + (size_t)y * (size_t)w * 4U;
    png_read_image(png_ptr, rows);
    png_read_end(png_ptr, NULL);

    free(rows);
    png_destroy_read_struct(&png_ptr, &info_ptr, NULL);
    *out_rgba = pixels;
    *out_w = (uint32_t)w;
    *out_h = (uint32_t)h;
    return 0;
}

/* ---- JPEG Decode ---- */
typedef struct {
    struct jpeg_error_mgr pub;
    jmp_buf env;
} JpegErrMgr;

static void jpeg_err_exit(j_common_ptr cinfo) {
    JpegErrMgr *mgr = (JpegErrMgr *)cinfo->err;
    longjmp(mgr->env, 1);
}

static void jpeg_output_noop(j_common_ptr cinfo) {
    (void)cinfo;
}

static int decode_jpeg_rgba(const uint8_t *in, size_t in_len,
                            uint8_t **out_rgba, uint32_t *out_w, uint32_t *out_h) {
    if (in_len < 3 || in[0] != 0xFF || in[1] != 0xD8 || in[2] != 0xFF) return -1;

    struct jpeg_decompress_struct cinfo;
    memset(&cinfo, 0, sizeof cinfo);
    JpegErrMgr jerr;
    uint8_t *volatile pixels = NULL;
    uint8_t *volatile row_buf = NULL;

    cinfo.err = jpeg_std_error(&jerr.pub);
    jerr.pub.error_exit = jpeg_err_exit;
    jerr.pub.output_message = jpeg_output_noop;

    if (setjmp(jerr.env)) {
        free(row_buf);
        free(pixels);
        jpeg_destroy_decompress(&cinfo);
        return -1;
    }

    jpeg_create_decompress(&cinfo);
    jpeg_mem_src(&cinfo, (const unsigned char *)in, (unsigned long)in_len);
    if (jpeg_read_header(&cinfo, TRUE) != JPEG_HEADER_OK) {
        jpeg_destroy_decompress(&cinfo);
        return -1;
    }
    if (cinfo.image_width == 0 || cinfo.image_height == 0 ||
        cinfo.image_width > ICON_MAX_DIM || cinfo.image_height > ICON_MAX_DIM) {
        jpeg_destroy_decompress(&cinfo);
        return -1;
    }

    cinfo.out_color_space = JCS_RGB;
    if (!jpeg_start_decompress(&cinfo)) {
        jpeg_destroy_decompress(&cinfo);
        return -1;
    }
    uint32_t w = cinfo.output_width;
    uint32_t h = cinfo.output_height;
    if (w == 0 || h == 0 || w > ICON_MAX_DIM || h > ICON_MAX_DIM ||
        (size_t)w > SIZE_MAX / 4U / (size_t)h || cinfo.output_components != 3) {
        jpeg_destroy_decompress(&cinfo);
        return -1;
    }

    pixels = (uint8_t *)malloc((size_t)w * (size_t)h * 4U);
    row_buf = (uint8_t *)malloc((size_t)w * 3U);
    if (!pixels || !row_buf) {
        free(row_buf);
        free(pixels);
        jpeg_destroy_decompress(&cinfo);
        return -1;
    }

    while (cinfo.output_scanline < h) {
        uint32_t y = cinfo.output_scanline;
        JSAMPROW ptr = row_buf;
        if (jpeg_read_scanlines(&cinfo, &ptr, 1) != 1) {
            free(row_buf);
            free(pixels);
            jpeg_destroy_decompress(&cinfo);
            return -1;
        }
        uint8_t *dst = pixels + (size_t)y * (size_t)w * 4U;
        for (uint32_t x = 0; x < w; ++x) {
            dst[x * 4U + 0] = row_buf[x * 3U + 0];
            dst[x * 4U + 1] = row_buf[x * 3U + 1];
            dst[x * 4U + 2] = row_buf[x * 3U + 2];
            dst[x * 4U + 3] = 255U;
        }
    }
    jpeg_finish_decompress(&cinfo);
    jpeg_destroy_decompress(&cinfo);
    free(row_buf);

    *out_rgba = pixels;
    *out_w = w;
    *out_h = h;
    return 0;
}

/* ---- WebP Decode ---- */
static int decode_webp_rgba(const uint8_t *in, size_t in_len,
                            uint8_t **out_rgba, uint32_t *out_w, uint32_t *out_h) {
    if (in_len < 12 || memcmp(in, "RIFF", 4) != 0 || memcmp(in + 8, "WEBP", 4) != 0)
        return -1;
    int iw = 0, ih = 0;
    if (!WebPGetInfo(in, in_len, &iw, &ih)) return -1;
    if (iw <= 0 || ih <= 0 || (uint32_t)iw > ICON_MAX_DIM || (uint32_t)ih > ICON_MAX_DIM ||
        (size_t)iw > SIZE_MAX / 4U / (size_t)ih || iw > INT_MAX / 4)
        return -1;
    size_t total = (size_t)iw * (size_t)ih * 4U;
    uint8_t *copy = (uint8_t *)malloc(total);
    if (!copy) return -1;
    if (!WebPDecodeRGBAInto(in, in_len, copy, total, iw * 4)) {
        free(copy);
        return -1;
    }
    *out_rgba = copy;
    *out_w = (uint32_t)iw;
    *out_h = (uint32_t)ih;
    return 0;
}

/* ---- High-Quality Premultiplied Aspect-Preserving Resize to 128x128 ---- */
static uint8_t clamp_u8(double v) {
    if (v <= 0.0) return 0;
    if (v >= 255.0) return 255;
    return (uint8_t)(v + 0.5);
}

static void scale_to_128_rgba(const uint8_t *src, uint32_t sw, uint32_t sh, uint8_t dst[ICON_OUT_DIM * ICON_OUT_DIM * 4U]) {
    memset(dst, 0, ICON_OUT_DIM * ICON_OUT_DIM * 4U);
    uint32_t tw, th;
    if (sw >= sh) {
        tw = ICON_OUT_DIM;
        th = (uint32_t)((double)sh * (double)ICON_OUT_DIM / (double)sw + 0.5);
        if (th < 1U) th = 1U;
        if (th > ICON_OUT_DIM) th = ICON_OUT_DIM;
    } else {
        th = ICON_OUT_DIM;
        tw = (uint32_t)((double)sw * (double)ICON_OUT_DIM / (double)sh + 0.5);
        if (tw < 1U) tw = 1U;
        if (tw > ICON_OUT_DIM) tw = ICON_OUT_DIM;
    }
    uint32_t ox = (ICON_OUT_DIM - tw) / 2U;
    uint32_t oy = (ICON_OUT_DIM - th) / 2U;

    int downscale = (sw > tw || sh > th);
    const double scale_x = (double)sw / (double)tw;
    const double scale_y = (double)sh / (double)th;
    const double inv255 = 1.0 / 255.0;
    for (uint32_t y = 0; y < th; ++y) {
        for (uint32_t x = 0; x < tw; ++x) {
            double pr = 0.0, pg = 0.0, pb = 0.0, pa = 0.0;
            if (downscale) {
                /* Area/box filter over source footprint for alias-free downscaling. */
                double x0 = (double)x * scale_x;
                double x1 = (double)(x + 1U) * scale_x;
                double y0 = (double)y * scale_y;
                double y1 = (double)(y + 1U) * scale_y;
                uint32_t ix0 = (uint32_t)floor(x0);
                uint32_t ix1 = (uint32_t)ceil(x1);
                uint32_t iy0 = (uint32_t)floor(y0);
                uint32_t iy1 = (uint32_t)ceil(y1);
                if (ix1 > sw) ix1 = sw;
                if (iy1 > sh) iy1 = sh;
                double wsum = 0.0;
                for (uint32_t sy = iy0; sy < iy1; ++sy) {
                    double wy = fmin(y1, (double)(sy + 1U)) - fmax(y0, (double)sy);
                    if (wy <= 0.0) continue;
                    for (uint32_t sx = ix0; sx < ix1; ++sx) {
                        double wx = fmin(x1, (double)(sx + 1U)) - fmax(x0, (double)sx);
                        if (wx <= 0.0) continue;
                        double wt = wx * wy;
                        const uint8_t *p = src + ((size_t)sy * (size_t)sw + (size_t)sx) * 4U;
                        double a = (double)p[3] * inv255;
                        pr += (double)p[0] * a * wt;
                        pg += (double)p[1] * a * wt;
                        pb += (double)p[2] * a * wt;
                        pa += a * wt;
                        wsum += wt;
                    }
                }
                if (wsum > 0.0) {
                    pr /= wsum; pg /= wsum; pb /= wsum; pa /= wsum;
                }
            } else {
                /* Premultiplied bilinear filter for upscale or 1:1 copy. */
                double fx = ((double)x + 0.5) * scale_x - 0.5;
                double fy = ((double)y + 0.5) * scale_y - 0.5;
                if (fx < 0.0) fx = 0.0;
                if (fy < 0.0) fy = 0.0;
                uint32_t x0 = (uint32_t)floor(fx);
                uint32_t y0 = (uint32_t)floor(fy);
                uint32_t x1 = (x0 + 1U < sw) ? x0 + 1U : sw - 1U;
                uint32_t y1 = (y0 + 1U < sh) ? y0 + 1U : sh - 1U;
                double tx = fx - (double)x0;
                double ty = fy - (double)y0;
                uint32_t xs[2] = { x0, x1 };
                uint32_t ys[2] = { y0, y1 };
                double wxs[2] = { 1.0 - tx, tx };
                double wys[2] = { 1.0 - ty, ty };
                for (int j = 0; j < 2; ++j) {
                    for (int i = 0; i < 2; ++i) {
                        double wt = wxs[i] * wys[j];
                        const uint8_t *p = src + ((size_t)ys[j] * (size_t)sw + (size_t)xs[i]) * 4U;
                        double a = (double)p[3] * inv255;
                        pr += (double)p[0] * a * wt;
                        pg += (double)p[1] * a * wt;
                        pb += (double)p[2] * a * wt;
                        pa += a * wt;
                    }
                }
            }
            uint8_t *out = dst + ((size_t)(oy + y) * ICON_OUT_DIM + (size_t)(ox + x)) * 4U;
            if (pa > 1e-6) {
                out[0] = clamp_u8(pr / pa);
                out[1] = clamp_u8(pg / pa);
                out[2] = clamp_u8(pb / pa);
                out[3] = clamp_u8(pa * 255.0);
            }
        }
    }
}

/* ---- Bounded PNG Encode ---- */
typedef struct {
    uint8_t *buf;
    size_t cap;
    size_t len;
} PngMemWriter;

static void png_mem_write_cb(png_structp png_ptr, png_bytep data, png_size_t length) {
    PngMemWriter *w = (PngMemWriter *)png_get_io_ptr(png_ptr);
    if (!w || length > w->cap - w->len) png_error(png_ptr, "icon png output exceeded bound");
    memcpy(w->buf + w->len, data, length);
    w->len += length;
}

static void png_mem_flush_cb(png_structp png_ptr) {
    (void)png_ptr;
}

static int encode_png_128(const uint8_t rgba[ICON_OUT_DIM * ICON_OUT_DIM * 4U],
                          uint8_t *out, size_t out_cap, size_t *out_len) {
    png_structp png_ptr = png_create_write_struct(PNG_LIBPNG_VER_STRING, NULL,
                                                  png_silent_error, png_silent_warn);
    if (!png_ptr) return -1;
    png_infop info_ptr = png_create_info_struct(png_ptr);
    if (!info_ptr) {
        png_destroy_write_struct(&png_ptr, NULL);
        return -1;
    }
    if (setjmp(png_jmpbuf(png_ptr))) {
        png_destroy_write_struct(&png_ptr, &info_ptr);
        return -1;
    }
    PngMemWriter writer = { out, out_cap, 0 };
    png_set_write_fn(png_ptr, &writer, png_mem_write_cb, png_mem_flush_cb);
    png_set_compression_level(png_ptr, 6);
    png_set_IHDR(png_ptr, info_ptr, ICON_OUT_DIM, ICON_OUT_DIM, 8,
                 PNG_COLOR_TYPE_RGBA, PNG_INTERLACE_NONE,
                 PNG_COMPRESSION_TYPE_DEFAULT, PNG_FILTER_TYPE_DEFAULT);
    png_write_info(png_ptr, info_ptr);

    png_bytep rows[ICON_OUT_DIM];
    for (uint32_t y = 0; y < ICON_OUT_DIM; ++y)
        rows[y] = (png_bytep)(rgba + (size_t)y * ICON_OUT_DIM * 4U);
    png_write_image(png_ptr, rows);
    png_write_end(png_ptr, NULL);
    png_destroy_write_struct(&png_ptr, &info_ptr);

    if (writer.len == 0 || writer.len > ICON_MAX_OUTPUT) return -1;
    *out_len = writer.len;
    return 0;
}

/* Pure in-memory rasterizer entry point: PNG/JPEG/WebP -> normalized 128x128 PNG. */
int webapp_icon_rasterize(const uint8_t *in, size_t in_len,
                          uint8_t *out, size_t out_cap, size_t *out_len) {
    if (!in || in_len < 8 || in_len > ICON_MAX_INPUT ||
        !out || out_cap < ICON_MAX_OUTPUT || !out_len) return -1;

    uint8_t *rgba = NULL;
    uint32_t w = 0, h = 0;
    int rc = -1;

    if (in_len >= 8 && png_sig_cmp((png_const_bytep)in, 0, 8) == 0) {
        rc = decode_png_rgba(in, in_len, &rgba, &w, &h);
    } else if (in_len >= 3 && in[0] == 0xFF && in[1] == 0xD8 && in[2] == 0xFF) {
        rc = decode_jpeg_rgba(in, in_len, &rgba, &w, &h);
    } else if (in_len >= 12 && memcmp(in, "RIFF", 4) == 0 && memcmp(in + 8, "WEBP", 4) == 0) {
        rc = decode_webp_rgba(in, in_len, &rgba, &w, &h);
    } else {
        return -1; /* Reject SVG, XML, GIF, BMP, ICO, unknown formats */
    }

    if (rc != 0 || !rgba) return -1;

    uint8_t *scaled = (uint8_t *)malloc(ICON_OUT_DIM * ICON_OUT_DIM * 4U);
    if (!scaled) {
        free(rgba);
        return -1;
    }
    scale_to_128_rgba(rgba, w, h, scaled);
    free(rgba);

    size_t written = 0;
    rc = encode_png_128(scaled, out, out_cap, &written);
    free(scaled);
    if (rc != 0) return -1;
    *out_len = written;
    return 0;
}

/* Pure in-memory contract self-test (no filesystem, no network, no display). */
int webapp_icon_self_test(void) {
    /* 1. Synthesize a valid 128x128 RGBA PNG via encode_png_128, then round-trip rasterize it. */
    uint8_t *solid = (uint8_t *)malloc(ICON_OUT_DIM * ICON_OUT_DIM * 4U);
    uint8_t *png_a = (uint8_t *)malloc(ICON_MAX_OUTPUT);
    uint8_t *png_b = (uint8_t *)malloc(ICON_MAX_OUTPUT);
    if (!solid || !png_a || !png_b) {
        free(solid); free(png_a); free(png_b);
        return 0;
    }
    for (size_t i = 0; i < ICON_OUT_DIM * ICON_OUT_DIM; ++i) {
        solid[i * 4U + 0] = 0x33;
        solid[i * 4U + 1] = 0x77;
        solid[i * 4U + 2] = 0xCC;
        solid[i * 4U + 3] = 0xFF;
    }
    size_t len_a = 0, len_b = 0;
    int ok = 1;
    if (encode_png_128(solid, png_a, ICON_MAX_OUTPUT, &len_a) != 0 || len_a < 64) ok = 0;
    if (ok && webapp_icon_rasterize(png_a, len_a, png_b, ICON_MAX_OUTPUT, &len_b) != 0) ok = 0;
    if (ok && (len_b < 24 || png_sig_cmp((png_const_bytep)png_b, 0, 8) != 0)) ok = 0;

    /* 2. Verify SVG / XML rejection before decode. */
    const char *svg = "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"64\" height=\"64\"></svg>";
    size_t bad_len = 0;
    if (ok && webapp_icon_rasterize((const uint8_t *)svg, strlen(svg), png_b, ICON_MAX_OUTPUT, &bad_len) == 0)
        ok = 0;

    /* 3. Verify oversized PNG header (4096x4096) rejected before pixel allocation. */
    uint8_t fake_big[33] = {
        0x89,'P','N','G',0x0D,0x0A,0x1A,0x0A,
        0x00,0x00,0x00,0x0D, 'I','H','D','R',
        0x00,0x00,0x10,0x00, /* width = 4096 */
        0x00,0x00,0x10,0x00, /* height = 4096 */
        0x08,0x06,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00
    };
    if (ok && webapp_icon_rasterize(fake_big, sizeof fake_big, png_b, ICON_MAX_OUTPUT, &bad_len) == 0)
        ok = 0;

    free(solid);
    free(png_a);
    free(png_b);
    return ok;
}
