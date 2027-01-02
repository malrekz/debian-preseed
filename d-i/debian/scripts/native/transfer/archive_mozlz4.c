/* Mozilla mozLz40 envelope: a single raw LZ4 block, not an LZ4 frame.
 * Invoked in the native archive owner's sandboxed worker, never on a GUI thread.
 * Bound the block size before allocating; this legacy format is not streaming. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <lz4.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define MOZ_LIMIT (256U * 1024U * 1024U)
static const unsigned char magic[8] = {'m','o','z','L','z','4','0',0};
static int read_all(int fd, void *buffer, size_t count) {
    unsigned char *p=buffer;
    while (count) {
        ssize_t n=read(fd,p,count);
        if (n<0 && errno==EINTR) continue;
        if (n<=0) return -1;
        p+=(size_t)n; count-=(size_t)n;
    }
    return 0;
}
static int at_eof(int fd) {
    unsigned char extra;
    ssize_t n;
    do { n=read(fd,&extra,1); } while (n<0 && errno==EINTR);
    return n==0;
}
static int write_all(const void *buffer,size_t count) {
    const unsigned char *p=buffer;
    while (count) {
        ssize_t n=write(STDOUT_FILENO,p,count);
        if (n<0 && errno==EINTR) continue;
        if (n<=0) return -1;
        p+=(size_t)n; count-=(size_t)n;
    }
    return 0;
}
int archive_mozlz4(const char *path,int decode) {
    if (!path || !*path || !getuid() || getuid()!=geteuid() || getgid()!=getegid() || isatty(STDOUT_FILENO)) return 1;
    int fd=open(path,O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
    if (fd<0) return 1;
    struct stat st; unsigned char hdr[12]; char *in=NULL,*out=NULL;
    int result=1;
    if (fstat(fd,&st)||!S_ISREG(st.st_mode)||st.st_size<0) goto done;
    uint64_t size=(uint64_t)st.st_size;
    if (decode) {
        if (size<13 || size>(uint64_t)LZ4_compressBound((int)MOZ_LIMIT)+12 ||
            read_all(fd,hdr,sizeof hdr)||memcmp(hdr,magic,sizeof magic)) goto done;
        uint32_t expected=(uint32_t)hdr[8]|((uint32_t)hdr[9]<<8)|((uint32_t)hdr[10]<<16)|((uint32_t)hdr[11]<<24);
        if (expected>MOZ_LIMIT) goto done;
        size-=12;
        /* A valid LZ4 block cannot exceed the compression bound for its
         * declared uncompressed length. Reject before allocating input. */
        if (size>(uint64_t)LZ4_compressBound((int)expected)) goto done;
        in=malloc((size_t)size); out=malloc(expected?expected:1);
        if (!in||!out||read_all(fd,in,(size_t)size)) goto done;
        int n=LZ4_decompress_safe(in,out,(int)size,(int)expected);
        if (n<0||(uint32_t)n!=expected) goto done;
        if (!at_eof(fd) || write_all(out,expected)) goto done;
    } else {
        if (size>MOZ_LIMIT) goto done;
        int capacity=LZ4_compressBound((int)size);
        if (capacity<=0) goto done;
        in=malloc(size?(size_t)size:1); out=malloc((size_t)capacity);
        if (!in||!out||read_all(fd,in,(size_t)size)) goto done;
        if (!at_eof(fd)) goto done;
        int n=LZ4_compress_default(in,out,(int)size,capacity);
        if (n<=0) goto done;
        memcpy(hdr,magic,sizeof magic);
        for (unsigned i=0;i<4;i++) hdr[8+i]=(unsigned char)(size>>(8*i));
        if (write_all(hdr,sizeof hdr)||write_all(out,(size_t)n)) goto done;
    }
    result=0;
done:
    free(in); free(out); close(fd); return result;
}
