## Descriptor admission and the fixed one-byte authorization gate.
## No polling or timeout owner is added: the sandbox parent pins and bounds
## the blocked init. Inherited payload descriptors are deliberately untouched.
{.emit: """
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <unistd.h>
#include <stddef.h>
static int native_gate_read(int fd) {
    struct stat s;
    char byte = 0;
    int flags = fcntl(fd, F_GETFL);
    ssize_t n = -1;
    if (fd >= 3 && flags >= 0 && (flags & O_ACCMODE) == O_RDONLY &&
        !fstat(fd, &s) && S_ISFIFO(s.st_mode)) {
        do { n = read(fd, &byte, 1); } while (n < 0 && errno == EINTR);
    }
    /* close consumes this process's descriptor even when admission fails.
       Never retry close on Linux, and never close inherited payload fds. */
    close(fd);
    return n == 1 && byte == '1';
}
/* Inspect a sealed argument file without changing the open-file offset.
   Bubblewrap consumes this exact descriptor after native admission. */
static int native_sealed_size(int fd, size_t capacity, int inherited) {
    struct stat s;
    int flags = fcntl(fd,F_GETFD);
    int seals = fcntl(fd,F_GET_SEALS);
    const int required = F_SEAL_SEAL|F_SEAL_SHRINK|F_SEAL_GROW|F_SEAL_WRITE;
    if (fd < 3 || flags < 0 || (inherited && (flags & FD_CLOEXEC)) || seals < 0 ||
        (seals & required) != required || fstat(fd,&s) ||
        !S_ISREG(s.st_mode) || s.st_size <= 0 ||
        (unsigned long long)s.st_size > capacity || lseek(fd,0,SEEK_CUR) != 0)
        return -1;
    return (int)s.st_size;
}
static int native_sealed_read(int fd, void *buffer, size_t capacity, int inherited) {
    int admitted = native_sealed_size(fd,capacity,inherited);
    if (admitted <= 0 || (size_t)admitted != capacity) return -1;
    size_t used = 0, length = (size_t)admitted;
    while (used < length) {
        ssize_t n = pread(fd,(char *)buffer+used,length-used,(off_t)used);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        used += (size_t)n;
    }
    return (int)used;
}
/* Create a new immutable argument block for a single exec of Bubblewrap.
   No pathname, temporary directory or inherited input FD is retained. */
static int native_sealed_create(const void *buffer, size_t length, int inherited) {
    int fd = memfd_create("labwc-sandbox-args", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (fd < 0) return -1;
    if (fd < 3) goto fail;
    size_t used = 0;
    while (used < length) {
        ssize_t n = write(fd,(const char *)buffer+used,length-used);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) goto fail;
        used += (size_t)n;
    }
    if (lseek(fd,0,SEEK_SET) != 0 ||
        fcntl(fd,F_ADD_SEALS,F_SEAL_SEAL|F_SEAL_SHRINK|F_SEAL_GROW|F_SEAL_WRITE) ||
        (inherited && fcntl(fd,F_SETFD,0))) goto fail;
    return fd;
fail:
    close(fd);
    return -1;
}
""".}
proc readRaw(fd: cint): cint {.importc: "native_gate_read", nodecl.}

proc parseDescriptor*(raw: string): cint =
  if raw.len == 0 or raw.len > 10 or (raw.len > 1 and raw[0] == '0'):
    raise newException(ValueError, "invalid descriptor")
  var value: int64
  for ch in raw:
    if ch notin {'0'..'9'}: raise newException(ValueError, "invalid descriptor")
    value = value * 10 + int64(ord(ch) - ord('0'))
    if value > int64(high(cint)): raise newException(ValueError, "invalid descriptor")
  if value < 3: raise newException(ValueError, "invalid descriptor")
  cint(value)

proc consumeAuthorization*(fd: cint): bool =
  if fd < 3: return false
  readRaw(fd) != 0


const maxSandboxArgumentBytes* = 1024 * 1024

proc sealedSizeRaw(fd: cint; capacity: csize_t; inherited: cint): cint
  {.importc: "native_sealed_size", nodecl.}

proc readSealedRaw(fd: cint; data: pointer; capacity: csize_t; inherited: cint): cint
  {.importc: "native_sealed_read", nodecl.}

proc readSealed(fd: cint; maximum: int; inherited: bool): string =
  if fd < 3 or maximum notin 1..maxSandboxArgumentBytes:
    raise newException(ValueError, "invalid sealed descriptor request")
  let length = sealedSizeRaw(fd,csize_t(maximum),(if inherited: 1.cint else: 0.cint))
  if length <= 0: raise newException(ValueError, "invalid sealed sandbox data")
  var bytes = newSeq[byte](int(length))
  if readSealedRaw(fd,addr bytes[0],csize_t(bytes.len),(if inherited: 1.cint else: 0.cint)) != length:
    raise newException(ValueError, "invalid sealed sandbox data")
  result = newString(bytes.len)
  for i in 0..<bytes.len: result[i] = char(bytes[i])

proc readSealedArguments*(fd: cint; maximum = maxSandboxArgumentBytes): string =
  readSealed(fd,maximum,true)

proc readSealedData*(fd: cint; maximum: int): string =
  ## Read without consuming the offset, including a parent-owned CLOEXEC fd.
  readSealed(fd,maximum,false)

proc createSealedRaw(data: pointer; length: csize_t; inherited: cint): cint
  {.importc: "native_sealed_create", nodecl.}

proc createSealedData*(data: string; maximum: int; allowEmpty = false): cint =
  ## Exact bytes (including NUL), no framing. Keep CLOEXEC in the owner;
  ## only the explicitly admitted spawn descriptor set can export this fd.
  ## Empty data is only requested for fixed synthetic procfs masks.
  if maximum notin 1..maxSandboxArgumentBytes or data.len > maximum or
      (data.len == 0 and not allowEmpty):
    raise newException(ValueError, "invalid sealed data size")
  var bytes = newSeq[byte](data.len)
  for i in 0..<data.len: bytes[i] = byte(data[i])
  let source = if bytes.len == 0: nil else: cast[pointer](addr bytes[0])
  result = createSealedRaw(source,csize_t(bytes.len),0)
  if result < 3: raise newException(IOError, "cannot seal sandbox data")

proc createSealedArguments*(argv: openArray[string]): cint =
  if argv.len == 0 or argv.len > 8192:
    raise newException(ValueError, "invalid sandbox argument count")
  var data = newSeqOfCap[byte](4096)
  for argument in argv:
    if '\0' in argument or argument.len > 131071 or
        data.len + argument.len + 1 > maxSandboxArgumentBytes:
      raise newException(ValueError, "invalid sandbox argument size")
    for ch in argument: data.add(byte(ch))
    data.add(0'u8)
  result = createSealedRaw(addr data[0], csize_t(data.len),1)
  if result < 3: raise newException(IOError, "cannot seal sandbox argument block")
