## Format registry: physical formats, extensions and explicit codec adapters.
## Compound suffixes win over their single-stream suffixes. Package containers
## are repacked from prepared source trees, never synthesized as applications.
import std/[os, strutils]

type
  ArchiveKind* = enum
    akSeven, akFastSeven, akZip, akEncryptedSeven, akEncryptedZip,
    akTar, akTarStream, akCpio, akStream, akRar, akJournal, akSquash, akErofs,
    akPackageZip, akFictionBook, akFallbackSeven, akFallbackTar
  Codec* = enum
    coNone, coGzip, coBzip2, coBzip3, coLrzip, coLz4, coLzip, coLzma,
    coLzop, coRzip, coXz, coZstd, coMozilla
  FormatSpec* = object
    label*, extension*, aliases*, engine*: string
    kind*: ArchiveKind
    codec*: Codec
    writable*: bool

const
  bin* = "__INSTALLER_PATH_DIR_USR_BIN__/"
  seven* = "__INSTALLER_PATH_DIR_USR_LOCAL_LIB__/compz/7zz"
  tar* = bin & "bsdtar"
  zip* = bin & "zip"
  rar* = bin & "rar"
  unrar* = bin & "unrar"
  squash* = bin & "mksquashfs"
  unsquash* = bin & "unsquashfs"
  mkErofs* = bin & "mkfs.erofs"
  fsckErofs* = bin & "fsck.erofs"
  dumpErofs* = bin & "dump.erofs"
  self* = "__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/archive-manager"

func entry(label, extension, aliases, engine: string; kind: ArchiveKind;
           codec = coNone; writable = true): FormatSpec =
  FormatSpec(label: label, extension: extension, aliases: aliases,
    engine: engine, kind: kind, codec: codec, writable: writable)

func codecEngine*(codec: Codec): string =
  case codec
  of coNone: ""
  of coGzip: bin & "gzip"
  of coBzip2: bin & "bzip2"
  of coBzip3: bin & "bzip3"
  of coLrzip: bin & "lrzip"
  of coLz4: bin & "lz4"
  of coLzip: bin & "lzip"
  of coLzma, coXz: bin & "xz"
  of coLzop: bin & "lzop"
  of coRzip: bin & "rzip"
  of coZstd: bin & "zstd"
  of coMozilla: self

func stream(label, ext, aliases: string; codec: Codec): FormatSpec =
  entry(label, ext, aliases, codecEngine(codec), akStream, codec)

func tarStream(label, ext, aliases: string; codec: Codec): FormatSpec =
  entry(label, ext, aliases, tar, akTarStream, codec)

const formats* = [
  entry("7-Zip (LZMA2)", ".7z", ".7zip", seven, akSeven),
  entry("7-Zip (Fast-LZMA2)", ".flzma2.7z", "", seven, akFastSeven),
  entry("ZIP (Deflate)", ".zip", ".zipx", seven, akZip),
  entry("7-Zip (AES-256 encrypted)", ".7z", "", seven, akEncryptedSeven),
  entry("ZIP (AES-256 encrypted)", ".zip", "", seven, akEncryptedZip),
  entry("TAR", ".tar", "", tar, akTar),
  tarStream("TAR + Zstandard", ".tar.zst", ".tar.zstd .tzst", coZstd),
  tarStream("TAR + gzip", ".tar.gz", ".tar.gzip .tgz", coGzip),
  tarStream("TAR + XZ", ".tar.xz", ".txz", coXz),
  tarStream("TAR + bzip2", ".tar.bz2", ".tar.bzip2 .tbz2 .tbz", coBzip2),
  tarStream("TAR + bzip3", ".tar.bz3", ".tar.bzip3 .tbz3", coBzip3),
  tarStream("TAR + lrzip", ".tar.lrz", ".tar.lrzip .tlrz", coLrzip),
  tarStream("TAR + LZ4", ".tar.lz4", ".tlz4", coLz4),
  tarStream("TAR + lzip", ".tar.lz", ".tar.lzip .tlz", coLzip),
  tarStream("TAR + LZMA", ".tar.lzma", "", coLzma),
  tarStream("TAR + lzop", ".tar.lzo", ".tar.lzop .tzo", coLzop),
  tarStream("TAR + rzip", ".tar.rz", ".tar.rzip", coRzip),
  stream("gzip (single file)", ".gz", ".gzip", coGzip),
  stream("bzip2 (single file)", ".bz2", ".bzip2", coBzip2),
  stream("bzip3 (single file)", ".bz3", ".bzip3", coBzip3),
  stream("lrzip (single file)", ".lrz", ".lrzip", coLrzip),
  stream("LZ4 frame (single file)", ".lz4", "", coLz4),
  stream("lzip (single file)", ".lz", ".lzip", coLzip),
  stream("LZMA (single file)", ".lzma", "", coLzma),
  stream("lzop (single file)", ".lzo", ".lzop", coLzop),
  stream("rzip (single file)", ".rz", ".rzip", coRzip),
  stream("XZ (single file)", ".xz", "", coXz),
  stream("Zstandard (single file)", ".zst", ".zstd", coZstd),
  stream("Mozilla LZ4 block (single file)", ".mozlz4", ".jsonlz4 .baklz4", coMozilla),
  entry("CB7 / CP7 (7-Zip comic container)", ".cb7", ".cp7", seven, akSeven),
  entry("CBR (RAR comic container)", ".cbr", "", rar, akRar),
  entry("CBT (TAR comic container)", ".cbt", "", tar, akTar),
  entry("CBZ (ZIP comic container)", ".cbz", "", seven, akZip),
  entry("CPIO (SVR4 newc)", ".cpio", "", tar, akCpio),
  entry("RAR (requires installed RAR encoder)", ".rar", "", rar, akRar),
  entry("EROFS (read-only filesystem image)", ".erofs", ".erofs.img", mkErofs, akErofs),
  entry("SquashFS", ".squashfs", ".sqfs .sfs", squash, akSquash),
  entry("SNAP (prepared package filesystem; unsigned)", ".snap", "", squash, akSquash),
  entry("ZPAQ", ".zpaq", "", bin & "zpaq", akJournal),
  entry("ZPAQFranz (ZPAQ container)", ".zpaq", ".zpaqfranz .zpaqfranq", bin & "zpaqfranz", akJournal),
  entry("APK (repack prepared Android container)", ".apk", "", zip, akPackageZip),
  entry("DOCX (repack prepared OOXML container)", ".docx", ".xlsx .pptx", zip, akPackageZip),
  entry("EPUB (repack prepared ebook)", ".epub", "", zip, akPackageZip),
  entry("FBZ (ZIP-compressed FictionBook)", ".fbz", ".fb2.zip", seven, akFictionBook),
  entry("JAR (repack prepared Java container)", ".jar", ".war .ear", zip, akPackageZip),
  entry("ODT (repack prepared OpenDocument container)", ".odt", ".ods .odp", zip, akPackageZip),
  entry("OXT (repack prepared LibreOffice extension)", ".oxt", "", zip, akPackageZip),
  entry("XPI (repack prepared browser extension)", ".xpi", "", zip, akPackageZip),
  entry("Other formats: 7-Zip auto-detect (read only)", "", "", seven, akFallbackSeven, writable = false),
  entry("Other formats: libarchive auto-detect (read only)", "", "", tar, akFallbackTar, writable = false)
]

func matchingSuffix*(format: FormatSpec; filename: string): string =
  let lower = filename.toLowerAscii
  for suffix in (format.extension & " " & format.aliases).splitWhitespace:
    if lower.endsWith(suffix) and suffix.len > result.len: result = suffix

func detectFormat*(filename: string): int =
  result = -1
  var longest = 0
  for i, format in formats:
    let suffix = matchingSuffix(format, filename)
    if suffix.len > longest:
      result = i
      longest = suffix.len

func intermediateTar*(codec: Codec): bool =
  codec in {coBzip3, coLrzip, coRzip}

func tarFlag*(codec: Codec): string =
  case codec
  of coGzip: "-z"
  of coBzip2: "-j"
  of coLz4: "--lz4"
  of coLzip: "--lzip"
  of coLzma: "--lzma"
  of coLzop: "--lzop"
  of coXz: "-J"
  of coZstd: "--zstd"
  else: ""

proc readEngine*(format: FormatSpec): string =
  case format.kind
  of akRar: (if fileExists(unrar): unrar else: seven)
  of akSquash: unsquash
  of akErofs: fsckErofs
  of akPackageZip, akFictionBook: seven
  else: format.engine

proc available*(format: FormatSpec; writing: bool): bool =
  if writing and not format.writable: return false
  let engine = if writing: format.engine else: readEngine(format)
  if not fileExists(engine): return false
  if format.kind == akTarStream and (intermediateTar(format.codec) or format.codec == coLzop):
    return fileExists(codecEngine(format.codec))
  true
