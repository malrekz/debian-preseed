## Native archive workflow owner. Maintained codecs own binary format parsing.
import std/[os, posix, strutils]
import transfer_common, archive_formats

{.compile: "archive_mozlz4.c".}
proc mozLz4Worker(path: cstring; decode: cint): cint {.importc: "archive_mozlz4", cdecl.}

const
  gpg = bin & "gpg"
  intermediate = ".archive-payload.tar"
  payload = "payload"
  checkFile = ".archive-verified"

type ArchiveAction = enum aaExtract, aaVerify, aaList

proc chooseFormat(writing: bool; suggested = -1): FormatSpec =
  var labels: seq[string]
  var indices: seq[int]
  if suggested >= 0 and not writing:
    let detected = formats[suggested]
    let answer = menu("Suggested format: " & detected.label,
      ["Use suggested format", "Choose a different format / engine"])
    if answer == 0: raise newException(Cancelled, "back")
    if answer == 1:
      if not detected.available(false): fail("Required read engine is unavailable: " & detected.readEngine())
      return detected
  for i, format in formats:
    if writing and not format.writable: continue
    if not writing and format.kind in {akEncryptedSeven, akEncryptedZip}: continue
    indices.add(i)
    labels.add(format.label & (if format.available(writing): "" else: " [engine unavailable]"))
  let choice = menu(if writing: "Create / compress format" else: "Select archive format / engine", labels)
  if choice == 0: raise newException(Cancelled, "back")
  result = formats[indices[choice-1]]
  if not result.available(writing):
    fail("Required codec is unavailable: " & (if writing: result.engine else: result.readEngine()) &
      (if result.codec != coNone: " / " & codecEngine(result.codec) else: ""))

proc reportFormats() =
  for format in formats:
    let creation = if not format.writable: "read-only" elif format.available(true): "create available" else: "create engine missing"
    let reading = if format.available(false): "read available" else: "read engine missing"
    echo format.label, " | ", format.extension, " ", format.aliases, " | ", creation, " | ", reading,
      (if format.kind == akErofs and not fileExists(dumpErofs): " | inspection engine missing" else: "")

proc rejectWildcard(path: string) =
  if '*' in path or '?' in path: fail("this codec does not support literal wildcard or split-volume paths")

proc streamCodec(tx: Transaction; codec: Codec; source, output: string;
                 input: cint; decode: bool) =
  ## Every output is created in the private stage, either by a codec with an
  ## explicit output argument or by descriptor-bound stdout redirection.
  ## Never let a compressor replace its original input.
  let engine = codecEngine(codec)
  var args = @[engine]
  case codec
  of coGzip:
    args.add(if decode: @["-d", "-c"] else: @["-n", "-c"])
  of coLz4:
    args.add(if decode: @["-d", "-c"] else: @["-z", "-c"])
  of coBzip2, coBzip3, coLzip, coLzop:
    args.add(if decode: @["-d", "-c"] else: @["-c"])
  of coLzma, coXz:
    args.add(if codec == coLzma: "--format=lzma" else: "--format=xz")
    if decode: args.add("-d")
    elif codec == coXz: args.add("--threads=4")
    args.add("-c")
  of coZstd:
    args.add(["-q", "-c"])
    if decode: args.add("-d")
    else: args.add("-T4")
  of coLrzip, coRzip:
    if decode: args.add("-d")
    if codec == coRzip: args.add("-k")
    else: args.add("-q")
    # These seekable codecs cannot write arbitrary binary output to stdout.
    args.add(["-o", "./" & output, source])
    tx.run(args, input)
    return
  of coMozilla:
    args.add(["--mozlz4-worker", (if decode: "decode" else: "encode"), source])
    tx.run(args, input, output = output)
    return
  of coNone: fail("no stream codec selected")
  # Absolute external inputs and ./-prefixed private intermediates cannot
  # become options, even for historical codecs without a -- convention.
  args.add(source)
  tx.run(args, input, output = output)

proc createTar(tx: Transaction; format: FormatSpec; source, name: string; input: cint) =
  let twoPass = format.kind == akTarStream and intermediateTar(format.codec)
  let output = if twoPass: intermediate else: name
  var args = @[tar, "-c", "-f", "./" & output, "--no-xattrs", "--no-acls", "--no-fflags"]
  if format.kind == akCpio: args.add(["--format", "newc"])
  if format.kind == akTarStream and not twoPass:
    let flag = tarFlag(format.codec)
    if flag.len == 0: fail("unsupported TAR filter")
    args.add(flag)
    if format.codec == coXz: args.add(["--options", "xz:threads=4"])
  # Prefix the member, avoiding bsdtar's @archive special syntax and -options.
  args.add(["-C", parentDir(source), "--", "./" & extractFilename(source)])
  tx.run(args, input)
  if twoPass:
    streamCodec(tx, format.codec, "./" & intermediate, name, -1, false)
    tx.removeInternal(intermediate)

proc repackZip(tx: Transaction; source, name: string; format: FormatSpec; input: cint) =
  if not dirExists(source): fail("select an already prepared package directory")
  echo "Repacking container only; application/document generation, signatures and package validation are not provided."
  let output = tx.workspacePath(name)
  # EPUB and OpenDocument require the mimetype to be first, stored and without
  # ZIP extra fields. Info-ZIP -X -0 creates that entry before the other files.
  if format.extension in [".epub", ".odt"]:
    let mime = source / "mimetype"
    if not fileExists(mime) or getFileSize(mime) > 256: fail("missing or oversized mimetype entry")
    let expected = if format.extension == ".epub": "application/epub+zip" else: "application/vnd.oasis.opendocument.text"
    var mimeFile: File
    if not open(mimeFile, mime, fmRead): fail("cannot read package mimetype")
    var buffer: array[257, char]
    let read = mimeFile.readBuffer(addr buffer[0], buffer.len)
    close(mimeFile)
    if read != expected.len: fail("mimetype does not match the selected package format")
    for i, ch in expected:
      if buffer[i] != ch: fail("mimetype does not match the selected package format")
    if format.extension == ".epub" and not fileExists(source / "META-INF" / "container.xml"):
      fail("EPUB container.xml is missing")
    if format.extension == ".odt" and not fileExists(source / "content.xml"):
      fail("OpenDocument content.xml is missing")
    tx.run(@[zip, "-q", "-0", "-X", output, "mimetype"], input, cwdInput = true)
    tx.run(@[zip, "-q", "-r", "-y", "-X", output, ".", "-x", "mimetype", "./mimetype"], input, cwdInput = true)
  else:
    if format.extension == ".apk" and not fileExists(source / "AndroidManifest.xml"):
      fail("APK AndroidManifest.xml is missing")
    if format.extension == ".docx" and (not fileExists(source / "[Content_Types].xml") or not fileExists(source / "word" / "document.xml")):
      fail("DOCX package structure is incomplete")
    if format.extension == ".xpi" and not (fileExists(source / "manifest.json") or fileExists(source / "install.rdf")):
      fail("XPI manifest is missing")
    tx.run(@[zip, "-q", "-r", "-y", "-X", output, "."], input, cwdInput = true)

proc createArchive() =
  let format = chooseFormat(true)
  let source = pathInput(prompt(if format.kind in {akStream, akFictionBook}: "Input file" elif format.kind in {akPackageZip, akSquash, akErofs}: "Prepared source directory" else: "Input file or directory"))
  let input = inputFile(source, directoryOk = format.kind notin {akStream, akFictionBook})
  defer: discard posix.close(input)
  let target = destination()
  if target == source or target.startsWith(source & "/"):
    fail("destination must be outside the selected source directory")
  let name = outputName("Final archive filename", extractFilename(source) & format.extension)
  # Writer aliases are explicit, not inferred from arbitrary file extensions.
  # Package formats with a different required mimetype/manifest use their own
  # canonical extension. ZPAQ engines require the .zpaq filename convention.
  if format.kind in {akPackageZip, akJournal, akFictionBook, akSquash} or format.extension == ".zip":
    if not name.toLowerAscii.endsWith(format.extension): fail("filename must use " & format.extension)
  elif matchingSuffix(format, name).len == 0: fail("filename must match the selected archive format")
  if format.kind in {akRar, akJournal}:
    rejectWildcard(source)
    rejectWildcard(name)
  var tx = beginTransaction(target)
  defer: tx.finish()
  case format.kind
  of akSeven, akFastSeven, akZip, akEncryptedSeven, akEncryptedZip, akFictionBook:
    let zipMode = format.kind in {akZip, akEncryptedZip, akFictionBook}
    if format.kind == akFictionBook and not source.toLowerAscii.endsWith(".fb2"):
      fail("FBZ requires one FictionBook .fb2 file")
    var args = @[seven, "a", "-bd", "-spd", "-sse", "-t" & (if zipMode: "zip" else: "7z"), "-mx=6", "-mmt=4"]
    if format.kind == akFastSeven: args.add("-m0=FLZMA2")
    elif not zipMode: args.add("-m0=LZMA2")
    if format.kind in {akEncryptedSeven, akEncryptedZip}:
      args.add("-p")
      args.add(if format.kind == akEncryptedSeven: "-mhe=on" else: "-mem=AES256")
    args.add(["--", "./" & name, source])
    tx.run(args, input)
  of akTar, akTarStream, akCpio:
    createTar(tx, format, source, name, input)
  of akStream:
    streamCodec(tx, format.codec, source, name, input, false)
  of akRar:
    tx.run(@[rar, "a", "-r", "-ol", "-cfg-", "-ep1", "-m3", "-mt4", "--", "./" & name, source], input)
  of akJournal:
    # -to maps the absolute source name to a portable relative archive member.
    tx.run(@[format.engine, "add", "./" & name, source, "-to", "./" & extractFilename(source), "-method", "1", "-threads", "4"], input)
  of akSquash:
    if not dirExists(source): fail("SquashFS needs a source directory")
    if format.extension == ".snap" and not fileExists(source / "meta" / "snap.yaml"):
      fail("prepared snap tree must contain meta/snap.yaml")
    tx.run(@[squash, source, "./" & name, "-noappend", "-all-root", "-no-xattrs", "-processors", "4", "-no-progress", "-comp", "xz"], input)
  of akErofs:
    if not dirExists(source): fail("EROFS needs a source directory")
    const algorithms = ["lz4", "lz4hc", "zstd", "deflate", "libdeflate", "lzma", ""]
    let mode = menu("EROFS compression (depends on installed erofs-utils)",
      ["LZ4 (fast)", "LZ4HC (higher compression)", "Zstandard", "DEFLATE",
       "libdeflate", "MicroLZMA", "Uncompressed"])
    if mode == 0: raise newException(Cancelled, "back")
    # Use ordinary standalone images; no external blob devices, mounts,
    # incremental modes, overlay metadata or experimental features.
    var args = @[mkErofs, "--all-root", "-x", "-1"]
    if algorithms[mode-1].len != 0: args.add(["-z", algorithms[mode-1]])
    args.add(["./" & name, source])
    tx.run(args, input)
  of akPackageZip:
    repackZip(tx, source, name, format, input)
  of akFallbackSeven, akFallbackTar: fail("selected format is read-only")
  tx.publish(name, fileOnly = true)

proc readStream(format: FormatSpec; source: string; input: cint; action: ArchiveAction) =
  if action == aaList:
    echo format.label, ": single compressed byte stream (no member table)."
    return
  let suffix = matchingSuffix(format, source)
  let leaf = extractFilename(source)
  let defaultName = if suffix.len > 0 and suffix.len < leaf.len: leaf[0 ..< leaf.len - suffix.len] else: leaf & "-decompressed"
  let target = if action == aaExtract: destination() else: defaultDirectory()
  let name = if action == aaExtract: outputName("Final decompressed filename", defaultName) else: checkFile
  var tx = beginTransaction(target)
  defer: tx.finish()
  if action == aaVerify and format.codec notin {coLrzip, coRzip}:
    streamCodec(tx, format.codec, source, "/dev/null", input, true)
  else:
    streamCodec(tx, format.codec, source, name, input, true)
    if action == aaVerify: tx.removeInternal(name)
    else: tx.publish(name, fileOnly = true)
  if action == aaVerify: echo "Decoder completed; checksum verification depends on the selected format."

proc existingArchive(action: ArchiveAction) =
  let source = pathInput(prompt("Archive / compressed file"))
  let input = inputFile(source)
  defer: discard posix.close(input)
  let format = chooseFormat(false, detectFormat(source))
  if format.kind == akStream:
    readStream(format, source, input, action)
    return
  if format.kind in {akRar, akJournal}: rejectWildcard(source)
  let target = if action == aaExtract: destination() else: defaultDirectory()
  let name = if action == aaExtract: outputName("Final extraction directory", splitFile(source).name & "-extracted") else: ""
  var tx = beginTransaction(target)
  defer: tx.finish()
  let engine = format.readEngine()
  case format.kind
  of akSeven, akFastSeven, akZip, akEncryptedSeven, akEncryptedZip, akPackageZip, akFictionBook, akFallbackSeven, akRar:
    if engine == unrar:
      let command = if action == aaExtract: "x" elif action == aaVerify: "t" else: "l"
      var args = @[unrar, command, "-cfg-", "-o-", "--", source]
      if action == aaExtract:
        tx.makePrivateDirectory(payload)
        args.add("./" & payload & "/")
      tx.run(args, input)
    else:
      let command = if action == aaExtract: "x" elif action == aaVerify: "t" else: "l"
      var args = @[seven, command, "-bd", "-spd"]
      if action == aaExtract:
        tx.makePrivateDirectory(payload)
        args.add(["-aos", "-o./" & payload])
      args.add(["--", source])
      tx.run(args, input)
  of akJournal:
    let command = if action == aaList: "list" else: "extract"
    var args = @[engine, command, source]
    if action == aaVerify: args.add("-test")
    elif action == aaExtract:
      tx.makePrivateDirectory(payload)
      args.add(["-to", "./" & payload])
    args.add(["-threads", "4"])
    tx.run(args, input)
  of akSquash:
    if action == aaList:
      tx.run(@[unsquash, "-ll", source], input)
    else:
      tx.run(@[unsquash, "-no-xattrs", "-strict-errors", "-no-progress", "-processors", "4", "-d", "./" & payload, source], input)
  of akErofs:
    case action
    of aaList:
      if not fileExists(dumpErofs): fail("EROFS inspection engine is unavailable: " & dumpErofs)
      tx.run(@[dumpErofs, "-s", source], input)
      echo "EROFS root directory:"
      tx.run(@[dumpErofs, "--ls", "--path=/", source], input)
    of aaVerify:
      # Full inode/data scan without creating files or mounting the image.
      tx.run(@[fsckErofs, "--extract", source], input)
    of aaExtract:
      # Never use --force, --overwrite, a mount, or an external blob device.
      tx.makePrivateDirectory(payload)
      tx.run(@[fsckErofs, "--extract=./" & payload, "--no-xattrs", source], input)
  of akTar, akTarStream, akCpio, akFallbackTar:
    let twoPass = format.kind == akTarStream and intermediateTar(format.codec)
    let archive = if twoPass: tx.workspacePath(intermediate) else: source
    if twoPass: streamCodec(tx, format.codec, source, intermediate, input, true)
    let archiveInput = if twoPass: cint(-1) else: input
    if action == aaList:
      tx.run(@[tar, "-t", "-f", archive], archiveInput)
    else:
      tx.makePrivateDirectory(payload)
      tx.run(@[tar, "-x", "-f", archive, "-C", "./" & payload, "--no-same-owner", "--no-same-permissions", "--no-xattrs", "--no-acls", "--no-fflags", "--safe-writes", "-k"], archiveInput)
    if twoPass: tx.removeInternal(intermediate)
  of akStream: fail("unexpected stream dispatch")
  if action == aaExtract:
    tx.publishDirectory(payload, name)
  elif action == aaVerify:
    if format.kind in {akSquash, akTar, akTarStream, akCpio, akFallbackTar}:
      tx.auditDirectory(payload)
      tx.removeInternal(payload)
    echo "Verification operation completed; not all formats have content checksums."
  else: echo "Archive listing completed."

proc openPgp(encrypt: bool) =
  let source = pathInput(prompt(if encrypt: "File/archive to encrypt" else: "OpenPGP file/archive to decrypt"))
  let input = inputFile(source)
  defer: discard posix.close(input)
  let target = destination()
  let defaultName = if encrypt: extractFilename(source) & ".gpg" else: splitFile(source).name & "-decrypted"
  let name = outputName("Final filename", defaultName)
  var tx = beginTransaction(target)
  defer: tx.finish()
  tx.makePrivateDirectory(".gnupg")
  var args = @[gpg, "--no-options", "--homedir", ".gnupg", "--batch", "--no-autostart",
    "--no-symkey-cache", "--pinentry-mode", "loopback", "--passphrase-fd", "0", "--output", name]
  if encrypt: args.add(["--symmetric", "--cipher-algo", "AES256", "--s2k-mode", "3", "--s2k-count", "65011712"])
  else: args.add("--decrypt")
  args.add(["--", source])
  try:
    tx.run(args, input, password = (if encrypt: 2.cint else: 1.cint))
  finally:
    tx.removeInternal(".gnupg")
  tx.publish(name, fileOnly = true)

proc main() =
  let args = commandLineParams()
  if args.len == 3 and args[0] == "--mozlz4-worker" and args[1] in ["encode", "decode"]:
    # The worker opens one regular file and writes only to stdout. The owner
    # launches it under the same mandatory sandbox as all external codecs.
    quit(int(mozLz4Worker(args[2].cstring, cFlag(args[1] == "decode"))))
  if args == @["--help"]:
    echo "Usage: archive-manager [--menu | --formats | --help]\nCreate, extract, verify and list archives and single-file streams; AES-256 7z/ZIP and OpenPGP."
    return
  if args == @["--formats"]:
    reportFormats()
    return
  if args.len != 0 and args != @["--menu"]: quit(64)
  requireTerminal()
  while true:
    try:
      let action = menu("Archive Manager", ["Create / compress / encrypt archive", "Extract / decompress archive", "Verify archive", "List archive contents", "Encrypt file/archive (OpenPGP AES-256)", "Decrypt OpenPGP file/archive", "Show format and codec availability"])
      if action == 0: return
      case action
      of 1: createArchive()
      of 2: existingArchive(aaExtract)
      of 3: existingArchive(aaVerify)
      of 4: existingArchive(aaList)
      of 5, 6: openPgp(action == 5)
      of 7: reportFormats()
      else: discard
      pauseMenu()
    except Cancelled as err:
      # Sub-menu Back returns to the main menu; EOF or a signal exits.
      if err.msg in ["end of input", "operation interrupted"]: return
    except CatchableError as err:
      stderr.writeLine("archive-manager: " & safeDisplay(err.msg))

when isMainModule:
  try: main()
  except CatchableError as err:
    stderr.writeLine("archive-manager: " & safeDisplay(err.msg))
    quit(1)
