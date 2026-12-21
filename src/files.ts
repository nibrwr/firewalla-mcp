import { closeSync, constants, fstatSync, openSync, readFileSync } from "node:fs";

export function readProtected(path: string, kind: "certificate" | "pairing" | "secret" = "secret") {
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const file = fstatSync(fd);
    if (
      !file.isFile() ||
      !file.size ||
      file.size > (kind === "pairing" ? 16384 : 65536) ||
      file.mode & (kind === "certificate" ? 0o022 : 0o077) ||
      (file.uid !== process.getuid?.() && (kind === "pairing" || file.uid !== 0))
    )
      throw Error("unsafe file");
    const bytes = readFileSync(fd);
    if (bytes.length !== file.size) throw Error("file changed");
    return bytes;
  } finally {
    closeSync(fd);
  }
}
