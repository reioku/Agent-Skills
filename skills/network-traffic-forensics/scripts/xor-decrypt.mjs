#!/usr/bin/env node
// Derive a repeating XOR key from known plaintext and decrypt a ciphertext buffer.
// The derived key is not printed by default (it is sensitive evidence); pass
// --print-key to show keyHex/keyAscii. --no-print-key is kept for old command lines.
// Usage:
//   node xor-decrypt.mjs --known-plaintext "flag{" --cipher ct.bin --key-length 8 --out pt.bin
//   node xor-decrypt.mjs --known-plaintext-file prefix.bin --cipher ct.bin --out pt.bin
//   node xor-decrypt.mjs --known-plaintext-file prefix.bin --cipher ct.bin --print-key
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";

function parseArgs(argv) {
  const args = { keyLength: null, printKey: false, maxLength: 64 };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    const next = () => argv[++i];
    if (a === "--known-plaintext") args.knownPlaintext = next();
    else if (a === "--known-plaintext-file") args.knownPlaintextFile = next();
    else if (a === "--known-plaintext-hex") args.knownPlaintextHex = next();
    else if (a === "--cipher") args.cipher = next();
    else if (a === "--key-length") args.keyLength = Number(next());
    else if (a === "--out") args.out = next();
    else if (a === "--max-length") args.maxLength = Number(next());
    else if (a === "--print-key") args.printKey = true;
    else if (a === "--no-print-key") args.printKey = false;
    else if (a === "--help" || a === "-h") args.help = true;
    else { console.error("Unknown argument: " + a); process.exit(1); }
  }
  return args;
}

function printableRatio(buf) {
  if (buf.length === 0) return 0;
  let ok = 0;
  for (const b of buf) {
    if ((b >= 32 && b <= 126) || b === 9 || b === 10 || b === 13) ok += 1;
  }
  return ok / buf.length;
}

function preview(buf) {
  return buf.toString("latin1").replace(/[^\x20-\x7e\r\n\t]/g, ".").slice(0, 240);
}

function assertOutsideRepo(target) {
  // 拒绝把解密产物写到 skill 仓库内部,防止明文凭据被 git add 误提交。
  // 用 realpathSync 解析符号链接:path.resolve 只折叠 ./ 与 ../,不解析链接。
  // 攻击者 ln -s 仓库/out /tmp/link 再 --out /tmp/link/plain.bin,resolve 会
  // 得到看似在仓库外的路径,但写文件时 OS 跟随链接,明文实际落进仓库。
  // 注意:输出文件可能尚不存在,realpathSync 对不存在的路径抛 ENOENT,
  // 所以先解析「已存在的父目录」,再拼回文件名。
  const here = path.dirname(fileURLToPath(import.meta.url));
  const root = fs.realpathSync(path.resolve(here, "..", "..", ".."));
  const abs = path.resolve(target);
  const dir = path.dirname(abs);
  const base = path.basename(abs);
  let resolved;
  try {
    resolved = path.join(fs.realpathSync(dir), base);
  } catch (e) {
    // 父目录也不存在(如新目录):此时无法构成「指向仓库内」的链接,放行。
    // 真正的链接绕过必须父目录已存在,realpath 才能解析。
    resolved = abs;
  }
  const rel = path.relative(root, resolved);
  if (rel !== "" && !rel.startsWith("..") && !path.isAbsolute(rel)) {
    console.error("拒绝:输出不能落在 skill 仓库内部: " + target);
    console.error("解密产物是明文凭据,必须放仓库之外,避免误提交进 git 历史。");
    process.exit(3);
  }
}

function xorWithKey(buf, key) {
  const out = Buffer.allocUnsafe(buf.length);
  for (let i = 0; i < buf.length; i += 1) out[i] = buf[i] ^ key[i % key.length];
  return out;
}

const args = parseArgs(process.argv.slice(2));
if (args.help || !args.cipher) {
  console.log("Usage: node xor-decrypt.mjs --known-plaintext <text> --cipher <file> [--key-length N] [--out <file>] [--max-length 64] [--print-key]");
  console.log("       node xor-decrypt.mjs --known-plaintext-file <file> --cipher <file> [--out <file>]");
  process.exit(args.help ? 0 : 1);
}

let plain = Buffer.alloc(0);
try {
  if (args.knownPlaintextFile) plain = fs.readFileSync(args.knownPlaintextFile);
  else if (args.knownPlaintextHex) {
    const hex = String(args.knownPlaintextHex).replace(/\s+/g, "");
    if (!/^[0-9a-fA-F]*$/.test(hex) || hex.length % 2 !== 0) {
      console.error("error: --known-plaintext-hex 不是合法十六进制: " + args.knownPlaintextHex);
      process.exit(1);
    }
    plain = Buffer.from(hex, "hex");
  }
  else if (args.knownPlaintext !== undefined) plain = Buffer.from(String(args.knownPlaintext), "utf8");
} catch (e) {
  console.error("error: 无法读取已知明文文件: " + e.message);
  process.exit(1);
}

if (plain.length === 0) {
  console.error("Known plaintext is empty; cannot derive a key");
  process.exit(1);
}

let cipher;
try {
  cipher = fs.readFileSync(args.cipher);
} catch (e) {
  console.error("error: 无法读取密文文件: " + e.message);
  process.exit(1);
}
if (cipher.length === 0) { console.error("Ciphertext is empty"); process.exit(1); }

function deriveKey(keyLen) {
  if (plain.length < keyLen) return null;
  const key = Buffer.alloc(keyLen);
  for (let i = 0; i < keyLen; i += 1) key[i] = cipher[i] ^ plain[i];
  return key;
}

if (args.keyLength !== null && args.keyLength !== undefined && (!Number.isInteger(args.keyLength) || args.keyLength <= 0)) {
  console.error("error: --key-length must be a positive integer, got " + args.keyLength);
  process.exit(1);
}

let key = null;
if (args.keyLength) {
  key = deriveKey(args.keyLength);
  if (!key) {
    console.error("Known plaintext (" + plain.length + " bytes) is shorter than --key-length " + args.keyLength + "; supply more known plaintext");
    process.exit(1);
  }
} else {
  const derived = deriveKey(Math.min(plain.length, cipher.length));
  let period = null;
  const maxPeriod = args.maxLength > 0 ? Math.min(derived.length, args.maxLength) : derived.length;
  for (let p = 1; p <= maxPeriod; p += 1) {
    let periodic = true;
    for (let i = p; i < derived.length; i += 1) {
      if (derived[i] !== derived[i % p]) { periodic = false; break; }
    }
    if (periodic) { period = p; break; }
  }
  if (!period) {
    console.error("No repeating period found in the derived key bytes; pass --key-length explicitly");
    process.exit(1);
  }
  key = Buffer.from(derived.subarray(0, period));
  const ratio = printableRatio(xorWithKey(cipher, key));
  console.log("detectedKeyLength=" + period + " derivedKeyBytes=" + derived.length + " printableRatio=" + ratio.toFixed(3));
  if (derived.length < period * 2) {
    console.log("warning: known plaintext covers less than 2 key periods, the detected length may be a divisor of the true key length");
  }
}

const decrypted = xorWithKey(cipher, key);
if (args.printKey) {
  console.log("keyHex=" + key.toString("hex"));
  console.log("keyAscii=" + preview(key));
}
console.log("cipherBytes=" + cipher.length + " printableRatio=" + printableRatio(decrypted).toFixed(3));
console.log("sha256=" + crypto.createHash("sha256").update(decrypted).digest("hex"));
console.log("preview: " + preview(decrypted).replace(/\n/g, " "));
if (args.out) {
  assertOutsideRepo(args.out);
  fs.mkdirSync(path.dirname(path.resolve(args.out)), { recursive: true });
  fs.writeFileSync(args.out, decrypted);
  console.log("out=" + args.out);
}
