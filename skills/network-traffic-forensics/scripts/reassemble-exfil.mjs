#!/usr/bin/env node
// Rebuild an exfiltration payload from ordered capture fragments, then try common decode chains.
// Usage:
//   node reassemble-exfil.mjs --tsv chunks.tsv --key tcp.srcport --value http.file_data --out exfil.bin --decode-chain
//   node reassemble-exfil.mjs --dir out/chunks --ext .bin --out exfil.bin --decode-chain
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";

function parseArgs(argv) {
  const args = { sort: "asc", decodeChain: false, keepEmpty: false, separator: "" };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    const next = () => argv[++i];
    if (a === "--tsv") args.tsv = next();
    else if (a === "--dir") args.dir = next();
    else if (a === "--key") args.key = next();
    else if (a === "--value") args.value = next();
    else if (a === "--ext") args.ext = next();
    else if (a === "--out") args.out = next();
    else if (a === "--separator") args.separator = next();
    else if (a === "--sort") args.sort = next();
    else if (a === "--no-header") args.noHeader = true;
    else if (a === "--keep-empty") args.keepEmpty = true;
    else if (a === "--decode-chain") args.decodeChain = true;
    else if (a === "--decode-out") args.decodeOut = next();
    else if (a === "--pick") args.pick = next();
    else if (a === "--help" || a === "-h") args.help = true;
    else { console.error("Unknown argument: " + a); process.exit(1); }
  }
  return args;
}

function naturalCompare(a, b) {
  const re = /(\d+)|(\D+)/g;
  const ax = String(a).match(re) || [];
  const bx = String(b).match(re) || [];
  for (let i = 0; i < Math.max(ax.length, bx.length); i += 1) {
    const x = ax[i];
    const y = bx[i];
    if (x === undefined) return -1;
    if (y === undefined) return 1;
    const xn = /^\d+$/.test(x);
    const yn = /^\d+$/.test(y);
    if (xn && yn) {
      const d = Number(x) - Number(y);
      if (d !== 0) return d;
    } else if (x !== y) {
      return x < y ? -1 : 1;
    }
  }
  return 0;
}

const MAX_DECODE_BYTES = 32 * 1024 * 1024;
const MAX_CANDIDATES = 512;

// 数字键判定:纯十进制整数/小数,不含正负号、科学计数法、十六进制。
// 必须与 .py 版 _DECIMAL_RE 完全一致,否则两版排序分歧、字节序不一致。
function isDecimal(k) {
  return /^\d+(?:\.\d+)?$/.test(k);
}

function decodeChain(buf) {
  const out = [{ label: "raw", data: buf, depth: 0 }];
  const seen = new Set([buf.toString("base64")]);
  let total = buf.length;
  let frontier = [out[0]];
  for (let depth = 1; depth <= 3 && frontier.length > 0; depth += 1) {
    const next = [];
    for (const c of frontier) {
      const t = c.data.toString("latin1").replace(/\s+/g, "");
      const tries = [];
      if (t.length > 4 && t.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(t)) tries.push(["hex", Buffer.from(t, "hex")]);
      if (t.length > 8 && t.length % 4 === 0 && /^[A-Za-z0-9+/]+={0,2}$/.test(t)) tries.push(["base64", Buffer.from(t, "base64")]);
      if (t.length > 8 && t.length % 4 === 0 && /^[A-Za-z0-9_-]+={0,2}$/.test(t)) tries.push(["base64url", Buffer.from(t, "base64url")]);
      for (const [kind, data] of tries) {
        const sig = data.toString("base64");
        if (seen.has(sig)) continue;
        // 与 Python 版保持一致的上限:不可信输入不得把内存放大
        if (out.length >= MAX_CANDIDATES || total + data.length > MAX_DECODE_BYTES) continue;
        seen.add(sig);
        total += data.length;
        const item = { label: c.label + "__" + kind, data, depth };
        out.push(item);
        next.push(item);
      }
    }
    frontier = next;
  }
  return out;
}

function preview(buf) {
  const s = buf.toString("latin1").replace(/[^\x20-\x7e\r\n\t]/g, ".");
  return s.slice(0, 240);
}

function assertOutsideRepo(target) {
  // 拒绝把重组/解码产物写到 skill 仓库内部,防止明文载荷被 git add 误提交。
  // .mjs 是 ES module,没有 __dirname,用 import.meta.url 推导脚本所在目录。
  // 用 realpathSync 解析符号链接:path.resolve 只折叠 ./ 与 ../,不解析链接,
  // ln -s 指向仓库内部的目录可绕过 resolve 防线。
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
    // 父目录也不存在:此时无法构成「指向仓库内」的链接,放行。
    resolved = abs;
  }
  const rel = path.relative(root, resolved);
  if (rel !== "" && !rel.startsWith("..") && !path.isAbsolute(rel)) {
    console.error("拒绝:输出不能落在 skill 仓库内部: " + target);
    console.error("取证产物是明文凭据/载荷,必须放仓库之外,避免误提交进 git 历史。");
    process.exit(3);
  }
}

function printableRatio(buf) {
  if (buf.length === 0) return 0;
  let ok = 0;
  for (const b of buf) {
    if ((b >= 32 && b <= 126) || b === 9 || b === 10 || b === 13) ok += 1;
  }
  return ok / buf.length;
}

const args = parseArgs(process.argv.slice(2));
if (args.help || (!args.tsv && !args.dir)) {
  console.log("Usage: node reassemble-exfil.mjs --tsv <file> --key <col> --value <col> [--out <file>] [--sort asc|desc] [--separator <s>] [--decode-chain] [--decode-out <dir>]");
  console.log("       node reassemble-exfil.mjs --dir <dir> [--ext <ext>] [--out <file>] [--decode-chain]");
  process.exit(args.help ? 0 : 1);
}

const pieces = [];
let source = "";
if (args.tsv) {
  let raw;
  try {
    raw = fs.readFileSync(args.tsv, "utf8");
  } catch (e) {
    console.error("error: 无法读取 TSV 文件: " + e.message);
    process.exit(1);
  }
  const rawLines = raw.split(/\r?\n/).filter((l) => l.length > 0);
  let header = null;
  let body = rawLines;
  if (!args.noHeader) {
    header = rawLines[0].split("\t").map((h) => h.trim());
    body = rawLines.slice(1);
  }
  source = args.tsv;
  if (!header) {
    console.error("TSV has no header; add a header row or pass --no-header with numeric column order");
    process.exit(1);
  }
  const keyIdx = header.findIndex((h) => h.toLowerCase() === String(args.key).toLowerCase());
  const valIdx = header.findIndex((h) => h.toLowerCase() === String(args.value).toLowerCase());
  if (keyIdx < 0 || valIdx < 0) {
    console.error("Column not found. header=" + JSON.stringify(header) + " key=" + args.key + " value=" + args.value);
    process.exit(1);
  }
  const rows = body.map((line) => {
    const cols = line.split("\t");
    return { key: (cols[keyIdx] || "").trim(), value: cols[valIdx] === undefined ? "" : cols[valIdx] };
  }).filter((r) => args.keepEmpty || r.value !== "");
  const allNumeric = rows.length > 0 && rows.every((r) => r.key !== "" && isDecimal(r.key));
  rows.sort((a, b) => {
    const c = allNumeric ? Number(a.key) - Number(b.key) : naturalCompare(a.key, b.key);
    return args.sort === "desc" ? -c : c;
  });
  for (const r of rows) pieces.push(Buffer.from(r.value, "utf8"));
  console.log("source=" + source + " rows=" + rows.length + " sortedBy=" + (allNumeric ? "numeric" : "natural") + ":" + args.key);
} else {
  let files;
  try {
    files = fs.readdirSync(args.dir).filter((f) => {
      const st = fs.statSync(path.join(args.dir, f));
      if (!st.isFile()) return false;
      return args.ext ? f.toLowerCase().endsWith(String(args.ext).toLowerCase()) : true;
    }).sort((a, b) => (args.sort === "desc" ? -naturalCompare(a, b) : naturalCompare(a, b)));
  } catch (e) {
    console.error("error: 无法读取目录: " + e.message);
    process.exit(1);
  }
  source = args.dir;
  for (const f of files) pieces.push(fs.readFileSync(path.join(args.dir, f)));
  console.log("source=" + source + " files=" + files.length);
}

let joined = Buffer.concat(pieces);
if (args.separator && pieces.length > 1) {
  const sep = Buffer.from(args.separator);
  const parts = [];
  for (let i = 0; i < pieces.length; i += 1) {
    parts.push(pieces[i]);
    if (i < pieces.length - 1) parts.push(sep);
  }
  joined = Buffer.concat(parts);
}
const outPath = args.out || "exfil.bin";
assertOutsideRepo(outPath);
fs.mkdirSync(path.dirname(path.resolve(outPath)), { recursive: true });
fs.writeFileSync(outPath, joined);
const sha = crypto.createHash("sha256").update(joined).digest("hex");
console.log("out=" + outPath + " bytes=" + joined.length + " sha256=" + sha);
console.log("printableRatio=" + printableRatio(joined).toFixed(3));

if (args.decodeChain) {
  const candidates = decodeChain(joined);
  candidates.sort((x, y) => (x.depth - y.depth) || (printableRatio(y.data) - printableRatio(x.data)));
  console.log("--- decode chain (depth 0 = raw, deepest = most decoded layer) ---");
  for (const c of candidates) {
    console.log("[depth " + c.depth + "] " + c.label + " bytes=" + c.data.length + " printableRatio=" + printableRatio(c.data).toFixed(3));
    console.log("  " + preview(c.data).replace(/\n/g, " "));
    if (args.decodeOut && (!args.pick || c.label === args.pick)) {
      assertOutsideRepo(args.decodeOut);
      fs.mkdirSync(args.decodeOut, { recursive: true });
      const fp = path.join(args.decodeOut, c.label.replace(/[^A-Za-z0-9_.-]/g, "_") + ".bin");
      fs.writeFileSync(fp, c.data);
      console.log("  wrote=" + fp);
    }
  }
  if (args.pick && !candidates.some((c) => c.label === args.pick)) {
    console.error("pick label not found: " + args.pick);
    process.exit(1);
  }
  const deepest = candidates[candidates.length - 1];
  if (deepest) console.log("deepestCandidate=" + deepest.label);
}
