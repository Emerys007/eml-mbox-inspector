export type AuthStatus = "pass" | "fail" | "softfail" | "neutral" | "none" | "temperror" | "permerror" | "unknown";

export interface EmailAuthSummary {
  spf: AuthStatus;
  dkim: AuthStatus;
  dmarc: AuthStatus;
  dmarcDomain: string | null;
  dkimDomains: string[];
  rawAuthenticationResults: string[];
  rawReceivedSpf: string[];
}

export interface AttachmentManifestEntry {
  filename: string;
  contentType: string;
  encoding: string;
  byteLength: number;
  sha256: string;
}

export interface ParsedEmail {
  headers: Record<string, string[]>;
  messageId: string | null;
  subject: string | null;
  from: string | null;
  to: string | null;
  date: string | null;
  contentType: string;
  body: string;
  auth: EmailAuthSummary;
  attachments: AttachmentManifestEntry[];
}

export interface MboxSummary {
  messageCount: number;
  withMessageId: number;
  missingMessageId: number;
  totalAttachments: number;
  authPassCounts: {
    spf: number;
    dkim: number;
    dmarc: number;
  };
  messages: ParsedEmail[];
}

const VALID_AUTH_STATUSES = new Set<AuthStatus>([
  "pass",
  "fail",
  "softfail",
  "neutral",
  "none",
  "temperror",
  "permerror",
]);

function normalizeStatus(raw: string | undefined): AuthStatus {
  if (!raw) return "unknown";
  const lower = raw.toLowerCase().trim() as AuthStatus;
  return VALID_AUTH_STATUSES.has(lower) ? lower : "unknown";
}

function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

function base64ToBytes(b64: string): Uint8Array {
  const clean = b64.replace(/\s+/g, "");
  const bin = atob(clean);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) {
    bytes[i] = bin.charCodeAt(i);
  }
  return bytes;
}

async function sha256HexBytes(bytes: Uint8Array): Promise<string> {
  const buf = new ArrayBuffer(bytes.byteLength);
  new Uint8Array(buf).set(bytes);
  const digest = await globalThis.crypto.subtle.digest("SHA-256", buf);
  return bytesToHex(new Uint8Array(digest));
}

function splitHeaderAndBody(raw: string): { headerBlock: string; body: string } {
  const normalized = raw.replace(/\r\n/g, "\n");
  const idx = normalized.indexOf("\n\n");
  if (idx === -1) {
    return { headerBlock: normalized, body: "" };
  }
  return {
    headerBlock: normalized.slice(0, idx),
    body: normalized.slice(idx + 2),
  };
}

/**
 * Parses folded RFC 5322 headers into a lowercased header name -> array of unfolded values map.
 */
export function parseHeaders(headerBlock: string): Record<string, string[]> {
  const headers: Record<string, string[]> = {};
  const lines = headerBlock.replace(/\r\n/g, "\n").split("\n");
  let currentName: string | null = null;

  for (const line of lines) {
    if ((line.startsWith(" ") || line.startsWith("\t")) && currentName) {
      const list = headers[currentName];
      list[list.length - 1] = `${list[list.length - 1]} ${line.trim()}`;
      continue;
    }
    const colon = line.indexOf(":");
    if (colon <= 0) continue;
    const name = line.slice(0, colon).trim().toLowerCase();
    const value = line.slice(colon + 1).trim();
    if (!headers[name]) headers[name] = [];
    headers[name].push(value);
    currentName = name;
  }
  return headers;
}

function firstHeader(headers: Record<string, string[]>, name: string): string | null {
  return headers[name.toLowerCase()]?.[0] ?? null;
}

/**
 * Extracts SPF, DKIM, and DMARC status summaries from Authentication-Results and Received-SPF headers.
 */
export function extractEmailAuthSummary(headers: Record<string, string[]>): EmailAuthSummary {
  const rawAuthenticationResults = headers["authentication-results"] ?? [];
  const rawReceivedSpf = headers["received-spf"] ?? [];

  let spf: AuthStatus = "unknown";
  let dkim: AuthStatus = "unknown";
  let dmarc: AuthStatus = "unknown";
  let dmarcDomain: string | null = null;
  const dkimDomains = new Set<string>();

  for (const entry of rawAuthenticationResults) {
    if (spf === "unknown") {
      const m = /\bspf=([a-z]+)/i.exec(entry);
      if (m) spf = normalizeStatus(m[1]);
    }
    const dkimMatches = entry.matchAll(/\bdkim=([a-z]+)([^;]*)/gi);
    for (const dm of dkimMatches) {
      const status = normalizeStatus(dm[1]);
      if (dkim === "unknown" || (dkim !== "pass" && status === "pass")) {
        dkim = status;
      }
      const dom = /\bheader\.d=([^\s;]+)/i.exec(dm[2] ?? "");
      if (dom) dkimDomains.add(dom[1].toLowerCase());
    }
    if (dmarc === "unknown") {
      const dm = /\bdmarc=([a-z]+)([^;]*)/i.exec(entry);
      if (dm) {
        dmarc = normalizeStatus(dm[1]);
        const hf = /\bheader\.from=([^\s;]+)/i.exec(dm[2] ?? "");
        if (hf) dmarcDomain = hf[1].toLowerCase();
      }
    }
  }

  if (spf === "unknown" && rawReceivedSpf.length > 0) {
    const m = /^([a-z]+)/i.exec(rawReceivedSpf[0].trim());
    if (m) spf = normalizeStatus(m[1]);
  }

  return {
    spf,
    dkim,
    dmarc,
    dmarcDomain,
    dkimDomains: [...dkimDomains].sort(),
    rawAuthenticationResults,
    rawReceivedSpf,
  };
}

function extractParam(headerVal: string | null, paramName: string): string | null {
  if (!headerVal) return null;
  const re = new RegExp(`(?:^|;)\\s*${paramName}\\s*=\\s*(?:"([^"]*)"|([^;\\s]+))`, "i");
  const m = re.exec(headerVal);
  return m ? (m[1] ?? m[2] ?? "").trim() : null;
}

/**
 * Parses a MIME multipart body and hashes every attachment part with SHA-256.
 */
export async function buildAttachmentManifest(
  contentTypeHeader: string,
  body: string,
): Promise<AttachmentManifestEntry[]> {
  const boundary = extractParam(contentTypeHeader, "boundary");
  if (!boundary) return [];

  const delimiter = `--${boundary}`;
  const rawParts = body.replace(/\r\n/g, "\n").split(delimiter);
  const manifest: AttachmentManifestEntry[] = [];
  const encoder = new TextEncoder();

  for (let i = 1; i < rawParts.length; i += 1) {
    const part = rawParts[i];
    if (part.startsWith("--")) break;
    const trimmed = part.startsWith("\n") ? part.slice(1) : part;
    if (!trimmed.trim()) continue;

    const { headerBlock, body: partBody } = splitHeaderAndBody(trimmed);
    const partHeaders = parseHeaders(headerBlock);
    const partCt = firstHeader(partHeaders, "content-type") ?? "application/octet-stream";
    const partCd = firstHeader(partHeaders, "content-disposition");
    const filename =
      extractParam(partCd, "filename") ?? extractParam(partCt, "name");

    if (partCt.toLowerCase().includes("multipart/")) {
      const nested = await buildAttachmentManifest(partCt, partBody);
      manifest.push(...nested);
      continue;
    }

    const isAttachment =
      Boolean(filename) || (partCd ? partCd.toLowerCase().startsWith("attachment") : false);
    if (!isAttachment) continue;

    const encoding = (firstHeader(partHeaders, "content-transfer-encoding") ?? "7bit")
      .toLowerCase()
      .trim();
    const cleanedBody = partBody.replace(/\n$/, "");
    let bytes: Uint8Array;
    if (encoding === "base64") {
      try {
        bytes = base64ToBytes(cleanedBody);
      } catch {
        bytes = encoder.encode(cleanedBody);
      }
    } else {
      bytes = encoder.encode(cleanedBody);
    }

    manifest.push({
      filename: filename || `attachment-${manifest.length + 1}`,
      contentType: partCt.split(";")[0].trim().toLowerCase(),
      encoding,
      byteLength: bytes.byteLength,
      sha256: await sha256HexBytes(bytes),
    });
  }

  return manifest;
}

/**
 * Parses a single RFC 5322 .eml message string.
 */
export async function parseEmlMessage(rawEml: string): Promise<ParsedEmail> {
  const { headerBlock, body } = splitHeaderAndBody(rawEml);
  const headers = parseHeaders(headerBlock);
  const contentType = firstHeader(headers, "content-type") ?? "text/plain; charset=utf-8";
  const auth = extractEmailAuthSummary(headers);
  const attachments = await buildAttachmentManifest(contentType, body);

  return {
    headers,
    messageId: firstHeader(headers, "message-id"),
    subject: firstHeader(headers, "subject"),
    from: firstHeader(headers, "from"),
    to: firstHeader(headers, "to"),
    date: firstHeader(headers, "date"),
    contentType,
    body,
    auth,
    attachments,
  };
}

/**
 * Splits an mbox file string into individual RFC 5322 message strings, unescaping mboxrd `>From ` lines.
 */
export function splitMboxMessages(rawMbox: string): string[] {
  const lines = rawMbox.replace(/\r\n/g, "\n").split("\n");
  const messages: string[] = [];
  let current: string[] = [];

  for (const line of lines) {
    if (line.startsWith("From ") && (current.length === 0 || current[current.length - 1] === "")) {
      if (current.length > 0) {
        const joined = current.join("\n").replace(/\n+$/, "");
        if (joined.trim()) messages.push(joined);
        current = [];
      }
      continue;
    }
    if (/^>+From /.test(line)) {
      current.push(line.slice(1));
    } else {
      current.push(line);
    }
  }
  if (current.length > 0) {
    const joined = current.join("\n").replace(/\n+$/, "");
    if (joined.trim()) messages.push(joined);
  }
  return messages;
}

/**
 * Parses an mbox archive and summarizes message counts, auth pass rates, and attachment hashes.
 */
export async function inspectMbox(rawMbox: string): Promise<MboxSummary> {
  const rawMessages = splitMboxMessages(rawMbox);
  const messages: ParsedEmail[] = [];
  let withMessageId = 0;
  let totalAttachments = 0;
  let spfPass = 0;
  let dkimPass = 0;
  let dmarcPass = 0;

  for (const raw of rawMessages) {
    const parsed = await parseEmlMessage(raw);
    messages.push(parsed);
    if (parsed.messageId) withMessageId += 1;
    totalAttachments += parsed.attachments.length;
    if (parsed.auth.spf === "pass") spfPass += 1;
    if (parsed.auth.dkim === "pass") dkimPass += 1;
    if (parsed.auth.dmarc === "pass") dmarcPass += 1;
  }

  return {
    messageCount: messages.length,
    withMessageId,
    missingMessageId: messages.length - withMessageId,
    totalAttachments,
    authPassCounts: { spf: spfPass, dkim: dkimPass, dmarc: dmarcPass },
    messages,
  };
}
