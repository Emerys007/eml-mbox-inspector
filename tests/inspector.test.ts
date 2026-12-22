import { describe, expect, it } from "vitest";
import { inspectMbox, parseEmlMessage, splitMboxMessages } from "../src/index";

const SAMPLE_EML = [
  "From: Billing <billing@vendor.example>",
  "To: Support <support@company.example>",
  "Subject: Invoice 4012",
  " , Follow-up",
  "Message-ID: <inv-4012@vendor.example>",
  "Date: Mon, 21 Dec 2026 14:20:00 +0000",
  "Authentication-Results: mx.company.example;",
  " spf=pass smtp.mailfrom=vendor.example;",
  " dkim=pass header.d=vendor.example;",
  " dmarc=pass action=none header.from=vendor.example",
  'Content-Type: multipart/mixed; boundary="b1"',
  "",
  "--b1",
  'Content-Type: text/plain; charset="utf-8"',
  "",
  "Please find invoice 4012 attached.",
  "--b1",
  'Content-Type: text/plain; name="invoice-4012.txt"',
  "Content-Transfer-Encoding: base64",
  'Content-Disposition: attachment; filename="invoice-4012.txt"',
  "",
  btoa("INV-4012 TOTAL 1200.00"),
  "--b1--",
].join("\r\n");

describe("@app-sync/eml-mbox-inspector", () => {
  it("parses folded headers, auth results, and SHA-256 attachment manifest", async () => {
    const parsed = await parseEmlMessage(SAMPLE_EML);
    expect(parsed.subject).toBe("Invoice 4012 , Follow-up");
    expect(parsed.messageId).toBe("<inv-4012@vendor.example>");
    expect(parsed.auth.spf).toBe("pass");
    expect(parsed.auth.dkim).toBe("pass");
    expect(parsed.auth.dkimDomains).toEqual(["vendor.example"]);
    expect(parsed.auth.dmarc).toBe("pass");
    expect(parsed.auth.dmarcDomain).toBe("vendor.example");
    expect(parsed.attachments).toHaveLength(1);
    expect(parsed.attachments[0].filename).toBe("invoice-4012.txt");
    expect(parsed.attachments[0].byteLength).toBe(22);
    expect(parsed.attachments[0].sha256).toMatch(/^[0-9a-f]{64}$/);
  });

  it("splits mbox archives and unescapes mboxrd >From lines", async () => {
    const mbox = [
      "From sender@a.example Mon Dec 21 10:00:00 2026",
      "Message-ID: <1@a.example>",
      "Subject: First",
      "Received-SPF: pass",
      "",
      ">From the body line",
      "",
      "From sender@b.example Mon Dec 21 11:00:00 2026",
      "Subject: Second",
      "",
      "Hello without message id",
      "",
    ].join("\n");

    const parts = splitMboxMessages(mbox);
    expect(parts).toHaveLength(2);
    expect(parts[0]).toContain("From the body line");

    const summary = await inspectMbox(mbox);
    expect(summary.messageCount).toBe(2);
    expect(summary.withMessageId).toBe(1);
    expect(summary.missingMessageId).toBe(1);
    expect(summary.authPassCounts.spf).toBe(1);
  });
});
