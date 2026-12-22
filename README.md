# @app-sync/eml-mbox-inspector

Zero-dependency RFC 5322 `.eml` and `mbox` header parser, DKIM/SPF/DMARC summary extractor, and SHA-256 attachment manifest builder. Runs anywhere Web Crypto is available (Node 20+, Cloudflare Workers, and modern browsers).

## What it does

- Unfolds RFC 5322 headers into lowercased key-value arrays.
- Extracts SPF, DKIM (including `header.d` domains), and DMARC (`header.from` domain) status from `Authentication-Results` and `Received-SPF` headers.
- Splits `mbox` archives and unescapes `mboxrd` `>From ` lines.
- Walks multipart MIME bodies and computes exact byte lengths and SHA-256 digests for every attachment.

## Usage

```ts
import { inspectMbox, parseEmlMessage } from "@app-sync/eml-mbox-inspector";

const email = await parseEmlMessage(rawEmlString);
console.log(email.auth, email.attachments);

const archive = await inspectMbox(rawMboxString);
console.log(archive.messageCount, archive.authPassCounts);
```

## Related tools and apps by App-Sync

- Free App-Sync RevOps & Email Tools: https://app-sync.com/tools
- Free JSM Email Domain Check (SPF/DKIM/DMARC): https://app-sync.com/tools/jsm-email-domain-check
- Free Email Archive Import Estimator: https://app-sync.com/tools/email-archive-import-estimator
- MailWatch for Jira Service Management: https://app-sync.com/mailwatch
- Historic Email Importer for HubSpot: https://app-sync.com/historic-email-importer

## License

MIT
