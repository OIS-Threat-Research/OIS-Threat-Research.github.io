---
title: "Silver Fox APT: Centralization Features of the Delivery Chain"
description: "Silver Fox uses a front-end/back-end-split download-lure framework on some delivery sites: phishing landing pages SEO-squat on popular keywords, and once a download is clicked an external obfuscated script asks a short-link API for a dynamic link and drops the final payload. The key control surface has centralized from the phishing pages to the external script source and short-link API; blocking and monitoring these hub nodes cuts delivery more effectively than chasing the final payload."
published: 2026-01-14
authors: [dinlon5566]
reportId: OIS-2026-001

category: campaign
attributionConfidence: high

lang: en
translationKey: silverfox-delivery-chain-centralization
translationStatus: translated
translatedFrom: zh-TW

regions: [Taiwan, Hong Kong, China, APAC]
industries: [Cross-sector]
platforms: [Windows]

relatedEntities:
  - { type: actor, name: Silver Fox }
  - { type: malware, name: Winos RAT }
  - { type: technique, name: SEO poisoning }
  - { type: technique, name: Short-link redirection }

mitre:
  - { tactic: Resource development, id: T1608.006, note: SEO-squats on popular software keywords to push fake download pages up the search results }
  - { tactic: Initial access, id: T1189, note: Victims reach a fake download page via search and clicking download triggers redirection }
  - { tactic: Defense evasion, id: T1036, note: Sites impersonate the official download pages of popular software such as LINE for PC }
  - { tactic: Command and control, id: T1102, note: Uses an external obfuscated script and a third-party short-link API as a delivery hub to dynamically distribute the final drop point }
  - { tactic: Defense evasion, id: T1027, note: The front-end script nice.js heavily obfuscates functions and flow via string-index breaking and IIFE }
  - { tactic: Defense evasion, id: T1480, note: Uses HTTP Referer conditional release, an interaction click event, and sender IP/history as thresholds so automated analysis cannot obtain the delivery link }
  - { tactic: Execution, id: T1204.002, note: The user executes the final payload disguised as normal software (a multi-stage loader for Winos RAT) }

keyFindings:
  - Silver Fox uses a front-end/back-end-split download-lure framework on some delivery sites (e.g. linebbn[.]com); phishing landing pages SEO-squat popular keywords, and once download is clicked an external obfuscated script (nice.js) asks a short-link API for a dynamic link and drops the final payload.
  - The key control surface has centralized from the phishing pages to the external script source and short-link API; blocking and monitoring these hub nodes cuts delivery more effectively than chasing a replaceable final drop point.
  - "The site uses HTTP-header conditional release (needs Referer: google.com), an interaction click event, and sender IP/history as thresholds, so automated scanning that never triggers a click cannot obtain the delivery link."
  - nice.js hijacks download-button clicks (pcgetDown, androidgetDown), signs a request to the API with MD5(hardcoded key + timestamp + domain), then silently redirects via a dynamic a-tag click().
  - The final payload is a multi-stage loader for Winos RAT, matching Antiy's December 2025 SwimSnake (Silver Fox) family report.

iocs:
  - { type: sha1, value: "154d5a259cfe9b0908d0cff3cd02b102ee3a14d8", firstSeen: "2025-12", lastVerified: "2026-01-14", confidence: high, note: "nice.js — the obfuscated script that hijacks download buttons and requests delivery links from the short-link API" }
  - { type: url, value: "hxxps://js.telegram[.]organic/site/nice.js", firstSeen: "2025-12", lastVerified: "2026-01-14", status: active, confidence: high, note: "External obfuscated script referenced by the download pages" }
  - { type: domain, value: "telegram[.]organic", firstSeen: "2025-12", lastVerified: "2026-01-14", status: active, confidence: high, note: "External script source (delivery hub)" }
  - { type: domain, value: "js.telegram[.]organic", firstSeen: "2025-12", lastVerified: "2026-01-14", status: active, confidence: high, note: "Subdomain hosting the obfuscated nice.js" }
  - { type: domain, value: "6x[.]org", firstSeen: "2025-12", lastVerified: "2026-01-14", status: active, confidence: high, note: "Short-link API domain (delivery hub)" }
  - { type: domain, value: "api.6x[.]org", firstSeen: "2025-12", lastVerified: "2026-01-14", status: active, confidence: high, note: "Short-link API endpoint (returns the malicious short URL)" }
  - { type: domain, value: "hkdownload[.]com", firstSeen: "2025-12", lastVerified: "2026-01-14", status: active, confidence: moderate, note: "Related asset" }
  - { type: domain, value: "xiazai.heimao[.]io", firstSeen: "2025-12", lastVerified: "2026-01-14", status: active, confidence: moderate, note: "Related asset" }
  - { type: domain, value: "linebbn[.]com", firstSeen: "2025-12", lastVerified: "2026-01-14", status: active, confidence: high, note: "TOP5 phishing download page (this report's demo sample)" }
  - { type: domain, value: "hk-line[.]com", firstSeen: "2025-12", lastVerified: "2026-01-14", status: active, confidence: high, note: "TOP5 phishing download page" }
  - { type: domain, value: "linebzn[.]com", firstSeen: "2025-12", lastVerified: "2026-01-14", status: active, confidence: high, note: "TOP5 phishing download page" }
  - { type: domain, value: "linebcn[.]com", firstSeen: "2025-12", lastVerified: "2026-01-14", status: active, confidence: high, note: "TOP5 phishing download page" }
  - { type: domain, value: "wps1[.]com", firstSeen: "2025-12", lastVerified: "2026-01-14", status: active, confidence: high, note: "TOP5 phishing download page" }
  - { type: string, value: "14729935cmDLpt", firstSeen: "2025-12", lastVerified: "2026-01-14", confidence: high, note: "Hardcoded key nice.js uses to sign API requests (signature = MD5(key+timestamp+domain))" }

tlp: CLEAR
draft: false
---

![Delivery-chain centralization illustration (AI-generated)](./cover.png)

## Background

While collecting intelligence on Silver Fox APT assets, we observed a series of front-end download-lure frameworks with a consistent behavioral pattern. These sites SEO-squat popular keywords to lure users via search engines into fake download pages; when the user clicks download, the site loads an external JavaScript resource and triggers redirection, requesting a dynamic short link from a specified API and dropping the final payload. The framework has these designs:

1. Filters on HTTP header fields to **evade direct scanning**.
2. **Aggregates the download redirection of multiple phishing sites onto a single external site** for centralized control, distribution, drop-point switching, and click statistics.
3. Separates the front-end landing page from the delivery-side API to **reduce the damage of a phishing site being blocked**.
4. Uses an interaction event as a threshold so **automated analysis that never triggers a click cannot obtain the delivery link**.

Although the attacker makes the final drop point more replaceable and lowers passive-observation visibility via front/back separation and dynamic short links, this analysis shows the convergence shifts the key control surface from the old phishing landing pages to the **external script source and short-link API**. Rather than chasing the final drop point, **blocking and monitoring the hub nodes** more effectively cuts the delivery flow and reduces the victim surface.

![Delivery flow](./delivery-flow.png)

> This report is intended only for defensive research, incident response, threat hunting, and educational purposes. The samples and tools referenced may be dangerous; test them only in isolated, restorable environments not connected to a production network. Third-party platform and product names are used only for technical description.

## Behavioral investigation (using linebbn[.]com)

Using the recently common `linebbn[.]com` as a demo. Searching Google for "line 電腦版下載" (LINE PC download), the target site usually appears in the top few results.

![Google search results for "line PC download"](./google-search.png)

The site has been on our watchlist for a while, but recent automated scans keep failing. Direct access by URL returns a 500 Error, while adding `Referer: google.com` yields normal page content — confirming the site conditionally releases by source:

```text
curl www.linebbn[.]com -v -H "referer: google.com"
```

These sites use WordPress with the Yoast SEO Premium plugin **v20.4**. When the user clicks a download button, it triggers `hxxps://js.telegram[.]organic/site/nice.js`, a heavily obfuscated JavaScript resource.

![The heavily obfuscated nice.js script](./nice-js.png)

The script hijacks download-button clicks: when the user clicks an element with a specific class (e.g. `pcgetDown`, `androidgetDown`), it collects page info and device type, POSTs to a third-party API for a short link, then opens it through multiple steps with evasion and anti-analysis measures. Source-code analysis with the API domain removed is in [VirusStrategy / WinosDrop-nice.js](https://github.com/Dinlon5566/VirusStrategy/blob/main/APT/SilverFox/WinosDrop-nice.js).

## Obfuscation techniques

**Static-string-index breaking** — the script defines a string-index function `_0x3aa7` and a plaintext string array `_0x41fe()` at the top; other functions call via an index map with an index value, which must have `0x198` subtracted to get the real string.

**Immediately-invoked function expression (IIFE)** — an IIFE acts as the launcher, re-running the string-table index on load so indices only resolve when the arithmetic matches, and wraps the main logic in a private scope that runs immediately on load.

![Left: static-string-index breaking; right: IIFE functions](./obfuscation.png)

## Initialization

On load the script defines: **User-Agent detection** (`_0x259491` checks `navigator.userAgent`, classing Android/iPhone/iPad as mobile and the rest as pc); and an **MD5 function** (identified as standard MD5 by the hardcoded `0x67452301`, `0xefcdab89` constants, used for API signing).

## Event listening and API request

`_0x516082` uses `document.addEventListener('click', ..., true)` to listen for clicks matching these CSS classes: `pcgetDown` (PC), `androidgetDown` (Mobile), `getDown` (auto by UA). On this site only the PC download has a `pcgetDown` button; other options link directly.

![CSS classes for the download buttons](./download-css.png)

On a detected click, the script: **prevents the default** (`preventDefault()`, `stopPropagation()`); **generates a signature** (hardcoded key `14729935cmDLpt`, final signature `MD5(key + timestamp + current domain)`); and **sends a request** (POST to `hxxps://api.6x[.]org/v1` with timestamp, source domain ref (www. stripped), device type, and signature).

## Malicious payload delivery

When the API returns HTTP 200 with a `short_url`, the script dynamically creates an `<a>` tag, sets href to the returned malicious short URL, sets `rel="noreferrer noopener"` and `target="_blank"`, inserts it into the DOM, programmatically triggers `.click()`, then removes it. The user is silently redirected to the drop point, while **automated scanners cannot directly obtain the final drop point**. In testing, the target decides whether to return a short link with a malicious sample based on the sender's IP and past connection history.

![A failed connection record](./failed-connection.png)

Analysis shows the final dropped sample matches the family report Antiy analyzed in December 2025, a multi-stage loader that ultimately loads **Winos RAT** (see [Antiy: SwimSnake (Silver Fox) TTP tracking](https://antiy.cn/research/notice&report/research_report/SwimSnake_Analysis_202512.html)).

## Intelligence investigation

Querying domains in the attacker's assets revealed interesting subdomains and history. A Google search found a now-inaccessible record; subdomain enumeration found a login interface.

![A now-inaccessible historical record found via Google](./google-history.png)

![A login interface found via subdomain enumeration](./login-interface.png)

Intelligence-tool queries show the domain was used in phishing pages before August 2025; DNS records show it was registered at GKG.NET in 2022, moved its CDN to Cloudflare in February 2025, and then began registering many subdomains to prepare the campaign.

![DNS and registration records in the intel tool](./dns-records.png)

## Conclusion

This investigation mainly confirms that Silver Fox, on some of its delivery sites, uses a front/back-separated download-lure framework, completing dynamic distribution of download links via an external script and a short-link API, separating the final payload's drop point from the phishing landing page.

For defenders, this framework shifts the detection and tracking features from the old phishing landing pages to the **external script source and short-link API**. We recommend extending defenses to blocking and monitoring the hub nodes, including detecting outbound traffic to the external-script domains and API sites, and adding the source redirection sites to monitoring when the above intelligence is observed — which more effectively cuts the delivery flow and reduces risk.

## Sample and references

- Original article (Medium, OIS, Traditional Chinese): 《Silver Fox APT：遞送鏈的中樞化特徵研究》
- [VirusStrategy — WinosDrop-nice.js (analysis with API domain removed)](https://github.com/Dinlon5566/VirusStrategy/blob/main/APT/SilverFox/WinosDrop-nice.js)
- [Antiy: SwimSnake (Silver Fox) TTP tracking](https://antiy.cn/research/notice&report/research_report/SwimSnake_Analysis_202512.html)
- [MITRE ATT&CK](https://attack.mitre.org/) — basis for the technique mapping
