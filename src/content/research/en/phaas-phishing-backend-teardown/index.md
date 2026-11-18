---
title: "The Other End of the Lure: Dissecting a Phishing Deployment Panel"
description: "We obtained internal screenshots, operation logs, and page source code from a phishing panel that puts 171 ready-made templates, domain publishing, visitor filtering, and manual operation into a single interface. Investigating its use against Taiwan, we found a further 15 suspicious domains, 7 of which were recorded by public scans serving pages built from the FETC toll template. This report dissects the deployment features the platform offers and weighs what the panel supports against the behavior already observed on public domains."
published: 2026-11-17
authors: [dinlon5566]
reportId: OIS-2026-009
cover: ./cover.webp

category: campaign

lang: en
translationKey: phaas-phishing-backend-teardown
translationStatus: translated
translatedFrom: zh-TW

regions: [Taiwan]
industries: [Transportation, Government services, Finance]
platforms: [Web]

relatedEntities:
  - { type: technique, name: Phishing-as-a-Service }
  - { type: technique, name: Smishing }
  - { type: campaign, name: FETC / e-invoice impersonation phishing }

mitre:
  - { tactic: Resource development, id: T1583.001, note: "Lookalike domains registered in six batches, each batch sharing a common string" }
  - { tactic: Resource development, id: T1608.005, note: "Spoofed pages picked from the template marketplace, bound to domains, and published" }
  - { tactic: Credential access, id: T1056.003, note: "Spoofed forms collect login and card fields; the e-invoice scan preserved the sync-on-input field settings and code paths" }
  - { tactic: Credential access, id: T1111, note: "Panel and templates support pushing SMS verification-code or card-PIN pages" }
  - { tactic: Command and control, id: T1665, note: "Fake blog shown depending on visitor conditions; domains placed behind Cloudflare" }

keyFindings:
  - "Low deployment cost: a one-click deployment service whose template marketplace offers 171 spoofed pages covering account logins, parcels, traffic fines, and road tolls. The panel can customize pages, bind domains, and publish them, and also provides visitor and data management."
  - "A human can take over the victim's flow: some phishing templates enter a waiting state after payment. The panel operator can push an SMS verification-code or card-PIN page, ask the victim to switch cards or re-enter details, or send them to a payment-complete page."
  - "Attacks already aimed at Taiwanese users: using backend response signatures and template titles, we found 15 suspicious domains; 7 were recorded by public scans serving pages built from the FETC toll template, and an e-invoice domain has its own independent public scan record."
  - "Visitor filtering and cloaking built in: the panel can decide what each visitor sees based on source, region, device, and scanner signatures. A public scanning service captured both a spoofed page and a fake blog on the same suspicious domain at different times."

# As of 2026-11-17, none of the 15 domains resolve in DNS → status: inactive, lastVerified: 2026-11-17
iocs:
  - { type: domain, value: "einvoice-natgov[.]bond", lastVerified: "2026-11-17", status: inactive, confidence: moderate, note: "E-invoice; registered 2026-09-16 (UTC)" }
  - { type: domain, value: "a-yaiuescfetc-tw[.]com", lastVerified: "2026-11-17", status: inactive, confidence: moderate, note: "FETC; registered 2026-10-05 (UTC)" }
  - { type: domain, value: "e-xdgjwacsfetc-tw[.]com", lastVerified: "2026-11-17", status: inactive, confidence: moderate, note: "FETC; registered 2026-10-16 (UTC)" }
  - { type: domain, value: "w-vghjwacsfetc-tw[.]com", lastVerified: "2026-11-17", status: inactive, confidence: moderate, note: "FETC; registered 2026-10-16 (UTC)" }
  - { type: domain, value: "f-mlsewacsfetc-tw[.]com", lastVerified: "2026-11-17", status: inactive, confidence: moderate, note: "FETC; registered 2026-10-16 (UTC)" }
  - { type: domain, value: "k-maklcofetcnas-tw[.]com", lastVerified: "2026-11-17", status: inactive, confidence: moderate, note: "FETC; registered 2026-10-17 (UTC)" }
  - { type: domain, value: "n-maklcofetcnas-tw[.]com", lastVerified: "2026-11-17", status: inactive, confidence: moderate, note: "FETC; registered 2026-10-17 (UTC)" }
  - { type: domain, value: "o-maklcofetcnas-tw[.]com", lastVerified: "2026-11-17", status: inactive, confidence: moderate, note: "FETC; registered 2026-10-17 (UTC)" }
  - { type: domain, value: "u-wevaocwsfetc-tw[.]com", lastVerified: "2026-11-17", status: inactive, confidence: moderate, note: "FETC; registered 2026-10-22 (UTC)" }
  - { type: domain, value: "w-bvfsocwsfetc-tw[.]com", lastVerified: "2026-11-17", status: inactive, confidence: moderate, note: "FETC; registered 2026-10-22 (UTC)" }
  - { type: domain, value: "b-wtxziushzie-tw[.]com", lastVerified: "2026-11-17", status: inactive, confidence: moderate, note: "Theme unknown; registered 2026-10-22 (UTC)" }
  - { type: domain, value: "f-bjakjeefetc-tw[.]com", lastVerified: "2026-11-17", status: inactive, confidence: moderate, note: "FETC; registered 2026-10-28 (UTC)" }
  - { type: domain, value: "f-jaocaeefetc-tw[.]com", lastVerified: "2026-11-17", status: inactive, confidence: moderate, note: "FETC; registered 2026-10-28 (UTC)" }
  - { type: domain, value: "s-fetc-baaislz-tw[.]com", lastVerified: "2026-11-17", status: inactive, confidence: moderate, note: "FETC; registered 2026-11-06 (UTC)" }
  - { type: domain, value: "t-fetc-nmaislz-tw[.]com", lastVerified: "2026-11-17", status: inactive, confidence: moderate, note: "FETC; registered 2026-11-06 (UTC)" }

tlp: CLEAR
draft: false
---

One day, a text message arrives:

> Your e-invoice number FK-6XXXXXX2 has won the Fifth Prize in this draw, worth NT$1,000.
>
> To make sure the prize money reaches you, please complete the claim process by 23 May 2026.
>
> Please click the link below to confirm your prize claim: Uniform Invoice Service Platform.

Excited about the win, you tap the link and land on what looks like the official e-invoice platform. Following the on-screen instructions, you enter your account, your password, and the credit-card details needed to claim the prize. Just as you are about to press "Submit," it hits you: "Isn't this a scam site?"

You quickly clear every field and close the page, relieved to have caught the scam at the last moment.

**What you don't know is that, well before you pressed "Submit," the attacker behind the site may already have captured the sensitive information you typed.**

![Spoofed e-invoice login page captured by a public scan](./fig_einvoice_live.png)

*Figure 1: The spoofed e-invoice login page captured in a public urlscan.io scan.*

---

## The attacker's deployment workflow

Text messages, emails, and social media posts put scam links everywhere. When an unpaid-toll or invoice-prize notice brings someone to a spoofed page, the visitor sees a familiar brand, lookup fields, and verification prompts; the operator behind it sees a panel where they can switch templates, watch visitors, and decide which screen comes next.

[An October 2026 advisory from Taiwan's Criminal Investigation Bureau](https://www.cib.npa.gov.tw/ch/app/news/view?id=1887&module=news&serno=30d9751e-7140-4c8f-acb5-af3e313b8c54) states that from 1 January to 27 September that year there were 401 fraud cases impersonating bill payments, ETC tolls, or parking fees, with losses exceeding NT$17.64 million. Among individual cases reported in the media, one person paid a toll through an SMS link and then had US$2,000 fraudulently charged to their card, and another received a NT$1,000 invoice-prize notice and then had more than NT$780,000 fraudulently charged (references [7](https://news.ltn.com.tw/news/society/breakingnews/3950185), [8](https://www.nownews.com/news/6860006)).

We split the data we analyzed into two sets: one is the panel screenshots, operation logs, and template page source code obtained by our research team; the other is public internet-mapping data, domain records, and the scam-page snapshots and responses preserved by urlscan.io.

### One interface to run the whole scam

The Phishing-as-a-Service (PhaaS) panel obtained by OIS Threat Research runs the entire workflow through a web interface. The left-hand menu includes "Control Center," "Job Settings," "Data Center," "Visit Log," and "Template Management." The Control Center lists visitor status, and the operator can view submitted data and push the next screen. The Data Center organizes visitors, submissions, cards, and verification steps into a statistical funnel and offers data export.

![The Data Center statistics page in the panel](./panel_10_data_center_stats_zh_pub.png)

*Figure 2: The panel's Data Center statistics page; the interface defaults to Simplified Chinese.*

The panel also includes crawler protection, a card-prefix (BIN) blocklist, visitor routing across multiple operators, Telegram data backup, and plugins that hook into Shopify and WooCommerce checkout flows. The template designer additionally supports ID-document photo capture and liveness-detection components. These modules tie spoofed-page publishing, visitor filtering, manual operation, and data retention into a single workbench.

![The scam workflow this panel supports](./fig_stages.svg)

*Figure 3: The scam workflow this panel supports.*

### From template to domain

With this service, attackers do not need to design phishing pages themselves. Its template marketplace has 171 downloadable items; 146 are labeled with a target country or region, spanning 26 countries and regions, with Japan the most common at 41. The more common themes are login pages, points redemption, parcel notices, traffic fines, and road tolls.

| Template category | Count |
| ----------------- | ----: |
| Account login     |    40 |
| Points redemption |    28 |
| Parcel notice     |    24 |
| Traffic fine      |    20 |
| Road toll         |    14 |

After choosing a theme on the template management page, the operator can customize, configure, edit, duplicate, and publish it, and attach domains to the template. The panel also has a page designer that lets operators change text and fields. The template card in Figure 4 puts these actions side by side, showing how the platform turns page building and deployment into a one-click workflow in the interface.

![Template management screen in the panel](./fig_backend_templates_pub.png)

*Figure 4: A template card on the panel's template management page, showing the customize, configure, edit, publish, duplicate, and add-domain actions.*

In addition, 4 of the marketplace's 171 templates target Taiwan:

- 「台湾 FETC 遠通電妆」 (sic; "Taiwan FETC"): imitates the homepage of Far Eastern Electronic Toll Collection (FETC), Taiwan's highway toll operator, and pops up a "plate lookup / member login" dialog asking for the plate number and the vehicle owner's national ID number or business ID number.
- 「台湾 发票」 ("Taiwan invoice"): its icon is the Ministry of Finance logo; the marketplace includes no screenshots.
- 「台湾苹果 Apple ID & Card」 ("Taiwan Apple ID & Card"): a Traditional Chinese Apple Account sign-in page and an SMS two-factor authentication page. The mobile version's footer lists Taiwan's customer-service number, while the desktop version's footer says Hong Kong.
- 「Shopify 繁体 单页版」 ("Shopify, Traditional Chinese, single-page"): a fake checkout page attached to a Shopify store; after checkout it pops up fake credit-card verification and PayPal verification-code dialogs.

![Taiwan-targeted templates in the marketplace](./fig07_tw_templates.png)

*Figure 5: Thumbnails of the Taiwan-targeted templates in the template marketplace.*

Panel settings also control who gets to see the phishing page: filtering visitors by region and device, detecting proxies, Tor, data-center addresses, or automated scanners, requiring a CAPTCHA, and rate-limiting requests. In addition, an "entry-only access" option lets links carrying a specific parameter through to the spoofed page, while visitors who open the domain directly may see decoy content. These features let the same domain show different screens to different visitors, and make it hard for automated scanners to retrieve the page actually used in attacks.

## The victim reaches the payment page

To observe the full interaction in a credit-card scenario, we reproduced the visitor screens offline from the source code of a template impersonating a Moroccan traffic fine. The flow first asks for a license plate and mobile number, then uses a fake fine with a time-limited discount to lead the visitor to the payment fields; once the cardholder name, card number, expiry date, and security code are filled in and Pay is pressed, the page enters a waiting state.

![Visitor screens of the spoofed traffic-fine template](./fig_victim_screens.png)

*Figure 6: Visitor screens reproduced offline from the template source code. The completion page still carries content from another template for a water utility.*

The waiting screen buys the panel operator time to step in. Panel options and page source code show that the operator can push an SMS verification-code page or a card-PIN page, display a card-number error asking the victim to use a different card, ask for the verification code again, or show a payment-complete page. The errors and next steps the visitor sees can be decided by the operator one step at a time.

The panel's "Data Center" can store and export the data it receives. According to the login and operation logs, the five entries in Figure 7 were left by the operator while testing the flow.

![The panel's Data Center](./fig_data_center.png)

*Figure 7: The data list in the panel's Data Center. Card details, source addresses, and template names are redacted.*

The panel also keeps operation and login logs: the operation log categorizes actions such as create, update, delete, and export, and the login log records administrator login events and devices.

![The panel's operation log](./fig_backend_operation_logs_pub.png)

*Figure 8: The panel's operation log, categorized by actions such as create, update, delete, and export. Counts and accounts are redacted.*

### Phishing page code analysis

The credit-card template's page source flags fields such as the card number for syncing, and marks the Pay button as waiting for a panel instruction. Separately, we retrieved the response content of the spoofed e-invoice page from a public scan preserved by urlscan.io; in its page configuration, all four input fields — mobile number, verification code (a password field), Citizen Digital Certificate PIN, and national ID number — also carry the sync flag. Only the attributes needed for the analysis are kept below:

```html
<!-- Credit-card template -->
<input id="cardNum" data-xx-model="CardNumber" data-xx-sync="true">
<button data-xx-button-type="await_instruct"></button>

<!-- Field configuration from the public scan of the e-invoice page -->
<input name="mobile_phone" data-xx-sync="true">
<input type="password" name="password" data-xx-sync="true">
<input type="password" name="pin_code" data-xx-sync="true">
<input type="password" name="pid" data-xx-sync="true">
```

The e-invoice page's initial HTML loader listens for input events. For fields flagged for syncing, some values are processed immediately and the rest about 300 milliseconds after the user stops typing. Field syncing goes over the `customer_sync` WebSocket path, separate from the `/api/customer/submit` call made after the login button is pressed. The delay means what reaches the panel is the whole field value once typing pauses. Because syncing happens before login is pressed, clearing the fields or closing the page afterward cannot recall what has already been sent. When login is pressed, the complete form is sent once more over a separate path. The code below is the equivalent logic with the obfuscated variables cleaned up:

```javascript
if (element.dataset.xxSync === "true") {
  const value = getElementValue(element);
  debounce(field, () => syncField(field, value), 300);
}

ws.send("customer_sync", payload);
api.post("/api/customer/submit", { data: model.getData() });
```

## Following the template trail to Taiwanese domains

We first matched backend response signatures against public internet-mapping data and found 10 domains whose names point to Taiwan; searching public scans for the FETC template's page title then turned up another 5. Of these 15 suspicious domains, 13 contain FETC's English abbreviation in their names, 1 is themed on e-invoices, and 1 cannot be categorized by name alone. Public scans of 7 of them show the same title as the FETC template; we reviewed the scan screenshots for 4 of these domains, and all matched the template thumbnail. Because the same template can be used by different buyers, how many groups of operators are behind these 15 domains is currently unknown.

![FETC template compared with public scan screenshots](./fig_fetc_compare.png)

*Figure 9: The FETC template thumbnail compared with public scan screenshots. A later scan of the same domain showed a fake blog instead. Source: urlscan.io.*

Apart from the e-invoice domain, the other 14 all end in `-tw[.]com` and were registered in six batches between October and early November 2026. Domains in the same batch share a common string, varying only the leading letter and a few characters.

![Naming pattern of the 14 domains](./fig_domain_naming.svg)

*Figure 10: Batch naming patterns of the 14 `-tw[.]com` domains.*

Matching the same backend response signatures against public internet-mapping data, we identified at least 214 hosts; the current signature was first seen in June 2026, and an older version of it dates back to February of the same year. These hosts reflect the scale of the platform's sustained deployment across multiple environments, and the Taiwanese domains are one traceable use case within it. The Simplified Chinese interface, activation codes and renewal mechanism, template marketplace, and multi-operator management indicate a commercial phishing-as-a-service (PhaaS) tool aimed at Chinese-speaking operators.

## What defenders can do

- **Users**: When you receive a toll, invoice-prize, or account-verification notice, check through an official entry point you have saved yourself. If a suspicious page asks for a password, certificate PIN, national ID number, card number, or one-time code, treat whatever you have already typed as possibly leaked, even if you never pressed login; change the affected credentials through official channels, and contact your card issuer or Taiwan's [165 anti-fraud hotline](https://165.npa.gov.tw/) for advice.
- **Impersonated brands and security teams**: Monitor newly registered lookalike domains, template titles, and public scan screenshots; compare historical responses, and take dynamic loading and visitor filtering into account.
- **Payment and identity-verification services**: Factor multiple verifications in a short window, device or location anomalies, and repeated card or account changes into the risk analysis of your own transaction data.

## Conclusion

This is a commercial phishing-as-a-service (PhaaS) platform that remains in operation and has gone through multiple updates: older backend signatures date back to February 2026, and the current signature was first seen in June of the same year. Activation codes and renewals, 171 ready-made templates, and an integrated management interface package spoofed-page creation, domain publishing, visitor filtering, and data collection into a reusable service. Even operators with no web development skills can deploy phishing pages quickly and redirect their effort toward distributing lures and steering victims in real time.

In this investigation we saw Taiwanese domains switch between spoofed pages and fake blogs; the panel and page source code reveal dynamic loading, sync-on-input, and a design that waits for operator instructions. We assess that the threat of this platform lies in turning a phishing page into an interactive flow that can be continually adjusted: data can flow to the panel as it is typed, operators can advance verification steps as they see fit, and what visitors see may change with the filtering conditions.

When faced with unpaid-bill, invoice-prize, or account-verification links in text messages, readers should check through the official app or by typing the address themselves. If you have already entered sensitive data on a suspicious page, change your credentials according to the type of data involved, contact your card issuer, and seek advice from the 165 hotline.

OIS Threat Research will continue to track emerging attack activity targeting the Asia-Pacific region and compile infrastructure leads and technical indicators that defenders can use.

## References

1. urlscan.io: public scans of the spoofed e-invoice login page and the spoofed FETC pages.

2. [Criminal Investigation Bureau, National Police Agency](https://www.cib.npa.gov.tw/ch/app/news/view?id=1887&module=news&serno=30d9751e-7140-4c8f-acb5-af3e313b8c54), 2026-10-02 (in Chinese).

3. [National Police Agency 165 Anti-Fraud Dashboard](https://165dashboard.tw/) (in Chinese).

4. [165 Anti-Fraud Portal](https://165.npa.gov.tw/) (in Chinese).

5. [MITRE ATT&CK: Input Capture — Web Portal Capture](https://attack.mitre.org/techniques/T1056/003/).

6. [MITRE ATT&CK: Multi-Factor Authentication Interception](https://attack.mitre.org/techniques/T1111/).

7. Liberty Times, "Fake 'ETC Toll' Notices Too! Man Pays via SMS Link, Card Hit for US$2,000," 2022-06-05 (in Chinese). https://news.ltn.com.tw/news/society/breakingnews/3950185

8. NOWnews, "May–June Uniform Invoice Draw! He Got a 'NT$1,000 Winning Notice' and Lost NT$780,000," 2026-07-25 (in Chinese). https://www.nownews.com/news/6860006
