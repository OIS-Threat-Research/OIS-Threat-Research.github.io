---
# ============================================================
# 英文「摘要版」模板（summary-only，draft: true）
# 當中文全文先發布、英文只提供 executive summary 時使用。
# translationKey 與中文版相同 → 兩版自動互連 hreflang 與語言切換。
# IOC / ATT&CK 為語言無關資產：與中文版保持同步（欄位照抄）。
# ============================================================

title: "Template demo: full-featured campaign research structure"
description: One-sentence conclusion for readers in a hurry — what the threat is, who is affected, and what defenders should do now.
published: 2026-07-10
updated: 2026-07-13
authors: [dinlon5566]
reportId: OIS-2099-001
category: campaign
assessment: significant
attributionConfidence: moderate

lang: en
translationKey: template-demo-article
translationStatus: summary-only   # 只有摘要、沒有全文
translatedFrom: zh-TW             # 翻譯版與摘要版必填來源語言

regions: [Taiwan, APAC]
industries: [Finance, Manufacturing]
platforms: [Windows]

relatedEntities:
  - { type: actor, name: Example Actor }
  - { type: malware, name: Example RAT }
  - { type: technique, name: SEO poisoning }

mitre:
  - { tactic: Initial access, id: T1566.002, note: SEO poisoning leading to fake software download pages }
  - { tactic: Defense evasion, id: T1562.001, note: BYOVD to disable endpoint protection }
  - { tactic: Command and control, id: T1071.001, note: HTTPS C2 disguised as software-update traffic }

keyFindings:
  - Each finding states an observed fact plus its impact, in one sentence.
  - The English summary must be readable standalone — do not assume the reader will open the zh-TW original.

iocs:
  - { type: domain, value: "download.example-malicious[.]invalid", firstSeen: "2026-06-14", lastVerified: "2026-07-12", status: active, confidence: high }
  - { type: url, value: "hxxps://download.example-malicious[.]invalid/setup_tw.msi", firstSeen: "2026-06-16", lastVerified: "2026-07-10", status: sinkholed, confidence: high }
  - { type: sha256, value: "0000000000000000000000000000000000000000000000000000000000000000", firstSeen: "2026-06-14", lastVerified: "2026-07-12", confidence: high }

observables:
  - { type: ipv4, value: "203.0.113[.]200", firstSeen: "2026-06-20", note: Temporal overlap with the campaign; no direct link established }

tlp: CLEAR
draft: true
---

## Executive summary

This is the **summary-only template**: when the full analysis is published in Traditional Chinese first, the English edition carries the executive summary, the shared IOC/ATT&CK data, and a clear pointer to the original.

Write 2–4 short paragraphs covering: what was observed, who is affected (regions, industries, platforms), how the attack chain works at a high level, and what defenders should do first.

> **Full analysis available in Traditional Chinese:**
> [文章模板示範：Campaign 研究的完整結構與全部功能](/zh-tw/research/template-demo-article/) (OIS-2026-001, revision v1.1)

## What defenders should do

- Block the infrastructure marked `ACTIVE` in the IOC table below.
- Review driver-load events (Event ID 7045, `.sys`) after 2026-06-14.
- Detection rules and the full technical analysis are in the zh-TW original.
