---
# ============================================================
# 文章模板（draft: true，不會出現在正式網站）
# 這份檔案示範所有 frontmatter 欄位與正文排版功能。
# 寫新文章時複製本資料夾、改 slug（英文）、逐欄修改。
# 欄位驗證規則在 src/content.config.ts —— 填錯 build 會直接失敗。
# ============================================================

title: 文章模板示範：Campaign 研究的完整結構與全部功能
# description = dek，一句話結論：威脅是什麼、誰受影響、該做什麼。
# 這句話會出現在文章頂部、列表、RSS 與搜尋結果。
description: 一句話結論寫在這裡——說明威脅是什麼、誰受影響、防禦者現在該做什麼；這是給沒時間讀全文的人看的。
published: 2026-07-10
updated: 2026-07-13        # 有修訂才填；修訂內容記在文末 Revision history
# authors 填 src/content/authors/ 的檔名 ID（不是顯示名稱）；ID 不存在 build 會失敗
# 多位作者寫成 [id-one, id-two]
authors: [dinlon5566]
reportId: OIS-2099-001     # 格式 OIS-YYYY-NNN，全站唯一，引用與封面都用它

# ---- 分類與評估（依內容類型分流，只填自己該填的）----
# category: campaign | malware | vulnerability | detection | threat-actor | report
category: campaign
# 威脅活動（campaign）用 assessment: elevated | significant | critical
# 漏洞研究（vulnerability）改用 cvss: 9.8（不可同時填 assessment）
# 一般技術研究（detection / report）兩者都不填
assessment: significant
# 歸因信心固定三級：low | moderate | high（不寫「中高」這類混合等級）
attributionConfidence: moderate

# ---- 雙語 ----
lang: zh-TW
translationKey: template-demo-article   # 雙語版本共用同一個 key，用來互相連結 hreflang
translationStatus: original             # original | translated | summary-only
# translatedFrom: zh-TW                 # 只有翻譯版要填來源語言

# ---- 影響範圍（顯示在標題區，讓分析師 5 秒判斷相關性）----
regions: [Taiwan, APAC]
industries: [金融, 製造]
platforms: [Windows]

# ---- 關聯實體（連向情報索引的 profile 頁；五種型別都可用）----
relatedEntities:
  - { type: actor, name: Example Actor }
  - { type: malware, name: Example RAT }
  - { type: technique, name: SEO poisoning }
  - { type: vulnerability, name: CVE-2026-0000 }
  - { type: campaign, name: Example Campaign 2026 }

# ---- MITRE ATT&CK 對照（自動渲染成表格，ID 自動連回 attack.mitre.org）----
mitre:
  - { tactic: Initial access, id: T1566.002, note: SEO poisoning 導向偽裝軟體下載頁 }
  - { tactic: Execution, id: T1204.002, note: 使用者執行偽裝成正常軟體的安裝程式 }
  - { tactic: Persistence, id: T1547.001, note: Run key 開機自啟動 }
  - { tactic: Defense evasion, id: T1562.001, note: BYOVD 停用端點防護服務 }
  - { tactic: Command and control, id: T1071.001, note: HTTPS C2，偽裝為軟體更新流量 }

# ---- Key findings（3–5 點，30 秒可轉述；渲染在文章最上方）----
keyFindings:
  - 每一點寫「觀察到的事實 + 影響」，不寫分析過程。
  - 讓主管級讀者不讀正文也能轉述這個威脅。
  - 涉及數字時給區間或下限，不精確膨脹。
  - 歸因寫進 frontmatter 的 attributionConfidence，正文用 Attribution 段落解釋證據。

# ---- IOC（自動渲染成表格；狀態依 indicator type 分流）----
# 網路基礎設施類（domain/ipv4/url）→ 填 status: active|inactive|sinkholed|expired
# 帳號類（email）→ status: active|disabled|compromised
# 憑證（certificate）→ status: valid|expired|revoked
# hash 類（sha256/sha1/md5）→ 不填 status（填了 build 會失敗），只有 confidence + lastVerified
# 全部都要有 confidence（low|moderate|high）與 lastVerified
iocs:
  - { type: domain, value: "download.example-malicious[.]invalid", firstSeen: "2026-06-14", lastVerified: "2026-07-12", status: active, confidence: high }
  - { type: url, value: "hxxps://download.example-malicious[.]invalid/setup_tw.msi", firstSeen: "2026-06-16", lastVerified: "2026-07-10", status: sinkholed, confidence: high }
  - { type: ipv4, value: "203.0.113[.]66", firstSeen: "2026-06-18", lastVerified: "2026-07-08", status: inactive, confidence: moderate }
  - { type: email, value: "support@example-malicious[.]invalid", firstSeen: "2026-06-20", lastVerified: "2026-07-05", status: disabled, confidence: moderate }
  - { type: certificate, value: "serial 00:11:22:33:44:55（示範假值）", firstSeen: "2026-06-14", lastVerified: "2026-07-12", status: revoked, confidence: high }
  - { type: sha256, value: "0000000000000000000000000000000000000000000000000000000000000000", firstSeen: "2026-06-14", lastVerified: "2026-07-12", confidence: high }

# ---- Observables：觀察到但尚未確認，獨立成區塊、不進正式 IOC bundle ----
observables:
  - { type: ipv4, value: "203.0.113[.]200", firstSeen: "2026-06-20", note: 與活動時間重疊但尚無直接關聯證據 }

tlp: CLEAR      # 固定 CLEAR；只會顯示在文章頁尾 metadata，不放標題區
draft: true     # 審閱完成、確定發布時改 false
---

## Background

Background 段落交代脈絡：活動何時開始被觀察、誰先發現、與哪些已知活動相關。本文是**模板示範**，各段落的內容就是該段落的撰寫指引。

正文排版慣例：中文與英文之間留半形空格；**粗體**用於真正的重點；行內的 IOC、hash、指令一律用等寬字體並 defang，例如 `hxxps://download.example-malicious[.]invalid/setup_tw.msi`、`203.0.113[.]66`。

> 引用區塊用於：受害者訪談、外部報告原文、或需要與本文分析區隔的第三方陳述。來源標在句末。——外部報告《Example Report》, 2026

## Attack overview

用一張圖 + 一段文字讓讀者先看懂整條攻擊鏈，再進技術細節。圖表放在文章資料夾內、用相對路徑引用：

![感染鏈：SEO poisoning 導向偽裝下載頁，安裝程式側載惡意 DLL，最終部署 Example RAT](./infection-chain.svg)

1. 受害者搜尋常用軟體，SEO poisoning 使偽裝下載頁排在前列
2. 安裝程式同時安裝正常軟體與惡意載入器（降低察覺）
3. 載入器解密第二階段 payload 並建立持久化
4. Example RAT 以 HTTPS 連回 C2，偽裝為軟體更新流量

## Technical analysis

技術分析是文章主體，可自由分小節（`###` 小節不進右欄目錄，`##` 大節才進）。

### 載入器

描述載入器行為時，關鍵值用等寬字體：資源區段以 AES-256 加密，金鑰衍生自受害主機磁碟序號，顯示針對性投遞能力。設定檔標記 `vly_cfg_v4` 可作為 YARA 特徵。

### 防護規避

攻擊者利用已簽章的驅動程式（BYOVD）停用端點防護服務。涉及漏洞時在此連結 CVE 並於 frontmatter 的 `relatedEntities` 加上 `vulnerability` 型別。

## Detection opportunities

偵測內容要可直接部署。規則用程式碼區塊，標明檔名與誤報調校建議：

```yaml
# rules/sigma/byovd_service_stop.yml
detection:
  selection:
    EventID: 7045
    ServiceFileName|endswith: '.sys'
  condition: selection and not filter_known_good
# 誤報：驅動程式更新工具會觸發；以簽章廠商白名單過濾
```

```text
rule OIS_Example_RAT_Loader {
  meta:
    author    = "OIS Threat Research"
    reference = "OIS-2026-001"
    date      = "2026-07-10"
  strings:
    $mz  = { 4D 5A }
    $cfg = "vly_cfg_v4"
  condition:
    $mz at 0 and $cfg
}
```

## Mitigation

給非 SOC 讀者的行動清單，依優先序排列：

- 檢查 2026-06-14 之後的驅動程式載入事件（Event ID 7045，`.sys` 結尾）
- 封鎖文末 IOC 表中狀態為 `ACTIVE` 的基礎設施
- 對照 ATT&CK 表逐項確認既有偵測覆蓋

## Attribution and confidence

歸因段落區分「觀察到的事實」與「分析判斷」：

- **事實**：C2 基礎設施與 2025 年某活動共用註冊模式；誘餌全部為繁體中文。
- **判斷**：我們以*中度信心*評估本活動與 Example Actor 相關。信心未達高度的原因：缺乏樣本層級的程式碼重疊證據。

## Timeline

| 日期 | 事件 |
| --- | --- |
| 2026-06-14 | 首次觀察到投遞基礎設施註冊 |
| 2026-06-16 | 偽裝下載頁上線，開始投遞 |
| 2026-06-28 | 通報後下載頁遭 sinkhole |
| 2026-07-10 | 本報告發布（v1.0） |

## References

- [MITRE ATT&CK](https://attack.mitre.org/) — 技術對照依據
- 外部報告引用時標題、作者、日期、連結齊全；沒有公開連結的來源標明「私下分享情資」

## Revision history

| 版本 | 日期 | 修改 |
| --- | --- | --- |
| v1.0 | 2026-07-10 | 初次發布 |
| v1.1 | 2026-07-13 | 新增 email 與 certificate IOC；補充誤報調校建議 |

---

ATT&CK 對照表與 IOC 表格**不用手寫**——由 frontmatter 的 `mitre`、`iocs`、`observables` 欄位自動渲染在本文之後；TLP 與研究編號自動出現在頁尾。
