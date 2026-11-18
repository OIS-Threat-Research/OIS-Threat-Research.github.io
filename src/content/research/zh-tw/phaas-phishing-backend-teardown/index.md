---
title: "魚餌的另一端：拆解釣魚部署後台"
description: "我們取得一套釣魚後台的內部畫面、操作紀錄與頁面原始碼。它把 171 個現成模板、網域發布、訪客篩選和人工操作放進同一介面。在針對台灣為攻擊對象的調查中，我們又找到 15 個可疑網域，其中 7 個被公開掃描記錄到遠通電收模板的頁面。本文將拆解這套平台提供的各式部署功能，並評估後台支援的功能與已在公開網域觀察到的行為。"
published: 2026-11-17
authors: [dinlon5566]
reportId: OIS-2026-009
cover: ./cover.webp

category: campaign

lang: zh-TW
translationKey: phaas-phishing-backend-teardown
translationStatus: original

regions: [Taiwan]
industries: [交通, 政府服務, 金融]
platforms: [Web]

relatedEntities:
  - { type: technique, name: Phishing-as-a-Service }
  - { type: technique, name: Smishing }
  - { type: campaign, name: 仿冒遠通電收／電子發票釣魚 }

mitre:
  - { tactic: Resource development, id: T1583.001, note: "分六批註冊仿冒網域，同批共用一段字串" }
  - { tactic: Resource development, id: T1608.005, note: "從模板市集選用仿冒頁，綁定網域後發布" }
  - { tactic: Credential access, id: T1056.003, note: "仿冒表單蒐集登入與卡片欄位；電子發票掃描保存了輸入同步的欄位設定與程式路徑" }
  - { tactic: Credential access, id: T1111, note: "後台與模板支援推送簡訊驗證碼或卡片 PIN 頁" }
  - { tactic: Command and control, id: T1665, note: "依訪客條件出示假部落格；網域置於 Cloudflare 後方" }

keyFindings:
  - 低部署成本：一鍵式的部署服務，且模板市集有 171 個仿冒頁，涵蓋帳號登入、包裹、罰單與道路收費。後台可自訂頁面、綁定網域並發布，也提供訪客與資料管理功能。
  - 受害者流程可由人接手：部分釣魚模板在付款後進入等待狀態。後台操作者可推送簡訊驗證碼或卡片 PIN 頁、要求換卡或重填，或導向付款完成頁面。
  - 已將攻擊朝向台灣使用者：我們以後端回應特徵與模板標題找到 15 個可疑網域；其中 7 個被公開掃描記錄到遠通電收模板的頁面，另一個電子發票網域有獨立的公開掃描紀錄。
  - 平台具備訪客篩選與偽裝功能：後台可依來源、地區、裝置及掃描器特徵決定訪客看到的內容。公開掃描服務曾在同一可疑網域先後拍到仿冒頁與假部落格。

# 截至 2026-11-17，15 個網域經 DNS 查詢都已解析不到 → status: inactive, lastVerified: 2026-11-17
iocs:
  - { type: domain, value: "einvoice-natgov[.]bond", lastVerified: "2026-11-17", status: inactive, confidence: moderate, note: "電子發票；註冊日 2026-09-16（UTC）" }
  - { type: domain, value: "a-yaiuescfetc-tw[.]com", lastVerified: "2026-11-17", status: inactive, confidence: moderate, note: "遠通電收；註冊日 2026-10-05（UTC）" }
  - { type: domain, value: "e-xdgjwacsfetc-tw[.]com", lastVerified: "2026-11-17", status: inactive, confidence: moderate, note: "遠通電收；註冊日 2026-10-16（UTC）" }
  - { type: domain, value: "w-vghjwacsfetc-tw[.]com", lastVerified: "2026-11-17", status: inactive, confidence: moderate, note: "遠通電收；註冊日 2026-10-16（UTC）" }
  - { type: domain, value: "f-mlsewacsfetc-tw[.]com", lastVerified: "2026-11-17", status: inactive, confidence: moderate, note: "遠通電收；註冊日 2026-10-16（UTC）" }
  - { type: domain, value: "k-maklcofetcnas-tw[.]com", lastVerified: "2026-11-17", status: inactive, confidence: moderate, note: "遠通電收；註冊日 2026-10-17（UTC）" }
  - { type: domain, value: "n-maklcofetcnas-tw[.]com", lastVerified: "2026-11-17", status: inactive, confidence: moderate, note: "遠通電收；註冊日 2026-10-17（UTC）" }
  - { type: domain, value: "o-maklcofetcnas-tw[.]com", lastVerified: "2026-11-17", status: inactive, confidence: moderate, note: "遠通電收；註冊日 2026-10-17（UTC）" }
  - { type: domain, value: "u-wevaocwsfetc-tw[.]com", lastVerified: "2026-11-17", status: inactive, confidence: moderate, note: "遠通電收；註冊日 2026-10-22（UTC）" }
  - { type: domain, value: "w-bvfsocwsfetc-tw[.]com", lastVerified: "2026-11-17", status: inactive, confidence: moderate, note: "遠通電收；註冊日 2026-10-22（UTC）" }
  - { type: domain, value: "b-wtxziushzie-tw[.]com", lastVerified: "2026-11-17", status: inactive, confidence: moderate, note: "主題不明；註冊日 2026-10-22（UTC）" }
  - { type: domain, value: "f-bjakjeefetc-tw[.]com", lastVerified: "2026-11-17", status: inactive, confidence: moderate, note: "遠通電收；註冊日 2026-10-28（UTC）" }
  - { type: domain, value: "f-jaocaeefetc-tw[.]com", lastVerified: "2026-11-17", status: inactive, confidence: moderate, note: "遠通電收；註冊日 2026-10-28（UTC）" }
  - { type: domain, value: "s-fetc-baaislz-tw[.]com", lastVerified: "2026-11-17", status: inactive, confidence: moderate, note: "遠通電收；註冊日 2026-11-06（UTC）" }
  - { type: domain, value: "t-fetc-nmaislz-tw[.]com", lastVerified: "2026-11-17", status: inactive, confidence: moderate, note: "遠通電收；註冊日 2026-11-06（UTC）" }

tlp: CLEAR
draft: false
---

某天，你收到一封簡訊，寫道：

> 您的電子發票號碼 FK-6XXXXXX2 於本次開獎中幸運對中「伍獎」，獎金新臺幣 1,000 元。
>
> 為確保獎金順利入帳，請於 115 年 05 月 23 日前完成領獎程序。
>
> 請點擊下方連結進行獎金領取確認：統一發票服務平台。

抱著中獎的喜悅點開連結，映入眼簾的是一個看似官方電子發票平台的網站。依照頁面指示輸入帳號、密碼，以及領獎所需的信用卡資訊後，正準備按下「送出」時，你突然警覺：「這不就是詐騙網站嗎？」

於是趕緊清空所有欄位、關閉網頁，暗自慶幸在最後一刻識破了騙局。

**殊不知，早在按下「送出」之前，網站背後的攻擊者就可能已經取得輸入的敏感資訊。**

![公開掃描拍到的仿冒電子發票登入頁](./fig_einvoice_live.png)

*圖 1：urlscan.io 公開掃描拍到的仿冒電子發票登入頁。*

---

## 攻擊者的部署流程

簡訊、電子郵件與社群貼文讓詐騙連結無所不在，當一則通行費欠繳或發票中獎通知把人帶到仿冒頁，訪客看到的是熟悉的品牌、查詢欄位和驗證提示；而背後的操作者看到的是能切換模板、查看訪客並決定下一個畫面的後台。

[刑事警察局 2026 年 10 月公告](https://www.cib.npa.gov.tw/ch/app/news/view?id=1887&module=news&serno=30d9751e-7140-4c8f-acb5-af3e313b8c54)指出，該年 1 月 1 日至 9 月 27 日，假冒繳費、ETC 或停車費等相關詐騙共 401 件，財損逾新臺幣 1,764 萬元。媒體報導的個案中，有人依簡訊連結繳通行費後遭盜刷 2,000 美元，也有人收到 1,000 元的發票中獎通知後遭盜刷 78 萬餘元（參考資料 [7](https://news.ltn.com.tw/news/society/breakingnews/3950185)、[8](https://www.nownews.com/news/6860006)）。

我們將分析的資料分成兩組：一組是研究團隊取得的後台畫面、操作紀錄與模板頁面原始碼；另一組是公開網路測繪、網域資料，以及 urlscan.io 保存的詐騙頁面快照與回應內容。

### 一個介面管理整場詐騙

開啟資安威脅研究團隊取得的這套網路釣魚即服務（Phishing as a Service，PhaaS）後台，以網頁介面管理整個流程。左側選單包含「控制中心」、「工作設定」、「資料中心」、「訪問紀錄」與「模板管理」；控制中心列出訪客狀態，操作者可以查看資料並推送下一個畫面。資料中心則把訪客、提交、卡片與驗證步驟整理成統計漏斗，並提供資料匯出。

![後台資料中心的統計頁](./panel_10_data_center_stats_zh_pub.png)

*圖 2：後台資料中心的統計頁，介面預設為簡體中文。*

後台還有爬蟲防護、卡號前綴（BIN）黑名單、多位操作者的訪客分流、Telegram 資料備份，以及銜接 Shopify、WooCommerce 結帳流程的外掛。模板設計器另支援證件拍照與活體檢測元件。這些模組將仿冒頁發布、訪客篩選、人工操作與資料保存接在同一工作台上。

![這套後台支援的詐騙流程](./fig_stages.svg)

*圖 3：這套後台支援的詐騙流程。*

### 從模板到網域

在這套服務中，攻擊者並不需要親自設計釣魚頁面。其模板市集功能共有 171 個可下載項目，146 個標示了目標國家或地區，分布於 26 個國家或地區；日本有 41 個，數量最多。其中較常見的題材是登入頁、點數兌換、包裹通知、罰單與道路收費。

| 模板類別 | 數量 |
| -------- | ---: |
| 帳號登入 |   40 |
| 點數兌換 |   28 |
| 包裹通知 |   24 |
| 罰單     |   20 |
| 道路收費 |   14 |

操作者從模板管理頁選擇主題後，可自訂、設定、編輯、複製和發布，並為模板加入網域。後台也有頁面設計器，供操作者修改文字與欄位。圖 4 的模板卡片將這些操作放在一起，顯示平台如何把頁面製作與部署變成介面上的一鍵式工作流程。

![後台模板管理畫面](./fig_backend_templates_pub.png)

*圖 4：後台模板管理頁的一張模板卡片，可見自訂、設定、編輯、發布、複製與加入網域等功能。*

此外，市集的 171 個模板裡，有 4 個以台灣為對象：

- 「台湾 FETC 遠通電妆」：仿遠通電收首頁，彈出「車號查詢／會員登入」視窗，要求車號與車主的身分證字號或統一編號。
- 「台湾 发票」：圖示是財政部的標誌，市集沒有附上畫面。
- 「台湾苹果 Apple ID & Card」：繁體中文的 Apple 帳戶登入頁與簡訊雙重認證頁。手機版頁尾寫的是台灣的客服電話，桌面版頁尾寫的是香港。
- 「Shopify 繁体 单页版」：接在 Shopify 商店上的假結帳頁，結帳後跳出假的信用卡驗證與 PayPal 驗證碼視窗。

![模板市集裡的台灣模板](./fig07_tw_templates.png)

*圖 5：模板市集裡以台灣為對象的模板縮圖。*

後台設定還能決定誰看得到釣魚頁：依地區與裝置篩選訪客，辨識代理、Tor、機房位址或自動化掃描器，要求人機驗證，並限制請求頻率。此外選項「僅入口訪問」讓帶有特定參數的連結進入仿冒頁，直接開啟網域的訪客則可能看到偽裝內容。這些功能使同一個網域對不同訪客呈現不同畫面，也使自動化掃描難以直接取得用於攻擊之頁面。

## 受害者走到付款頁

為了觀察信用卡情境中的完整互動，我們依一個仿冒摩洛哥交通罰款的模板原始碼，離線重現訪客畫面。流程先要求車牌與手機，接著以限時折扣的假罰單引向付款欄位；填寫持卡人、卡號、效期與安全碼並按下付款後，頁面進入等待狀態。

![仿冒交通罰款模板的訪客畫面](./fig_victim_screens.png)

*圖 6：依模板原始碼離線重現的訪客畫面。完成頁還留著另一個水費公司模板的內容。*

等待畫面為後台操作者留下介入時間。從後台選項與頁面原始碼可見，操作者能推送簡訊驗證碼或卡片 PIN 頁、顯示卡號錯誤要求換卡、要求重新輸入驗證碼，或顯示付款完成頁。訪客看到的錯誤與下一步，可由操作者逐次決定。

後台的「資料中心」可保存和匯出收到的資料。依登入與操作紀錄，圖 7 的五筆是操作者測試流程時留下的資料。

![後台資料中心](./fig_data_center.png)

*圖 7：後台資料中心的資料清單。卡片資訊、來源位址與模板名稱已遮蔽。*

這套後台也保留操作與登入日誌：操作日誌把建立、更新、刪除和匯出等行為分類，登入日誌記錄管理員的登入事件與裝置。

![後台操作日誌](./fig_backend_operation_logs_pub.png)

*圖 8：後台操作日誌，依建立、更新、刪除與匯出等動作分類。次數與帳號已遮蔽。*

### 釣魚頁面程式碼分析

信用卡模板的頁面原始碼把卡號等欄位標為同步，付款按鈕則標為等待後台指令。我們另從 urlscan.io 保存的公開掃描，取得仿冒電子發票頁的回應內容；其頁面配置中，手機號碼、驗證碼（密碼）、自然人憑證 PIN 與身分證字號四個可輸入欄位也有同步標記。以下只保留分析所需的屬性：

```html
<!-- 信用卡模板 -->
<input id="cardNum" data-xx-model="CardNumber" data-xx-sync="true">
<button data-xx-button-type="await_instruct"></button>

<!-- 電子發票頁的公開掃描配置 -->
<input name="mobile_phone" data-xx-sync="true">
<input type="password" name="password" data-xx-sync="true">
<input type="password" name="pin_code" data-xx-sync="true">
<input type="password" name="pid" data-xx-sync="true">
```

電子發票頁的初始 HTML 載入程式會監聽輸入事件。其對標記同步的欄位，部分值立即處理，其餘在停止輸入約 300 毫秒後處理。欄位同步經由 `customer_sync` 的 WebSocket 路徑，與按下登入後的 `/api/customer/submit` 分開。延遲讓送到後台的是輸入告一段落後的整段欄位內容；同步發生在按下登入之前，之後清空欄位或關閉頁面，都收不回已送出的部分。按下登入時，完整的表單再經另一條路徑送出一次。下列程式是把混淆變數整理後的等價邏輯：

```javascript
if (element.dataset.xxSync === "true") {
  const value = getElementValue(element);
  debounce(field, () => syncField(field, value), 300);
}

ws.send("customer_sync", payload);
api.post("/api/customer/submit", { data: model.getData() });
```

## 沿著模板線索追查台灣網域

我們先以後端回應特徵比對公開網路測繪資料，找到 10 個名稱指向台灣的網域；再用遠通電收模板的頁面標題搜尋公開掃描，找到另外 5 個。合計 15 個可疑網域中，13 個名稱含遠通電收英文縮寫，1 個以電子發票為主題，另 1 個僅憑名稱無法判定主題。其中 7 個網域的公開掃描標題與遠通電收模板相同；我們檢視了 4 個網域的掃描畫面，都與模板縮圖相符。同一套模板可供不同買家使用，這 15 個網域背後有幾組操作者，目前未知。

![遠通模板與公開掃描畫面的比對](./fig_fetc_compare.png)

*圖 9：遠通電收模板縮圖與公開掃描畫面的比對。同一網域後來的掃描換成了假部落格。來源：urlscan.io。*

除了電子發票網域，其餘 14 個都以 `-tw[.]com` 結尾，於 2026 年 10 月至 11 月初分六批註冊。同批網域共用一段字串，只變更開頭字母及少量字元。

![14 個網域的命名規則](./fig_domain_naming.svg)

*圖 10：14 個 `-tw[.]com` 網域的批次命名特徵。*

以相同後端回應特徵比對公開網路測繪資料，我們辨識至少 214 台主機；現行特徵最早見於 2026 年 6 月，舊版特徵可回溯至同年 2 月。這些主機呈現平台跨多處環境持續部署的規模，台灣網域則是其中一組可追查的使用案例。簡體中文介面、啟用碼與續期機制、模板市集與多操作者管理，顯示這是一套面向中文語系操作者的商業化釣魚即服務（PhaaS）工具。

## 防守方可以採取的措施

- **使用者**：收到通行費、發票中獎或帳戶驗證通知時，從自己保存的官方入口查詢。若可疑頁面要求輸入密碼、憑證 PIN、身分證字號、卡號或一次性驗證碼，即使尚未按下登入，也應將已輸入的部分視為可能外流；透過官方管道變更相關憑證，並聯絡發卡銀行或 [165 反詐騙管道](https://165.npa.gov.tw/)諮詢。
- **被仿冒的品牌與資安團隊**：監看新註冊的相似網域、模板標題與公開掃描畫面；比對歷史回應，並納入動態載入與訪客篩選的情況。
- **支付與身分驗證服務**：將短時間內的多次驗證、裝置或地點異常、卡片或帳號反覆更換，納入自身交易資料的風險分析。

## 結論

這是一套持續運作、經歷多次更新的商業化釣魚即服務（PhaaS）平台：舊版後端特徵可回溯至 2026 年 2 月，現行特徵最早見於同年 6 月。啟用碼與續期機制、171 個現成模板，以及整合式管理介面，將仿冒頁製作、網域發布、訪客篩選和資料蒐集包裝成可重複使用的服務。即使缺乏網站開發能力，操作者也能快速部署釣魚頁，把心力轉向散布誘餌與即時操控受害者流程。

這次調查在台灣網域看到仿冒頁與假部落格的切換；後台與頁面原始碼揭露動態載入、輸入時同步，以及等待操作者指令的設計。我們認為，這套平台的威脅在於把釣魚頁變成可持續調整的互動流程，使資料可在輸入時流向後台，操作者可視情況推進驗證步驟，訪客看到的內容也可能隨篩選條件改變。

面對簡訊中的欠費、發票中獎或帳戶驗證連結，讀者應透過官方 App 或自行輸入網址查詢。若已在可疑頁面輸入敏感資料，應依資料類型變更憑證、聯絡發卡銀行，並向 165 諮詢。

開啟資安威脅研究團隊將持續追蹤針對亞太地區的新興攻擊行為，整理可供防守方使用的基礎設施線索與技術指標。

## 參考資料

1. urlscan.io：仿冒電子發票登入頁與仿冒遠通電收頁的公開掃描。

2. [內政部警政署刑事警察局](https://www.cib.npa.gov.tw/ch/app/news/view?id=1887&module=news&serno=30d9751e-7140-4c8f-acb5-af3e313b8c54)，2026-10-02。

3. [內政部警政署 165 打詐儀錶板](https://165dashboard.tw/)。

4. [165 全民防騙網](https://165.npa.gov.tw/)。

5. [MITRE ATT&CK：Input Capture — Web Portal Capture](https://attack.mitre.org/techniques/T1056/003/)。

6. [MITRE ATT&CK：Multi-Factor Authentication Interception](https://attack.mitre.org/techniques/T1111/)。

7. 自由時報，〈「ETC通行費」也有假！ 依簡訊連結線上繳費遭盜刷2千美元〉，2022-06-05。https://news.ltn.com.tw/news/society/breakingnews/3950185

8. NOWnews 今日新聞，〈5、6月統一發票開獎！他收「1000元中獎通知」下場慘賠：78萬飛了〉，2026-07-25。https://www.nownews.com/news/6860006
