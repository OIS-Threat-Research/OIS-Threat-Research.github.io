---
title: "從 NemesIIS 到 BadIIS：揭露黑帽 SEO 的自動化攻擊鏈"
description: "NemesIIS（CVE-2026-142748）公告後兩天內，我們觀察到黑帽 SEO 攻擊者把公開的漏洞利用程式整合進既有的攻擊流程。攻擊者在受害 IIS 主機上以 Potato 類技術取得 SYSTEM 權限，再把 BadIIS 模組偽裝成系統 DLL 植入。這個模組除了劫持搜尋引擎流量，也是能以 SYSTEM 身分執行命令的後門。本文還原從漏洞利用到模組運作的完整攻擊鏈，並提供防護與偵測建議。"
published: 2026-12-11
authors: [dinlon5566]
reportId: OIS-2026-010
cover: ./cover.webp

category: campaign
attributionConfidence: moderate

lang: zh-TW
translationKey: nemesiis-to-badiis-black-hat-seo
translationStatus: original

regions: [Global]
industries: [跨產業]
platforms: [Windows, IIS]

relatedEntities:
  - { type: actor, name: NemesIIS-VBS-xmllite }
  - { type: campaign, name: NemesIIS }
  - { type: technique, name: IIS module DLL hijacking }

mitre:
  - { tactic: Initial access, id: T1190, note: "利用 NemesIIS（CVE-2026-142748）在 w3wp.exe 中執行命令" }
  - { tactic: Execution, id: T1059.001, note: "下載並執行 x.ps1、i.ps1" }
  - { tactic: Execution, id: T1059.003, note: "以 cmd /c 包裝利用指令；模組以 SYSTEM 身分常駐 cmd.exe /Q /K" }
  - { tactic: Execution, id: T1047, note: "x.ps1、i.ps1 以 Win32_Process.Create 在背景重新啟動自己" }
  - { tactic: Execution, id: T1053.005, note: "WMI 失敗時建立 XmJob<4碼> 排程" }
  - { tactic: Persistence, id: T1505.004, note: "植入 BadIIS 模組 inetsrv\\xmllite.dll" }
  - { tactic: Persistence, id: T1574.001, note: "利用 DLL 搜尋順序，讓 IIS 載入 inetsrv 中的同名 DLL" }
  - { tactic: Privilege escalation, id: T1134.001, note: "Potato 類提權、冒用 iisipm 管道、竊取 SYSTEM token" }
  - { tactic: Privilege escalation, id: T1134.002, note: "以 CreateProcessWithTokenW 啟動 SYSTEM shell" }
  - { tactic: Defense evasion, id: T1562.001, note: "把 powershell.exe 加入 Defender 排除，關閉即時防護與指令碼掃描" }
  - { tactic: Defense evasion, id: T1562.010, note: "以 powershell -Version 2 執行 i.ps1" }
  - { tactic: Defense evasion, id: T1620, note: "以 Assembly.Load 在記憶體中執行 .NET 提權程式" }
  - { tactic: Defense evasion, id: T1070.006, note: "把模組的 PE 時間戳與檔案時間改成與 iiscore.dll 相同" }
  - { tactic: Defense evasion, id: T1070.004, note: "cl_<6碼>.bat 刪除腳本與暫存檔" }
  - { tactic: Defense evasion, id: T1070.001, note: "第三版以 wevtutil cl 清空三份事件紀錄" }
  - { tactic: Discovery, id: T1518.001, note: "檢查 ccSvcHst、MsMpEng、avp 等防毒程序" }
  - { tactic: Command and control, id: T1105, note: "從投放主機下載 x.ps1、i.ps1" }
  - { tactic: Command and control, id: T1071.001, note: "以 HTTPS POST 向回報端點回報；管理通道走 HTTP" }
  - { tactic: Command and control, id: T1573.001, note: "管理通道本文以 ChaCha20-Poly1305 加密" }
  - { tactic: Command and control, id: T1572, note: "模組指令 0x50 建立 TCP 通道" }

keyFindings:
  - NemesIIS 公告後兩天內，攻擊者已將其整合至既有的自動化提權及 BadIIS 植入流程。
  - 在約 12 小時的樣本蒐集期間，我們取得至少三個不同版本的攻擊腳本，顯示攻擊工具在行動期間持續演進。
  - 本次 BadIIS 樣本除了搜尋引擎流量劫持功能，亦具備加密遠端管理通道、權限提升及高權限命令執行能力。
  - 攻擊工具具有封堵原有入侵入口及清除其他 WebShell 的功能，我們評估其目的可能是維持對受害主機的排他性控制。
  - 目前尚無足夠證據將本次攻擊活動歸屬於既有公開揭露的 BadIIS 集團，因此暫以 NemesIIS-VBS-xmllite 作為獨立活動叢集進行追蹤。

iocs:
  - { type: ipv4, value: "149[.]104[.]83[.]63", firstSeen: "2026-12-10", lastVerified: "2026-12-11", status: active, confidence: high, note: "投放主機" }
  - { type: ipv4, value: "130[.]94[.]109[.]54", firstSeen: "2026-12-10", lastVerified: "2026-12-11", status: active, confidence: high, note: "鏡像投放主機" }
  - { type: domain, value: "gitlabresource[.]com", firstSeen: "2026-12-10", lastVerified: "2026-12-11", status: active, confidence: high, note: "回報端點" }
  - { type: url, value: "hxxp://149[.]104[.]83[.]63/x.ps1", firstSeen: "2026-12-10", lastVerified: "2026-12-11", status: active, confidence: high }
  - { type: url, value: "hxxp://149[.]104[.]83[.]63/i.ps1", firstSeen: "2026-12-10", lastVerified: "2026-12-11", status: active, confidence: high }
  - { type: url, value: "hxxp://130[.]94[.]109[.]54/x.ps1", firstSeen: "2026-12-10", lastVerified: "2026-12-11", status: active, confidence: high }
  - { type: url, value: "hxxp://130[.]94[.]109[.]54/i.ps1", firstSeen: "2026-12-10", lastVerified: "2026-12-11", status: active, confidence: high }
  - { type: url, value: "hxxps://gitlabresource[.]com/iis.js", firstSeen: "2026-12-10", lastVerified: "2026-12-11", status: active, confidence: high }
  - { type: string, value: "xmllite-installer/1.0", firstSeen: "2026-12-10", confidence: high, note: "User-Agent" }
  - { type: sha256, value: "1d40ff787d0c23b70fd2f2c16c1d863b0579a549ef3a02661d1022db64a6155c", firstSeen: "2026-12-10", confidence: high, note: "x.ps1" }
  - { type: sha256, value: "2d21e9a8eb5c3ce00c1e24486c2553aedc05797c79b63dd7be259a5f1aa063ef", firstSeen: "2026-12-10", confidence: high, note: "x.ps1" }
  - { type: sha256, value: "410fc85f881eb864ccb56e5a24f1a019d69253aaad2d339f904cc5d5b3149c26", firstSeen: "2026-12-10", confidence: high, note: "x.ps1" }
  - { type: sha256, value: "dffb8d9dabf39a4c7acde03b7874cd697293aaa0526be7363fe3c68e1e72b764", firstSeen: "2026-12-10", confidence: high, note: "i.ps1" }
  - { type: sha256, value: "51ff965d1bb755ce8f9da03e46202f75ed3875fadee1a6de7118cdf6971bcdc7", firstSeen: "2026-12-10", confidence: high, note: "xmllite.dll" }
  - { type: sha256, value: "23b12f9cd7a3250d26bd329e4e3691028abf51f9061d9e6e9fc2cda1c7f73432", firstSeen: "2026-12-10", confidence: high, note: "xmllite.dll" }
  - { type: sha256, value: "eae2c9fb5158fcf58135f32912c6d53cae8ddf8c7022593463630b21a9f82cfe", firstSeen: "2026-12-10", confidence: high, note: "potato-print.exe" }
  - { type: sha256, value: "ad6d7f9e0724d8706e6ac13fb8fa08117754d34e33b6be4ef033e1617060d808", firstSeen: "2026-12-10", confidence: high, note: "potato-print.exe" }
  - { type: sha256, value: "f8fdc09c8f71936a0787f50a78dc60c5a4f20f48143ebaff94772dd62358654f", firstSeen: "2026-12-10", confidence: high, note: "potato-print-x86.exe" }
  - { type: sha256, value: "b490223b9215fbc9f5f72b67650b7acd641abeaaa68830454a0bc1928ca679db", firstSeen: "2026-12-10", confidence: high, note: "potato-print-x86.exe" }
  - { type: sha256, value: "41896ee19fcf61ba0c0d0b04e27e9bd1742567139f1536b5b460058061bd70b1", firstSeen: "2026-12-10", confidence: high, note: "potato-efs.exe" }
  - { type: sha256, value: "1118d6bcd9762ebdfa7be0d1f95b8b26f381bc39e184769a54adecdeb5fd3513", firstSeen: "2026-12-10", confidence: high, note: "potato-efs.exe" }
  - { type: sha256, value: "77a30e91d45c03cf6e3ce19c98e0a8ceb2eb5577975a11312a2a9a15c38596ef", firstSeen: "2026-12-10", confidence: high, note: "potato-efs-x86.exe" }
  - { type: sha256, value: "0fdf7b06ac2dc8d08268a83600f0bdf605b20e173b1a35a2f98189526ef0319d", firstSeen: "2026-12-10", confidence: high, note: "potato-orcb.exe" }
  - { type: sha256, value: "24163ebec3a7e821100d1fbf2a95975c847d43ec9254691bfc4ffaa77652baa5", firstSeen: "2026-12-10", confidence: high, note: "potato-orcb.exe" }
  - { type: sha256, value: "6437ae016f4c10949e9111609c56390d04cda6adde7080732cf252e52d17f4ca", firstSeen: "2026-12-10", confidence: high, note: "potato-orcb-x86.exe" }
  - { type: sha256, value: "28e71b49413b2f85154be7c66f1e3df37ebef35761a4d4ce9a35cfbefba4b3e0", firstSeen: "2026-12-10", confidence: high, note: "potato-orcb-x86.exe" }
  - { type: sha256, value: "6ccebd79320f20f0d1841c7b2661fc55f16be8dcc85e4d9f906fd3bc71def8dd", firstSeen: "2026-12-10", confidence: high, note: "jp64o.exe" }
  - { type: sha256, value: "725225fe02b687aa341f48fe3314f60e4e32b1e510c58b73da59a4ed54caf856", firstSeen: "2026-12-10", confidence: high, note: "spoolsvc.exe" }
  - { type: sha256, value: "377083d8801ca22df06ad3ff632988c062f3daaa398c85de7306b8d557bea7d1", firstSeen: "2026-12-10", confidence: high, note: "spoolsvc.exe" }
  - { type: sha256, value: "7bec02187477fa1531efc89b73b47fb2346930687815a507d4192efa4f002884", firstSeen: "2026-12-10", confidence: high, note: "svcnet.exe" }
  - { type: sha256, value: "e75e531b390f509ef6c1a63335f424c58fddf6b238d63c57243617bb5ba789bd", firstSeen: "2026-12-10", confidence: high, note: "svcnet.exe" }

tlp: CLEAR
draft: false
---

## 前言

Microsoft 於 2026 年 12 月 8 日發布 CVE-2026-142748 安全公告 [[1]](#ref-1)，資安業界將此漏洞稱為 NemesIIS。該漏洞位於 .NET Framework 的 ASP.NET 元件，CVSS 3.1 評分為 9.8（重大），影響啟用 IIS 及 ASP.NET 的 Windows 伺服器。攻擊者無須經過身分驗證，只要傳送特製的 HTTP 請求，即可在受害伺服器上執行任意程式碼。

自 12 月 9 日下午起，開啟資安威脅應變團隊陸續偵測到該漏洞的攻擊嘗試，目標涵蓋政府機關、製造業及批發業等領域。而 12 月 9 日 GitHub 上出現公開的漏洞利用程式（Exploit）[[7]](#ref-7) 後，開始出現大規模的漏洞利用嘗試。經進一步分析，我們確認至少有三組攻擊行動正利用此漏洞進行大規模自動化攻擊。

其中一組攻擊行動特別值得關注。攻擊者先以自動化紅隊框架進行漏洞利用，確認目標可被成功利用後，再投放惡意程式載入器以部署 BadIIS。BadIIS 是一種惡意 IIS 模組，能操控受害伺服器的 HTTP 流量，將訪客導向非法賭博網站或惡意程式投放站點，藉此利用受害網站既有的搜尋引擎信譽與流量，達成黑帽搜尋引擎最佳化（Black Hat SEO）的目的。

本文將分析該攻擊行動所使用的攻擊載荷與惡意程式，還原從自動化漏洞利用、惡意程式投放到 IIS 流量劫持的完整攻擊鏈，並探討攻擊者如何在漏洞公開後短時間內，將其整合進既有的攻擊體系，成為黑帽 SEO 營利活動的一環。

> 本研究以開啟資安威脅應變團隊於 2026 年 12 月 9 日至 11 日所觀察的 NemesIIS 攻擊活動，以及研究期間取得的惡意程式樣本為基礎，結合攻擊紀錄分析、惡意程式逆向工程、不同版本樣本的差異比較、基礎設施分析及公開威脅情報，還原本次攻擊活動的技術特徵。
>
> 本文所描述的攻擊行為包含實際觀察到的活動，以及透過惡意程式分析所確認的潛在能力。對於尚未觀察到實際執行的功能，將以能力分析或情報評估的方式呈現，而不視為已發生的入侵行為。
>
> 為保護受影響組織，本文不公開可直接識別受害者身分的資訊。

## 攻擊行為分析

下圖為攻擊者利用 NemesIIS 漏洞後植入 BadIIS 的感染流程。

![NemesIIS 至 BadIIS 感染鏈流程圖](./infection-chain.png)

*圖 1：攻擊者利用 NemesIIS 後植入 BadIIS 的感染鏈。*

## 一、初期存取

在本次攻擊行動一開始，攻擊者會使用自動化紅隊框架進行弱點掃描，並且在過程中進行 NemesIIS 漏洞利用。當確認漏洞存在後，透過 w3wp.exe 進行 cmd 與 powershell 命令：

1. 自 `hxxp://149[.]104[.]83[.]63/x.ps1` 下載 x.ps1，存成 C:\Windows\Temp\b.dat。
2. 把 b.dat 改名成 b.ps1。
3. `reg add` 把目前使用者的 PowerShell 執行原則改成 Bypass。
4. `powershell -NoProfile -WindowStyle Hidden -File C:\Windows\Temp\b.ps1 -Detachneng`。

這些命令讓後續的攻擊腳本不受執行原則限制，並以隱藏視窗的方式執行 `b.ps1` 腳本。

在攻擊中，指令都包成 `"cmd" /c (…) > %TEMP%\o 2> %TEMP%\e & echo NEMESIIS-END>>%TEMP%\o` 進行執行。這種包裝是 GitHub 公開 PoC [[7]](#ref-7) 的寫法變種，有可能透過該專案提供的程式碼進行修改後利用。

## 二、x.ps1：提權與工具植入

在這之後 `x.ps1(b.ps1)` 將被執行，腳本自稱 potato-oneclick.ps1，是客製化的 Potato 自動提權整合腳本。整合了偵查、提權與命令執行功能。並且腳本中直接指定 IIS Worker Process，顯示開發者預期的使用情境非常明確。

![x.ps1 開頭的說明註解與參數表](./x-ps1-synopsis.png)

*圖 2：x.ps1 開頭的說明註解與參數表，腳本自稱 potato-oneclick.ps1。*

在註解處可以看到提供四種功能：

1. 偵察：OS 組建版本、spooler/efs/w3svc 狀態、防毒軟體處理序、權限、身分。
2. 規劃：依據此組建版本／服務狀態選擇技術順序。
3. 提權：使用內嵌酬載（產生處理序），或以記憶體中的 .NET 組件搭配工作排程器。
4. 動作：以 SYSTEM 身分執行命令，並將結果寫入目前目錄。

在上個階段攻擊者透過 `-Detachneng` 參數啟動腳本，我想攻擊者是打錯了。若如預期使用參數 `-Detach`，則會透過 WMI 在背景重新啟動自己，並將工作目錄設成腳本所在資料夾，此時父程序會是 WmiPrvSE.exe。若 WMI 失敗則會改成透過 schtasks 建立 `XmJob<1000~9999>` 一次性任務執行。

![x.ps1 處理 -Detach 參數的程式碼](./x-ps1-detach.png)

*圖 3：x.ps1 處理 `-Detach` 參數的程式碼：先以 WMI 在背景重新啟動，失敗時改建立 `XmJob` 排程。*

以本次沒有帶到 `-Detach` 的情況，x.ps1 會直接在 w3wp 下於 `inetsrv` 目錄執行，此時應用程式集區身分會寫不進後續檔案，在幾小時後的版本註解也寫到這個問題並修正。另外，應用程式集區身分通常沒有權限建立 SYSTEM 排程，因此 schtasks 這條退路也多半會失敗。

在這個腳本的設計中，除了 `-Detachneng` 之外，我們還發現數個會影響攻擊流程的 bug。因此我們在針對攻擊者進行取樣時，發現投放者會不斷地針對惡意腳本進行修復與添加功能。

### Stage 1：環境偵察

腳本首先執行權限檢查，若 `SeImpersonatePrivilege` 處於啟用狀態（IIS 服務通常會啟用），則代表可以透過 [Potato 家族工具](https://hacktricks.wiki/en/windows-hardening/windows-local-privilege-escalation/roguepotato-and-printspoofer.html)以進行提權：

```
whoami
whoami /priv
```

值得注意的是，腳本用 `whoami /priv` 判斷 `SeImpersonatePrivilege` 時，同時辨識英文 `Disabled` 與透過 Unicode 字元組合而成的簡體中文 `已禁用`。表示該工具具有簡體中文 Windows 環境的相容性設計，可能是把簡體中文環境的主機也視為攻擊目標，或是開發者自身的環境造成這樣的設計。

隨後透過 .NET API 與 PowerShell Cmdlet 蒐集系統資訊，並檢查以下防毒服務是否存在：

| Hard AV Process | 對應產品           |
| --------------- | ------------------ |
| `ccSvcHst`      | Symantec           |
| `MsMpEng`       | Microsoft Defender |
| `avp`           | Kaspersky          |
| `SavService`    | Sophos             |
| `ekrn`          | ESET               |
| `mcshield`      | McAfee             |

若偵測到以上防毒軟體存在，將會改用記憶體內的 task 模式。（透過排程使執行鏈不容易被直接偵測）

### Stage 2：Potato 提權

腳本內含多種提權模組，透過 base64 存放於腳本中，使用時將解碼後投放至當前目錄的 `svc_<內嵌 Payload 名稱>`，藉此偽裝為系統服務。

| 內嵌 Payload 名稱      | 用途                       |
| ---------------------- | -------------------------- |
| `jp64o.exe`            | JuicyPotato 類型提權       |
| `potato-print.exe`     | Print 類型提權             |
| `potato-efs.exe`       | EFS 類型提權               |
| `potato-orcb.exe`      | ORCB 類型提權（GodPotato） |
| `potato-print-x86.exe` | x86 Print 提權             |
| `potato-efs-x86.exe`   | x86 EFS 提權               |
| `potato-orcb-x86.exe`  | x86 ORCB 提權              |
| `spoolsvc.exe`         | 記憶體內 .NET 提權模組，另含建立帳號、開啟遠端桌面與傾印 lsass 功能 |

而實際執行哪些模組，將依據階段一的 Windows Build、程序架構、服務狀態與防毒軟體偵察結果選擇**多個**提權方式。

| 條件                              | 順序                          |
| --------------------------------- | ----------------------------- |
| 有 Defender 以外的防毒            | task → memspawn → efs → print |
| build ≥ 17763（≥ Server 2019）    | orcb → efs → print            |
| build ≤ 9200（≤ 2008 R2）         | juicy                         |
| 32 位元程序                       | print → orcb                  |
| 其他                              | print → efs → orcb            |

每次提權嘗試後，會透過 `cmd.exe /c whoami` 驗證身分。若取得 `nt authority\system`，即進入後續安裝流程。若所有提權嘗試皆失敗，腳本將記錄錯誤並結束。

### Stage 3：下載第二階段 Payload

本階段向被編入參數表的 `hxxp://149[.]104[.]83[.]63/i.ps1` 進行腳本下載，並且儲存為 `xm_<6碼>.ps1`。

### Stage 4：停用防護並啟動安裝程式

下載 i.ps1 後，x.ps1 將內嵌在腳本中的引導腳本輸出到 `xm_boot_<6碼>.ps1`，並以 SYSTEM 執行。引導腳本依序做了下列動作：

1. 建立 `C:\ProgramData\<6碼>\` 資料夾。
2. 以 `Add-MpPreference` 把該資料夾與 `powershell.exe` 加進 Microsoft Defender 的排除清單。
3. 以 `Set-MpPreference` 關閉即時防護與指令碼掃描。
4. 把 i.ps1 複製成 `C:\ProgramData\<6碼>\<6碼>.ps1`，複製失敗就以 SYSTEM 身分重新下載一次。
5. 以隱藏視窗執行 i.ps1，並帶上 `-Detach` 參數。
6. 等待 10 秒，若 i.ps1 還沒寫出狀態檔 `C:\ProgramData\xmllite\install_status.txt`，就改用 `powershell -Version 2` 再執行一次。推測是由於 PowerShell 2.0 沒有 AMSI，攻擊者把它當成 Defender 關閉失敗時的退路。

啟動 i.ps1 後，x.ps1 每 2 秒檢查一次狀態檔，最多等 180 秒，直到狀態檔出現 `RESULT` 為止，再把安裝紀錄複製回工作目錄。

![x.ps1 內嵌的引導腳本](./x-ps1-bootstrap-script.png)

*圖 4：x.ps1 內嵌的引導腳本，負責設定 Defender 排除、關閉即時防護並啟動 i.ps1。*

### Stage 5：封住入口

在確認成功啟動 i.ps1 後，x.ps1 以 SYSTEM 身分執行一行 appcmd 指令：

```
appcmd.exe set config -section:system.webServer/security/requestFiltering -+"denyUrlSequences.[sequence='..']" /commit:apphost
```

設定生效後，IIS 會拒絕網址中含有 `..` 的請求。NemesIIS 的利用請求路徑含有 `..`，因此其他攻擊者無法再透過同一個漏洞進入這台主機，事件應變人員也可能因為沒有後續異常而認為已修補。

### Stage 6：清除痕跡與回報

最後，x.ps1 以 SYSTEM 身分執行 `cl_<6碼>.bat`，刪除腳本所在資料夾與 `C:\Windows\Temp\` 下的 `*.ps1`、`xm_*.bat`、`xm_*.txt`、`potato_probe_*.txt`，並移除 `C:\ProgramData\<6碼>\` 資料夾。

在本次腳本中清除範圍有遺漏，因此下列檔案會留在主機上：

| 檔案                                                | 內容                              |
| --------------------------------------------------- | --------------------------------- |
| `job_status.txt`                                    | x.ps1 每一步的進度紀錄            |
| `svc_*.exe`、`jp_*.cmd`                             | 提權程式與 JuicyPotato 的指令檔   |
| `install_status_<6碼>.txt`、`install_log_<6碼>.log` | 從 i.ps1 複製回來的安裝狀態與紀錄 |

Defender 與 IIS 的設定變更也不會被還原。

在整個流程中，x.ps1 會在每個關鍵步驟以 HTTPS POST 向 `hxxps://gitlabresource[.]com/iis.js` 回報進度。User-Agent 固定為 `xmllite-installer/1.0`，事件名稱為 `oneclick_stage`，內容包含主機名稱、網域、作業系統與位元數。一次完整執行至少會回報 5 次：

| 回報狀態                                 | 時機               |
| ---------------------------------------- | ------------------ |
| `sys=<技術>`                             | 提權成功           |
| `boot=<技術>`                            | 啟動引導腳本       |
| `stage=<狀態檔最後一行>`                 | 安裝完成或等待逾時 |
| `fix=applied`／`fix=already`             | 封住入口           |
| `install=<狀態>\|fix=<狀態>\|cleanup=ok` | 全部完成           |

回報失敗時腳本會直接忽略，不影響後續流程。因此封鎖 gitlabresource[.]com 並無法視為完成圍堵作業。

### 持續改版

我們在 12 月 10 日多次取樣，觀察到投放主機上的 x.ps1 在一天內至少出現三個版本：

| 版本 | 出現時間（UTC+8） | 差異                                                |
| ---- | ----------------- | --------------------------------------------------- |
| 1    | 12/10 05:14       | 本文主要分析的版本                                  |
| 2    | 12/10 09:04       | 改從第二台投放主機 `130[.]94[.]109[.]54` 下載 i.ps1 |
| 3    | 12/10 17:11       | 修正執行問題，並加入反鑑識功能                      |

第三版的主要變化：

- 註解提到從 IIS 執行時，繼承的工作目錄 `inetsrv` 無法寫入，因此改成逐一測試可寫入的暫存目錄。
- 有 Defender 時改走記憶體內的 memspawn、memefs，並新增 .NET 版的 EfsPotato（`svcnet.exe`）。
- 植入完成後以 SYSTEM 身分執行 `wevtutil cl`，清空 Application、System、Security 三份事件紀錄。
- 內嵌 PE 檔的時間戳改成 2019~2024 年的假日期，.NET 程式的型別名稱與說明文字每次建置都不同。
- 預留內嵌 `install.ps1` 的機制，之後可以不必再從網路下載 i.ps1（該版本尚未啟用）。

![第三版 x.ps1 的可寫入目錄測試函式](./x-ps1-v3-stage-dir.png)

*圖 5：第三版 x.ps1 新增的可寫入目錄測試，註解說明 `inetsrv` 無法寫入的問題。*

這些修正顯示攻擊者會在行動進行中持續依據實際結果調整工具。

## 三、i.ps1：BadIIS 安裝程式

i.ps1 由上階段 x.ps1 的 Stage 4 以 SYSTEM 權限啟動，在感染鏈中做為 BadIIS 模組的安裝程式。

![i.ps1 的 -Check 與 -PreCheck 模式程式碼](./i-ps1-precheck.png)

*圖 6：i.ps1 的 `-Check` 與 `-PreCheck` 模式，安裝前檢查權限、IIS 版本與 w3wp.exe 位元數。*

模組本體以 gzip 壓縮後再以 base64 編碼，內嵌在腳本中，內部版本字串為 `v2026.12.10.4`。x.ps1 執行 i.ps1 時帶有 `-Detach` 參數（這次打對了）。i.ps1 會先透過 WMI 在背景重新啟動自己，再依序執行安裝，並把進度寫入 `C:\ProgramData\xmllite\install_status.txt`：

| 狀態           | 動作                                                         |
| -------------- | ------------------------------------------------------------ |
| `START`        | 確認以系統管理員權限執行                                     |
| `DETACHED`     | 透過 WMI 在背景重新啟動，父程序為 WmiPrvSE.exe               |
| （無）         | 把模組解到 `%TEMP%\xmllite_<timenow>.dll`，並檢查 PE 格式、大小與 SHA-256 |
| `STOPPING_IIS` | 結束 w3wp.exe，停止 W3SVC、WAS、AppHostSvc                   |
| `COPIED`       | 備份既有檔案後，把模組寫成 `C:\Windows\System32\inetsrv\xmllite.dll` |
| `STARTING_IIS` | 重新啟動 IIS 並進行健康檢查                                  |
| `SCANNING`     | 再掃描一次 inetsrv 資料夾                                    |
| `RESULT: OK`   | 安裝完成                                                     |

安裝完成後，i.ps1 向 `hxxps://gitlabresource[.]com/iis.js` 送出 `xmllite_install` 事件。內容包括主機所有的 IP 與 MAC、`appcmd list site` 的結果、站台與應用程式集區的 XML 設定、IIS 模組清單，以及模組的路徑與 SHA-256。站台設定中有每個網站繫結的網域與連接埠，操作者取得這些資訊後，就知道之後要連到哪個網址控制模組。

安裝過程中，i.ps1 也會把模組的 PE 時間戳與檔案時間改成與 `iiscore.dll` 相同。

i.ps1 另外提供 `-Uninstall`、`-PreCheck`、`-Check`、`-Info`、`-ListBackups` 等模式，可以看出它是給操作者在多台主機上反覆使用的維運工具。

## 四、xmllite.dll：BadIIS SEO 模組

### 載入

正常的 Windows 系統中，xmllite.dll 位於 `C:\Windows\System32\`，而 `inetsrv` 資料夾內不會有這個檔案。因 w3wp.exe 位於 `inetsrv`，載入 DLL 時會優先搜尋自己所在的資料夾，攻擊者利用這個搜尋順序，把惡意模組放成 `inetsrv\xmllite.dll` 以進行 DLL Hijacking。

這個 DLL 同時匯出 IIS 原生模組使用的 `RegisterModule`，以及正版 xmllite 的 `CreateXmlReader` 等 6 個函式。xmllite 的函式呼叫會轉給系統原本的 xmllite.dll 處理，所以 IIS 仍能正常運作，不容易因執行失敗而察覺。

### SEO 功能

當感染的伺服器被訪問時，模組會先判斷每個請求的來源，再決定如何回應：

- 搜尋引擎爬蟲：在頁面注入標題、描述、關鍵字與大量連結，並注入 sitemap、robots.txt 與 OpenSearch。受害網站的搜尋排名與信譽因此被拿來推廣操作者的網站。
- 搜尋引擎點擊訪客：轉址到操作者設定的網址（`jumpurl`）。

頁面範本會依語言切換，內建越南文（`vi`）與巴西葡萄牙文（`pt-BR`）。模組也能產生仿造 Cloudflare 驗證畫面的頁面，所需的 CSS 由模組自己以 `/lib/base.css` 提供，這也是 i.ps1 要把網站原本的 `lib\base.css` 移走的原因。

在這段仿 Cloudflare 頁面的 CSS 中，有一段簡體中文註解：

![模組內嵌 CSS 中的簡體中文註解](./cloudflare-css-comment.png)

*圖 7：模組內嵌 CSS 中的簡體中文註解。*

```
偏差④：固定高65px→弹性，验证态长文案不拥挤（样本原文 :1364 为固定高）
Deviation ④: Fixed height of 65px → Flexible, to ensure that long text in the validation state isn’t cramped (Sample original text: 1364 has a fixed height)
```

「样本原文」加上編號的偏差紀錄，表示作者是照著實際的 Cloudflare 頁面仿製並刻意修改。

### 核心載荷

我們針對 xmllite.dll 進行逆向分析，發現它除了 SEO 功能，本身也是一個完整的遠端控制後門。提供攻擊者連入受害網站下達指令的功能，因此網路行為上看不到固定的 C2。

### 設定檔 config.dat

模組依序在三個位置尋找設定檔：

1. `C:\ProgramData\xmllite\config.dat`
2. `C:\Windows\Temp\xmllite\config.dat`
3. 應用程式集區身分的 `%TEMP%\xmllite\config.dat`

設定檔如下：

```
XMC1
1
<序號>
<HMAC-SHA256，64 字元十六進位>
<RC4 密文的 base64>
```

> 金鑰因含有情資內容，因此此處進行遮蔽。

HMAC-SHA256 的金鑰寫死為 `Get_Me_Tg_F*******`，計算內容是 `1|<序號>|` 接上密文；本體以 RC4 加密，金鑰寫死為 `@f*******`。解密後是 JSON 格式的設定，包含轉址網址、外部網域、管理通道路徑與金鑰等欄位。操作者推送新設定時，模組會先寫入 `config.dat.tmp`，再換成 `config.dat`，因此 IIS 重新啟動後設定仍然有效。

由於兩把金鑰硬編碼在 DLL 中，在受害主機上找到 config.dat 後，可以離線解出操作者的完整設定，從中取得新的網路指標。

### 管理通道

每個進入 IIS 的請求都會先經過模組，請求路徑符合操作者指定的 `ws_path` 時，才會進入管理通道。驗證方式如下：

- 請求必須帶有 `X-Token`、`X-Timestamp`、`X-Nonce`、`X-Auth-Version` 四個標頭。
- 第一版驗證：`X-Token` 是以設定中的 `ws_psk` 為金鑰、對請求本文計算的 HMAC-SHA256（64 字元十六進位）。
- 第二版驗證（`X-Auth-Version: 2`）：以設定中的密碼 salt、verifier 與迭代次數驗證，設定檔中不存放明文密碼。
- 通過驗證的請求會被記錄 1 小時，期間內重送相同的請求會被拒絕。
- 驗證失敗回應 `403 Forbidden`，成功則回應 `200` 與 `application/octet-stream`。

請求本文另外會以 ChaCha20-Poly1305 加密，工作階段金鑰由 `ws_psk` 導出。

### 指令集

通訊內容解密後的第一個位元組是指令代碼，分派函數 sub_2C23C2197 會依據指令代碼執行不同功能：

![指令分派函式的反編譯結果](./command-dispatch.png)

*圖 8：指令分派函式依指令代碼分流。*

| 代碼          | 功能                                                     |
| ------------- | -------------------------------------------------------- |
| `0x10`        | 執行命令；取得 SYSTEM token 時改送進 SYSTEM 身分的 Shell |
| `0x11`        | 查詢是否已取得 SYSTEM token                              |
| `0x13`        | 連線測試                                                 |
| `0x21`~`0x24` | 讀檔、寫檔、刪檔、建立資料夾                             |
| `0x31`        | 依 PID 結束程序                                          |
| `0x41`        | 調整清除其他 webshell 的功能                             |
| `0x50`        | 建立 TCP 通道（需走 WebSocket）                          |
| `0x70`~`0x7D` | SEO 統計與名單推送                                       |
| `0xE0`        | 依語言更新頁面內容                                       |

指令代碼依功能分段（`0x1x` 系統、`0x2x` 檔案、`0x3x` 程序、`0x4x` 設定、`0x7x` SEO），看得出是經過規劃的協定。而擁有 `ws_path` 與 `ws_psk` 的攻擊者即可以在受害主機上以 SYSTEM 身分執行任意命令、讀寫檔案並建立 TCP 通道。

### 模組自行提權

模組在 w3wp.exe 中以應用程式集區身分執行，x.ps1 安裝時取得的 SYSTEM 權限不會延續過來。因此模組會自己再提權一次。`Elev_Init` 先確認 token 有沒有 `SeImpersonatePrivilege`，再依序嘗試三種方法：

1. **冒用 WAS 的 IPC 管道：** 從 w3wp.exe 的命令列取出它與 WAS 溝通用的 `iisipm` 具名管道，列舉自身程序的 handle 找到這個管道後呼叫 `ImpersonateNamedPipeClient`，再檢查取得的是否為 SYSTEM。這個方法不需要 Print Spooler、EFS 或 DCOM。
2. **自建具名管道：** 建立具名管道並等待 SYSTEM 服務連線，屬於 Potato 類的做法。
3. **竊取 token：** 啟用 `SeDebugPrivilege`，列舉程序後開啟 SYSTEM 程序取得 token。

取得 SYSTEM token 後，模組會以 `CreateProcessWithTokenW` 啟動 `cmd.exe /Q /K`，標準輸入輸出接到匿名管道上，並透過該管道進行命令執行。

![指令 0x11 的反編譯結果](./cmd-0x11-system-token.png)

*圖 9：指令 `0x11` 回報是否已取得 SYSTEM token。*

## 五、後滲透階段

模組植入後，攻擊者對受害主機的利用可以分成三個層面。我們目前尚未觀察到操作者在植入後實際下達的指令，以下依工具功能評估利用面：

1. **黑帽 SEO 營利：** 操作者透過管理通道推送設定與名單，決定注入的內容與轉址目標。設定加密後存成 config.dat，IIS 重新啟動後仍然有效。
2. **獨占主機：**
   - x.ps1 以 `denyUrlSequences` 封住 NemesIIS 的入口。
   - 模組內建清除其他攻擊者 webshell 的功能，設定檔是 `C:\ProgramData\xmllite\clean.ini`，有 report、quarantine、delete 三種模式。它會掃描 IIS 站台的實體路徑與 `\inetpub\wwwroot`，依 `eval($_post`、`assert(`、`shell_exec`、`wscript.shell`、`frombase64string`、`assembly.load` 等字串為檔案評分，把可疑檔案移到 `C:\ProgramData\xmllite\quarantine\<時間>`，紀錄寫在 `manifest.jsonl`。操作者也可以用指令 `0x41` 遠端調整這些設定。
3. **完整控制：** 取得管理通道金鑰的操作者可以 SYSTEM 身分執行任意命令、讀寫檔案、結束程序並建立 TCP 通道。再加上 spoolsvc.exe 內建的建立帳號、開啟遠端桌面與傾印 lsass 功能，攻擊者有能力把這些主機轉作橫向滲透等用途。

## 威脅歸因

### 基礎設施

針對 `gitlabresource[.]com` 進行查詢，該網域在 NemesIIS 公開的 8 個月前就已註冊，表示這組攻擊者可能早有既定的基礎設施，NemesIIS 只是新加入的入侵管道。其位於 Cloudflare 後方，因此目前無法取得其真實 IP 位址。

另外對其直接訪問，首頁會 302 轉址到官方的 gitlab.com，以 GET 存取 `/iis.js` 只會回傳 404。

| 指標                   | 角色         | 觀察                                                         |
| ---------------------- | ------------ | ------------------------------------------------------------ |
| `149[.]104[.]83[.]63`  | 投放主機     | LightNode 越南；nginx，首頁為預設頁                          |
| `130[.]94[.]109[.]54`  | 鏡像投放主機 | LightNode 巴西；nginx 版本、i.ps1 的雜湊與更新時間都與上一台相同；12 月 10 日也有掃描網際網路的紀錄 |
| `gitlabresource[.]com` | 回報端點     | 2026 年 4 月 20 日註冊，Cloudflare 代管                      |

### 歸因評估

我們將這組攻擊者稱為「NemesIIS-VBS-xmllite 組」。Symantec 在 12 月 10 日更新的報告 [[2]](#ref-2) 中，以〈NemesIIS-VBS〉一節的第一組入侵描述了同一批活動，並稱之為身分不明的攻擊者。Cisco Talos 在同日更新的 NemesIIS 通報 [[3]](#ref-3) 中，也列出下載 x.ps1 的指令與兩台投放主機，並把 x.ps1 標為 Potato 提權工具的安裝腳本；其未標示檔名的雜湊清單中，有兩筆與我們取得的 x.ps1 第二版及 i.ps1 相同。兩份報告著重在入侵指令與 IOC，較少著墨 x.ps1、i.ps1 與 xmllite.dll 的內部運作機制。其中 Symantec 將 i.ps1 描述為安裝 PowerShell Empire 衍生植入程式並停用 Defender 的腳本；依我們對樣本的分析，i.ps1 實際安裝的是偽裝成 xmllite.dll 的 BadIIS 模組。

目前我們以高度信心認定 xmllite 組是以黑帽 SEO 獲利；中度信心認定為使用簡體中文的犯罪集團：

- **目的：** 模組以 SEO 注入與轉址為主要功能，開發路徑是 `/root/seo-docs/`。
- **語言：** x.ps1 判斷「已禁用」與「重复」等簡體中文系統訊息，仿 Cloudflare 頁面的 CSS 中有簡體中文註解。
- **事前準備：** 回報網域在 4 月就已註冊。
- **開發能力：** 漏洞公告後兩天內完成整合，一天內改版數次，並針對實際遇到的問題修正。
- **受害者分布：** 開源樣本來源與檔名有越南、巴西的線索，模組範本也內建越南文與巴西葡萄牙文。

我們將其與已公開的 BadIIS 組織比較：

| 組織                                 | 比較結果                                                     |
| ------------------------------------ | ------------------------------------------------------------ |
| Cisco Talos UAT-8099 [[8]](#ref-8) | 手法相近（建立帳號、遠端桌面、dump lsass、排擠其他攻擊者）。但依我們對 22 個公開樣本的比對，UAT-8099 的 BadIIS 以 MSVC 編譯、只匯出 `RegisterModule`、C2 寫死在程式中；xmllite 組的模組以 MinGW 編譯、偽裝成 xmllite.dll 並轉發正版函式、未寫死 C2，兩者的 imphash 與 vhash 也都不相同 |
| ESET GhostRedirector [[9]](#ref-9) | 同樣使用 .NET 改寫的 EfsPotato，受害者也有越南、巴西。但工具與基礎設施沒有交集 |
| Unit 42 CL-UNK-1037 [[10]](#ref-10)、Elastic REF4033 [[11]](#ref-11) | 沒有公開的 IOC 交集                                          |

綜合以上，我們評估 xmllite 組是尚未被公開命名的黑帽 SEO 集團，唯目前證據不足以把它歸屬到已知組織。

此外，模組中寫死的兩把金鑰 `Get_Me_Tg_F*******`、`@F*******`，字面上像是指向一個 Telegram 帳號。我們查詢後確認該帳號存在，Telegram 也顯示近期上線過，但目前無法確認帳號持有人與這組攻擊者的關係。

![與金鑰字面相符的 Telegram 帳號畫面](./telegram-account.jpg)

*圖 10：與金鑰字面相符的 Telegram 帳號（使用者名稱已遮蔽）。*

### 與其他 NemesIIS 攻擊行動的區別

NemesIIS 公開後，多組攻擊者都使用了同一支公開 PoC，彼此之間的關聯需要小心判斷：

- Symantec 在同一份報告 [[2]](#ref-2) 中另外列出一批使用 `cve.exe`、GodPotato 與 Cobalt Strike 的活動。這批活動與 xmllite 組只靠公開 PoC 的輸出標記相連，工具與基礎設施都不同，我們不把兩者視為同一組。
- Field Effect [[5]](#ref-5) 整理的變體中，有一組帶有 `ARTEX-P5-` 標記。這組標記也出現在其他利用 NemesIIS 的攻擊來源上，與 xmllite 組的工具沒有交集。
- Cisco Talos [[3]](#ref-3) 觀察到攻擊者利用 NemesIIS 後，使用 ARTEX 等 AI 輔助滲透框架部署 AV/EDR 終止工具與 webshell（`179[.]43[.]175[.]22`）；Cynet [[6]](#ref-6) 則記錄到帶有 `ARTEX-FLEET-` 標記的活動投放 webshell 與 FleetAgent 遠端存取木馬。Talos 的通報把這些活動和 xmllite 組的指標列在一起，但兩者的工具與基礎設施沒有交集。

## 防護與偵測

### 防護建議

1. **安裝修補並重新開機：** 我們觀察到已套用更新、但尚未重新開機的主機再度遭到入侵。修補後務必重新開機。
2. **以 KB 確認修補狀態：** 攻擊者設定的 `denyUrlSequences ".."` 會讓弱點掃描把主機判定為已修補，請以已安裝的 KB 確認。
3. **開啟 Defender 竄改防護：** 並對 `MpPreference` 的排除清單與即時防護變更發出告警。
4. **移除 Windows PowerShell 2.0：** 避免攻擊者以 `powershell -Version 2` 繞過 AMSI 與指令碼區塊紀錄。
5. **紀錄即時轉送：** 把 Windows 事件紀錄即時轉送到 SIEM 或 XDR 平台，避免被本機清除。
6. **監控 inetsrv 資料夾：** 針對 `C:\Windows\System32\inetsrv\` 做檔案完整性監控，該資料夾正常情況下不會出現新的 DLL。

### 偵測建議

下表針對本次攻擊，依抗變體能力由高到低排列：

| 優先 | 偵測點                                                       | 什麼情況下會失效                                             |
| ---- | ------------------------------------------------------------ | ------------------------------------------------------------ |
| 1    | `C:\Windows\System32\inetsrv\` 出現非微軟簽章的 DLL；同時匯出 `RegisterModule` 與 `CreateXmlReader` 的 DLL | 改冒充其他 DLL 名稱時，第二項失效                            |
| 2    | w3wp.exe 衍生 cmd.exe 或 powershell.exe；SYSTEM 身分的 PowerShell 執行 `Add-MpPreference -ExclusionProcess powershell.exe`、`Set-MpPreference -DisableRealtimeMonitoring`；`powershell -Version 2`；SYSTEM 身分執行 `appcmd … denyUrlSequences` | 換成其他提權或植入程式時，子程序名稱與參數會改變             |
| 3    | WmiPrvSE.exe 衍生 powershell.exe，命令列含 `-Worker -JobFile`；連續執行 `wevtutil cl`，接著出現 Security 1102、System 104 事件 | 參數名稱改變即失效                                           |
| 4    | 模組運作中的痕跡：SYSTEM 身分常駐的 `cmd.exe /Q /K`；`C:\ProgramData\xmllite\config.dat.tmp` 被換成 `config.dat`；IIS 紀錄中同一個少見路徑反覆出現、回應 200 或 403；WAF 有記錄標頭時，64 字元十六進位的 `X-Token` 與 `X-Auth-Version`、`X-Nonce`、`X-Timestamp` 同時出現 | Shell 參數、檔名與標頭名稱寫死在程式中，重新編譯改版後才會失效 |
| 5    | IIS 紀錄：cs-uri-stem 含 `Shared+Sub+New`、`#If+P=0` 或 `WinSxS/amd64_netfx4-aspnet_webadmin`；cs(User-Agent) 剛好是 `Mozilla/5.0+(Windows+NT+10.0;+Win64;+x64)`，cs-uri-query 是 `x` | 攻擊者更換 User-Agent 或載荷寫法即失效                       |
| 6    | 網路：`gitlabresource[.]com`（以 DNS、SNI、URL 封鎖）；User-Agent `xmllite-installer/1.0`；兩台投放主機的 IP | 更換網域或改用內嵌安裝腳本即失效                             |
| 7    | 檔案雜湊                                                     | 每次建置都會改變                                             |

另外，每個成功的利用請求都會讓 w3wp.exe 啟動 vbc.exe 編譯頁面，並在 `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files\` 下留下 `App_Web_*.dll`。這些 DLL 中保留了攻擊者的利用程式碼，可作為入侵證據。

## 結論

本次攻擊行動中，NemesIIS 並非攻擊者開發整套攻擊工具的起點，而是其既有黑帽 SEO 營利體系中新加入的入侵管道。從早於漏洞公開八個月前便已註冊的回報網域，以及具備完整安裝、維運與遠端管理功能的惡意模組來看，我們評估攻擊者在此次漏洞公開前，便已具備相當程度的工具與基礎設施準備，並能在短時間內將新公開的漏洞整合至既有攻擊流程。

在研究過程中，我們也觀察到攻擊者並非單純地大量投放固定的惡意程式，而是在攻擊行動進行的同時，持續修正程式錯誤、改善環境相容性並加入反鑑識功能。值得注意的是，攻擊者甚至會在植入惡意程式後主動封堵原先利用的漏洞，並透過惡意模組清除其他可能存在的 WebShell。這些行為顯示，對於此類以長期營利為目的的攻擊者而言，取得主機控制權只是第一步，如何維持對受害主機的排他性控制，可能才是其後續營運的關鍵。

此外，雖然本次攻擊的主要目的被評估為黑帽 SEO，但植入的 BadIIS 模組已具備權限提升、遠端命令執行、檔案操作及網路通道建立等能力。受害主機除了被用於搜尋引擎流量劫持，也可能成為後續憑證竊取、橫向移動或其他攻擊行動的跳板。因此，不應僅因攻擊者目前的營利目的而低估事件的嚴重程度。

對防禦者而言，本次事件也揭示了一個值得注意的問題：漏洞已無法被利用、網站仍正常營運，甚至未再出現異常的對外連線，都不代表主機未遭入侵。企業除了應縮短漏洞公告至修補完成的時間，也應針對修補前可能發生的入侵行為進行回溯調查，確認攻擊者是否已建立持久化存取管道。

開啟資安威脅應變團隊將持續追蹤 NemesIIS-VBS-xmllite 組的工具演進、基礎設施及後續攻擊行動。

## 參考資料

1. <span id="ref-1"></span>Microsoft Security Response Center，〈[CVE-2026-142748](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748)〉，2026-12-08。
2. <span id="ref-2"></span>Symantec Threat Hunter Team，〈[NemesIIS and IIS2Bleed: Critical Microsoft IIS Flaws Put Web Servers at Risk](https://www.security.com/threat-intelligence/nemesiis-iis2bleed-iis-vulnerabilities)〉，2026-12-10 更新。
3. <span id="ref-3"></span>Cisco Talos，〈[CVE-2026-142748 (NemesIIS) and CVE-2026-145705 (IIS2Bleed)](https://blog.talosintelligence.com/cve-2026-142748-nemesiis-exploitation/)〉，2026-12-09 發布，2026-12-10 更新。
4. <span id="ref-4"></span>Rapid7，〈[NemesIIS (CVE-2026-142748): Critical Unauthenticated Remote Code Execution In Microsoft .NET Framework](https://www.rapid7.com/blog/post/etr-nemesiis-cve-2026-142748-critical-unauthenticated-remote-code-execution-in-microsoft-net-framework/)〉，2026-12-09。
5. <span id="ref-5"></span>Field Effect，〈[Mass exploitation of NemesIIS (CVE-2026-142748) against IIS servers](https://fieldeffect.com/blog/mass-exploitation-nemesiis-cve-2026-142748)〉，2026-12-09 發布，2026-12-10 更新。
6. <span id="ref-6"></span>Cynet，〈[Beyond Recon: What Cynet Telemetry Reveals About NemesIIS (CVE-2026-142748) Ransomware Staging, ARTEX-FLEET, and Active Post-Exploitation](https://www.cynet.com/blog/beyond-recon-what-cynet-telemetry-reveals-about-nemesiis-cve-2026-142748-ransomware-staging-artex-fleet-and-active-post-exploitation/)〉，2026-12-10。
7. <span id="ref-7"></span>AabyssZG，〈[NemesIIS-CVE-2026-142748](https://github.com/AabyssZG/NemesIIS-CVE-2026-142748)〉（GitHub 公開 PoC），2026-12-09。
8. <span id="ref-8"></span>Cisco Talos，〈[UAT-8099: Chinese-speaking cybercrime group targets high-value IIS for SEO fraud](https://blog.talosintelligence.com/uat-8099-chinese-speaking-cybercrime-group-seo-fraud/)〉，2025-10-02。
9. <span id="ref-9"></span>ESET，〈[GhostRedirector poisons Windows servers: Backdoors with a side of Potatoes](https://www.eset.com/blog/en/research/ghostredirector-poisons-windows-servers-backdoors-side-potatoes)〉，2025-09-04。
10. <span id="ref-10"></span>Unit 42，〈[Operation Rewrite: Chinese-Speaking Threat Actors Deploy BadIIS in a Wide Scale SEO Poisoning Campaign](https://unit42.paloaltonetworks.com/operation-rewrite-seo-poisoning-campaign/)〉，2025-09-22。
11. <span id="ref-11"></span>Elastic Security Labs，〈[BADIIS to the Bone: New Insights to a Global SEO Poisoning Campaign](https://www.elastic.co/security-labs/threat-command/badiis-to-the-bone-new-insights-to-global-seo-poisoning-campaign)〉，2026-02-11。
