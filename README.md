# OIS Threat Research

開啟資安（Open Information Security Inc.）威脅研究團隊的公開研究網站。
正式站：<https://ois-threat-research.github.io/>

## 技術架構

- [Astro 5](https://astro.build/) 靜態網站，GitHub Actions 自動部署到 GitHub Pages
- 內容為 Markdown + 結構化 frontmatter（content collections 於建置時驗證 schema，欄位缺漏或違反治理規則會使 build 失敗）
- 雙語：`/zh-tw/`（主要）與 `/en/`，slug 一律英文且雙語共用
- Design tokens（色彩、字體、版面）集中在 [src/styles/tokens.css](src/styles/tokens.css)

## 開發

```bash
npm install
npm run dev      # http://localhost:4321
npm run build    # 產出 dist/；postbuild 會建立 Pagefind 搜尋索引
```

草稿（`draft: true`）**不會出現在任何列表、首頁與 RSS**。dev 模式下可用直接網址預覽
（例如 `http://localhost:4321/zh-tw/research/<slug>/`，頁面會掛 DRAFT 標示）；
正式 build 完全不產生草稿頁面。

## 發布一篇研究

0. 首次投稿的作者：先建立 `src/content/authors/<你的-id>.json`（欄位見
   [dinlon5566.json](src/content/authors/dinlon5566.json)）——文章的 `authors` 欄位填這個 ID，
   ID 不存在 build 會失敗；作者頁會自動出現在 `/zh-tw/authors/`
1. 建立 `src/content/research/zh-tw/<slug>/index.md`（slug 用英文）
2. 填 frontmatter——必填欄位與治理規則見 [src/content.config.ts](src/content.config.ts)。
   **範本**（用到所有欄位與排版功能，含逐欄說明）：
   [中文全文版](src/content/research/zh-tw/template-demo-article/index.md) ·
   [英文 summary-only 版](src/content/research/en/template-demo-article/index.md)（示範雙語連動）
3. `draft: true` 撰寫與審閱；改為 `false` 後 merge 進 `main` 即發布
4. 修訂時更新 `updated` 欄位；git 歷史即修訂紀錄

> **公開 repo 注意**：`draft: true` 只是讓文章不出現在網站，**原始檔在 GitHub 上仍然公開可讀**。
> 未發布的真實研究（未公開 IOC、進行中案件、任何受害者相關資訊）一律不得推上本 repo——
> 草稿請在私有環境撰寫與審閱，確定發布時再加入本 repo。

內容治理規則（由 schema 於建置時強制執行）：

- 評估標示分流：Campaign 用 `assessment`、漏洞用 `cvss`、歸因用 `attributionConfidence`（僅 low/moderate/high 三級）；一般技術研究全部留空
- hash 類 IOC 不掛 `status`（schema 會擋）；未確認項目放 `observables`，不進正式 IOC bundle
- TLP 固定 CLEAR，只出現在文章頁尾 metadata

## 部署

Push 到 `main` 後由 [.github/workflows/deploy.yml](.github/workflows/deploy.yml) 建置部署。
初次啟用需在 GitHub repo **Settings → Pages → Source 選「GitHub Actions」**。

## 品牌資產

網站使用的官方標誌在 [public/brand/](public/brand/)。
標誌使用規則：不重繪、不變形、不改色；官方標誌以淺色底設計，深色區塊（頁首、頁尾）使用文字 lockup。
