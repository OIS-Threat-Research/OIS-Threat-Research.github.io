import { defineConfig } from 'astro/config';
import sitemap from '@astrojs/sitemap';

export default defineConfig({
  site: 'https://oisthreat.com',
  devToolbar: { enabled: false },
  integrations: [
    sitemap({
      // 根路徑只是 JS 轉址頁，不當 canonical 收錄
      filter: (page) => page !== 'https://oisthreat.com/',
      // 雙語 hreflang：讓 sitemap 標註 zh-TW / en 互為語言版本（利於 SEO）
      i18n: {
        defaultLocale: 'zh-tw',
        locales: {
          'zh-tw': 'zh-TW',
          en: 'en',
        },
      },
    }),
  ],
  i18n: {
    defaultLocale: 'zh-tw',
    locales: ['zh-tw', 'en'],
    routing: {
      prefixDefaultLocale: true,
      // 關閉內建的根路徑重導向頁（有 2 秒延遲與醜陋文案），
      // 改用 src/pages/index.astro 的即時 JS 跳轉
      redirectToDefaultLocale: false,
    },
  },
});
