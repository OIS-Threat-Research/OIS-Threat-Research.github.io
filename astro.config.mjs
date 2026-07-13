import { defineConfig } from 'astro/config';
import sitemap from '@astrojs/sitemap';

export default defineConfig({
  site: 'https://oisthreat.com',
  devToolbar: { enabled: false },
  integrations: [sitemap()],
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
