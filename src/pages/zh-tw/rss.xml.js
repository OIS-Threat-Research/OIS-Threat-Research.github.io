import rss from '@astrojs/rss';
import { getResearch, slugOf } from '../../lib/research';
import { SITE } from '../../lib/site';

export async function GET(context) {
  const research = await getResearch('zh-TW');
  return rss({
    title: `${SITE.titleZh}（中文）`,
    description: '開啟資安威脅研究團隊的公開研究。',
    site: context.site,
    items: research.map((entry) => ({
      title: entry.data.title,
      description: entry.data.description,
      pubDate: entry.data.published,
      link: `/zh-tw/research/${slugOf(entry)}/`,
    })),
    customData: '<language>zh-TW</language>',
  });
}
