import rss from '@astrojs/rss';
import { getResearch, slugOf } from '../../lib/research';
import { SITE } from '../../lib/site';

export async function GET(context) {
  const research = await getResearch('en');
  return rss({
    title: `${SITE.titleEn} (English)`,
    description: 'Public research from OIS Threat Research, Open Information Security Inc.',
    site: context.site,
    items: research.map((entry) => ({
      title: entry.data.title,
      description: entry.data.description,
      pubDate: entry.data.published,
      link: `/en/research/${slugOf(entry)}/`,
    })),
    customData: '<language>en</language>',
  });
}
