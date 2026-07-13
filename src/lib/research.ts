import { getCollection, type CollectionEntry } from 'astro:content';

export type ResearchEntry = CollectionEntry<'research'>;

/** 依語言取出已發布的研究（草稿一律排除；列表、首頁、RSS 用這個），新到舊排序 */
export async function getResearch(lang: 'zh-TW' | 'en'): Promise<ResearchEntry[]> {
  const all = await getCollection('research', ({ data }) => data.lang === lang && !data.draft);
  return all.sort((a, b) => b.data.published.valueOf() - a.data.published.valueOf());
}

/** 文章頁路由用：dev 額外產生草稿頁（只能直接輸入網址預覽），prod 與 getResearch 相同 */
export async function getResearchForPaths(lang: 'zh-TW' | 'en'): Promise<ResearchEntry[]> {
  const all = await getCollection(
    'research',
    ({ data }) => data.lang === lang && (import.meta.env.DEV || !data.draft)
  );
  return all.sort((a, b) => b.data.published.valueOf() - a.data.published.valueOf());
}

/** entry id 去掉語言目錄前綴後即為 URL slug（雙語共用） */
export function slugOf(entry: ResearchEntry): string {
  return entry.id.replace(/^(zh-tw|en)\//, '');
}

/** 找出同 translationKey 的其他語言版本 */
export async function getAlternates(entry: ResearchEntry): Promise<ResearchEntry[]> {
  const all = await getCollection(
    'research',
    ({ data }) =>
      data.translationKey === entry.data.translationKey &&
      data.lang !== entry.data.lang &&
      (import.meta.env.DEV || !data.draft)
  );
  return all;
}
