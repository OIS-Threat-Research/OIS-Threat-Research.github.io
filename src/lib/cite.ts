import { getEntries } from 'astro:content';
import { SITE, type Lang } from './site';
import { slugOf, type ResearchEntry } from './research';

/** IEEE 作者串接：A / A and B / A, B, and C */
function joinAuthors(names: string[]): string {
  if (names.length <= 1) return names[0] ?? '';
  if (names.length === 2) return `${names[0]} and ${names[1]}`;
  return `${names.slice(0, -1).join(', ')}, and ${names[names.length - 1]}`;
}

/** 發布單位名稱；去掉結尾句點（如 "Inc."），避免與格式本身的句點重複 */
function publisherOf(lang: Lang): string {
  return (lang === 'zh-tw' ? SITE.citePublisherZh : SITE.citePublisherEn).replace(/\.$/, '');
}

/** IEEE 網頁引用格式：作者, "標題," 網站名稱. [Online]. Available: 網址. */
export function ieeeFormat(lang: Lang): string {
  return lang === 'zh-tw'
    ? `作者, "文章標題," ${publisherOf(lang)}. [Online]. Available: 文章網址.`
    : `Author, "Title," ${publisherOf(lang)}. [Online]. Available: URL.`;
}

/** 產生單篇研究的 IEEE 引用文字（作者名與文章署名一致） */
export async function ieeeCitation(entry: ResearchEntry, lang: Lang): Promise<string> {
  const zh = lang === 'zh-tw';
  const authors = (await getEntries(entry.data.authors)).map((a) =>
    zh ? a.data.name : (a.data.nameEn ?? a.data.name)
  );
  const url = new URL(`/${lang}/research/${slugOf(entry)}/`, SITE.url).href;
  return `${joinAuthors(authors)}, "${entry.data.title}," ${publisherOf(lang)}. [Online]. Available: ${url}.`;
}
