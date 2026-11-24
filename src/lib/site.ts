export const SITE = {
  url: 'https://oisthreat.com',
  titleZh: 'OIS Threat Research',
  titleEn: 'OIS Threat Research',
  taglineEn: 'Seeing farther. Looking deeper.',
  taglineZh: '看得更遠更廣，也看得更深。',
  endorsementEn: 'A research initiative by Open Information Security Inc.',
  endorsementZh: '開啟資安威脅研究團隊',
  // IEEE 引用格式中的網站／發布單位名稱
  citePublisherZh: '開啟資安系統',
  citePublisherEn: 'Open Information Security Inc.',
  companyUrl: 'https://www.openinfosec.com/',
  github: 'https://github.com/OIS-Threat-Research',
} as const;

export const GA_ID = 'G-VPQGC50VC0';

export type Lang = 'zh-tw' | 'en';

export const NAV: Record<Lang, { label: string; href: string }[]> = {
  'zh-tw': [
    { label: '研究', href: '/zh-tw/research/' },
    { label: '作者', href: '/zh-tw/authors/' },
    { label: '關於', href: '/zh-tw/about/' },
  ],
  en: [
    { label: 'Research', href: '/en/research/' },
    { label: 'Authors', href: '/en/authors/' },
    { label: 'About', href: '/en/about/' },
  ],
};

export const CATEGORY_LABEL: Record<string, { zh: string; en: string; cssVar: string }> = {
  campaign: { zh: 'Campaign', en: 'Campaign', cssVar: 'campaign' },
  malware: { zh: 'Malware', en: 'Malware', cssVar: 'malware' },
  vulnerability: { zh: 'Vulnerability', en: 'Vulnerability', cssVar: 'vuln' },
  detection: { zh: 'Detection', en: 'Detection', cssVar: 'detect' },
  'threat-actor': { zh: 'Threat actor', en: 'Threat actor', cssVar: 'actor' },
  report: { zh: 'Report', en: 'Report', cssVar: 'report' },
};

export const ASSESSMENT_LABEL: Record<string, { label: string; tone: 'crit' | 'high' | 'med' }> = {
  critical: { label: 'Assessment: Critical', tone: 'crit' },
  significant: { label: 'Assessment: Significant', tone: 'high' },
  elevated: { label: 'Assessment: Elevated', tone: 'med' },
};

export function formatDate(d: Date, lang: Lang): string {
  const iso = d.toISOString().slice(0, 10);
  return lang === 'zh-tw' ? iso : iso;
}
