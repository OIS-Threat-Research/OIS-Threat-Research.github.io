import { defineCollection, reference, z } from 'astro:content';
import { glob } from 'astro/loaders';

const authors = defineCollection({
  loader: glob({ pattern: '**/*.json', base: './src/content/authors' }),
  schema: z.object({
    name: z.string(),
    nameEn: z.string().optional(),
    titleZh: z.string().optional(),
    titleEn: z.string().optional(),
    bioZh: z.string().optional(),
    bioEn: z.string().optional(),
    expertise: z.array(z.string()).default([]),
    links: z
      .object({
        github: z.string().url().optional(),
        website: z.string().url().optional(),
        blog: z.string().url().optional(),
        x: z.string().url().optional(),
      })
      .optional(),
  }),
});

const HASH_TYPES = ['sha256', 'sha1', 'md5'] as const;
// 主機痕跡（檔案路徑、字串/密碼、mutex、登錄機碼、檔名）與 hash 一樣沒有網路「活動」狀態，
// 只以 confidence 與 lastVerified 描述；它們是已確認的本機 IOC，不進 observables。
const HOST_TYPES = ['path', 'filename', 'mutex', 'registry', 'string', 'wallet'] as const;
const NO_STATUS_TYPES = [...HASH_TYPES, ...HOST_TYPES] as const;

const ioc = z
  .object({
    type: z.enum([
      'domain',
      'ipv4',
      'ipv6',
      'url',
      'email',
      'certificate',
      'sha256',
      'sha1',
      'md5',
      'path',
      'filename',
      'mutex',
      'registry',
      'string',
      'wallet',
    ]),
    value: z.string(),
    firstSeen: z.string().optional(),
    lastSeen: z.string().optional(),
    lastVerified: z.string().optional(),
    status: z
      .enum(['active', 'inactive', 'sinkholed', 'expired', 'disabled', 'compromised', 'valid', 'revoked'])
      .optional(),
    confidence: z.enum(['low', 'moderate', 'high']),
    source: z.string().optional(),
    // 供 IOC 表顯示的脈絡（對應的檔名/角色，或本機痕跡的說明）
    note: z.string().optional(),
    expires: z.string().optional(),
  })
  .superRefine((v, ctx) => {
    // 治理規則：hash 與主機痕跡不會「活動」，不掛 status，只以 confidence 與 lastVerified 描述
    if ((NO_STATUS_TYPES as readonly string[]).includes(v.type) && v.status) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: `${v.type} 類 IOC 不使用 status 欄位，只顯示 confidence 與 lastVerified`,
      });
    }
  });

const research = defineCollection({
  loader: glob({ pattern: '**/*.md', base: './src/content/research' }),
  schema: ({ image }) => z
    .object({
      title: z.string(),
      // dek：寫給沒時間讀全文的人的一句話結論
      description: z.string().min(20),
      published: z.date(),
      updated: z.date().optional(),
      // 作者為 src/content/authors/ 的檔名 ID；不存在的 ID 會使 build 失敗
      authors: z.array(reference('authors')).min(1),
      reportId: z.string().regex(/^OIS-\d{4}-\d{3}$/, '研究編號格式：OIS-YYYY-NNN'),
      // 封面圖（選填，相對於文章資料夾，例如 ./cover.webp）；用於社群分享卡片 og:image
      cover: image().optional(),
      category: z.enum(['campaign', 'malware', 'vulnerability', 'detection', 'threat-actor', 'report']),

      // 評估標示依內容類型分流；沒有公開 Methodology 前一律留空
      assessment: z.enum(['elevated', 'significant', 'critical']).optional(),
      cvss: z.number().min(0).max(10).optional(),
      attributionConfidence: z.enum(['low', 'moderate', 'high']).optional(),

      // 雙語
      lang: z.enum(['zh-TW', 'en']),
      translationKey: z.string(),
      translationStatus: z.enum(['original', 'translated', 'summary-only']).default('original'),
      translatedFrom: z.enum(['zh-TW', 'en']).optional(),

      // 影響範圍
      regions: z.array(z.string()).default([]),
      industries: z.array(z.string()).default([]),
      platforms: z.array(z.string()).default([]),

      relatedEntities: z
        .array(
          z.object({
            type: z.enum(['actor', 'malware', 'technique', 'vulnerability', 'campaign']),
            name: z.string(),
          })
        )
        .default([]),

      mitre: z
        .array(
          z.object({
            tactic: z.string(),
            id: z.string().regex(/^T\d{4}(\.\d{3})?$/),
            note: z.string().optional(),
          })
        )
        .default([]),

      keyFindings: z.array(z.string()).default([]),
      iocs: z.array(ioc).default([]),
      // 觀察到但尚未確認的項目，不進正式 IOC bundle
      observables: z
        .array(
          z.object({
            type: z.string(),
            value: z.string(),
            firstSeen: z.string().optional(),
            note: z.string().optional(),
          })
        )
        .default([]),

      tlp: z.literal('CLEAR').default('CLEAR'),
      draft: z.boolean().default(false),
    })
    .superRefine((v, ctx) => {
      if (v.category === 'vulnerability' && v.assessment) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          message: '漏洞研究使用 cvss 欄位，不使用 assessment',
        });
      }
      if (v.translationStatus !== 'original' && !v.translatedFrom) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          message: 'translated / summary-only 必須填 translatedFrom',
        });
      }
    }),
});

export const collections = { research, authors };
