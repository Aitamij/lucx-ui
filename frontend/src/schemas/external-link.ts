import { z } from 'zod';

import { OPAQUE_LINK_SCHEMES } from '@/lib/xray/outbound-link-parser';

// The schemes link.ParseLink dispatches on. Only the scheme is checked while typing: the
// server's parser vets the whole link when the client is saved.
export const SHARE_LINK_SCHEMES = [
  'vmess',
  'vless',
  'trojan',
  'ss',
  'hysteria2',
  'hy2',
  'wireguard',
  'wg',
  'masque',
  'awg',
  'amneziawg',
  'vpn',
] as const;

const CLIENT_DIRECTIVE_OR_SOCKS_SCHEMES = [
  'happ',
  'incy',
  'v2rayng',
  'v2rayn',
  'socks',
  'socks4',
  'socks4a',
  'socks5',
  'socks5h',
] as const;

function hasShareScheme(value: string, scheme: string): boolean {
  return (
    value.toLowerCase().startsWith(`${scheme}://`) && value.slice(scheme.length + 3).trim() !== ''
  );
}

export const ExternalShareLinkValueSchema = z
  .string()
  .trim()
  .refine(
    (value) =>
      value === '' ||
      SHARE_LINK_SCHEMES.some((scheme) => hasShareScheme(value, scheme)) ||
      OPAQUE_LINK_SCHEMES.some((scheme) => hasShareScheme(value, scheme)) ||
      CLIENT_DIRECTIVE_OR_SOCKS_SCHEMES.some((scheme) => hasShareScheme(value, scheme)) ||
      (value.toLowerCase().startsWith('throne://add/') &&
        value.slice('throne://add/'.length).trim() !== ''),
    'pages.clients.externalLinkInvalid',
  );
export const ExternalSubscriptionValueSchema = z
  .string()
  .trim()
  .refine((value) => {
    if (value === '') return true;
    try {
      const url = new URL(value);
      return (url.protocol === 'http:' || url.protocol === 'https:') && url.hostname !== '';
    } catch {
      return false;
    }
  }, 'pages.clients.externalSubscriptionInvalid');

export const ExternalLinkInputSchema = z
  .object({
    kind: z.enum(['link', 'subscription']),
    value: z.string().trim(),
    remark: z.string().trim(),
    enable: z.boolean(),
    expiryTime: z.number().int().min(0),
    namePrefix: z.string(),
  })
  .superRefine((row, ctx) => {
    const schema =
      row.kind === 'subscription' ? ExternalSubscriptionValueSchema : ExternalShareLinkValueSchema;
    const result = schema.safeParse(row.value);
    if (!result.success)
      ctx.addIssue({
        code: 'custom',
        path: ['value'],
        message: result.error.issues[0].message,
      });
  });

export const ExternalLinkFormSchema = ExternalLinkInputSchema.safeExtend({
  lastFetchAt: z.number(),
  lastFetchError: z.string(),
});
export const ExternalLinksFormSchema = z.object({
  externalLinks: z.array(ExternalLinkFormSchema),
});
export const ExternalLinksAppendSchema = z.object({
  externalLinks: z
    .array(ExternalLinkInputSchema)
    .refine(
      (rows) => rows.some((row) => row.value !== ''),
      'pages.clients.bulkAppendLinksRequired',
    ),
});

export type ExternalLinkInput = z.infer<typeof ExternalLinkInputSchema>;
export type ExternalLinkRow = z.infer<typeof ExternalLinkFormSchema>;
export type ExternalLinksFormValues = z.infer<typeof ExternalLinksFormSchema>;
