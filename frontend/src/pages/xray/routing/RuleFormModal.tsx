import { outboundTagOptions } from '@/lib/xray/outbound-tag-options';
import type { OutboundAvailability } from '@/lib/xray/outbound-availability';
import { useEffect, useMemo, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import {
  Alert,
  AutoComplete,
  Button,
  Form,
  Input,
  InputNumber,
  Modal,
  Select,
  Space,
  Switch,
  Tooltip,
  message,
} from 'antd';
import { PlusOutlined, MinusOutlined, QuestionCircleOutlined } from '@ant-design/icons';
import { FormProvider, useForm, useWatch } from 'react-hook-form';
import { GoRegexInput, HeaderMapEditor, selectTagRender, validateGoRegex } from '@/components/form';
import { InputAddon } from '@/components/ui';
import { GeoTokenInput } from '@/components/geodata';
import { FormField } from '@/components/form/rhf';
import { useInboundOptions } from '@/api/queries/useInboundOptions';
import { useRoutingClientOptions } from '@/api/queries/useClientOptions';
import { RuleFormSchema, type RuleFormValues } from '@/schemas/xray';
import type { InboundOption } from '@/schemas/client';
import type { RoutingClientSuggestion } from '@/generated/zod';
import {
  arrJoin,
  buildRemarkByTag,
  csv,
  formatInboundTag,
  isApiRule,
  resolveEffectiveRuleDomain,
  resolveEffectiveRuleSource,
  splitMatcherCsv,
  toMatcherEntries,
} from './helpers';
import { findRuleProblems } from './ruleChecks';

export interface RoutingRule {
  enabled?: boolean;
  comment?: string;
  type?: string;
  domain?: string | string[] | null;
  domains?: string | string[] | null;
  ip?: string | string[] | null;
  port?: string | number;
  sourcePort?: string | number;
  vlessRoute?: string | number;
  network?: string | string[];
  sourceIP?: string | string[] | null;
  source?: string | string[] | null;
  user?: string | string[];
  inboundTag?: string | string[];
  protocol?: string | string[];
  attrs?: Record<string, string>;
  localIP?: string | string[] | null;
  localPort?: string | number;
  process?: string | string[];
  localOS?: string | string[];
  ruleTag?: string;
  webhook?: { url?: string; deduplication?: number; headers?: Record<string, string> } | null;
  outboundTag?: string;
  balancerTag?: string;
  [key: string]: unknown;
}

interface RuleFormModalProps {
  open: boolean;
  rule: RoutingRule | null;
  inboundTags: string[];
  outboundTags: string[];
  balancerTags: string[];
  availability?: OutboundAvailability;
  // A rule shared with nodes: no inbound tags, and targets are typed because they live on the nodes.
  shared?: boolean;
  // Tags of the other rules: the core refuses a config in which two rules share one.
  takenRuleTags?: string[];
  onClose: () => void;
  onConfirm: (rule: Record<string, unknown>) => void;
}

const initialForm = (): RuleFormValues => ({
  enabled: true,
  comment: '',
  domain: '',
  ip: '',
  port: '',
  sourcePort: '',
  vlessRoute: '',
  network: '',
  sourceIP: '',
  user: '',
  inboundTag: [],
  protocol: [],
  attrs: [],
  localIP: '',
  localPort: '',
  process: [],
  localOS: [],
  outboundTag: '',
  balancerTag: '',
  ruleTag: '',
  webhookUrl: '',
  webhookDeduplication: null,
  webhookHeaders: {},
});

const NETWORKS = ['', 'tcp', 'udp', 'tcp,udp'];
const PROTOCOLS = ['http', 'tls', 'bittorrent', 'quic'];
const OPERATING_SYSTEMS = ['linux', 'windows', 'darwin', 'freebsd', 'openbsd', 'android'];
const PROCESS_SUGGESTIONS = ['self/', 'xray/'];

type MatcherArrayField = 'domain' | 'ip' | 'sourceIP' | 'localIP' | 'user';
type MatcherSnapshot = Record<
  MatcherArrayField,
  { raw: unknown; display: string; entries: string[]; lossy: boolean }
>;

const COMPLEX_MATCHER_EDIT_ERROR =
  'This matcher contains commas or spacing that cannot be safely edited here; clear it or use Advanced JSON.';
const EMPTY_MATCHER_EDIT_ERROR =
  'This matcher contains an empty entry that cannot be safely edited here; use Advanced JSON.';

function arraysEqual(a: string[], b: string[]): boolean {
  return a.length === b.length && a.every((v, i) => v === b[i]);
}

function snapshotMatcher(raw: unknown, splitFn: (value?: string) => string[]) {
  const display = arrJoin(raw) ?? '';
  const entries = toMatcherEntries(raw);
  const lossy = raw != null && !arraysEqual(splitFn(display), entries);
  return { raw, display, entries, lossy };
}

/** Single-host tunnel IPs from AWG/WG allowedIPs CSV (skip 0.0.0.0/0 etc.). */
function singleHostIps(allowedIPs: string | undefined): string[] {
  if (!allowedIPs) return [];
  const out: string[] = [];
  for (const raw of allowedIPs
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean)) {
    if (raw === '0.0.0.0/0' || raw === '::/0') continue;
    const bare = raw.includes('/') ? raw.split('/')[0] : raw;
    const bits = raw.includes('/') ? Number(raw.split('/')[1]) : NaN;
    if (bare.includes(':')) {
      if (!Number.isNaN(bits) && bits !== 128) continue;
    } else if (!Number.isNaN(bits) && bits !== 32) {
      continue;
    }
    if (bare) out.push(raw.includes('/') ? raw : `${bare}/${bare.includes(':') ? 128 : 32}`);
  }
  return out;
}

function webhookToWire(values: RuleFormValues, stored: RoutingRule['webhook']) {
  const url = values.webhookUrl.trim();
  if (!url) return undefined;
  const webhook: Record<string, unknown> = { ...stored, url };
  if (values.webhookDeduplication) webhook.deduplication = values.webhookDeduplication;
  else delete webhook.deduplication;
  if (Object.keys(values.webhookHeaders).length > 0) webhook.headers = values.webhookHeaders;
  else delete webhook.headers;
  return webhook;
}

function clientProtocols(
  c: RoutingClientSuggestion,
  byId: Map<number, InboundOption>,
): Set<string> {
  const s = new Set<string>();
  for (const id of c.inboundIds || []) {
    const p = byId.get(id)?.protocol;
    if (p) s.add(p);
  }
  return s;
}

type ClientOpt = {
  value: string;
  label: string;
  kind: 'user' | 'source' | 'inbound';
  token: string;
};

function buildClientOptions(
  clients: RoutingClientSuggestion[],
  inbounds: InboundOption[],
  includeNaiveInbound = true,
): ClientOpt[] {
  const byId = new Map(inbounds.map((i) => [i.id, i]));
  const opts: ClientOpt[] = [];
  for (const c of clients) {
    if (!c.email) continue;
    const protos = clientProtocols(c, byId);
    const isAwg = protos.has('awg') || protos.has('amneziawg');
    const isWg = protos.has('wireguard');
    const isNaive = protos.has('naive');
    if (isAwg || isWg) {
      const ips = singleHostIps(c.allowedIPs);
      if (ips.length === 0) continue;
      const proto = isAwg ? 'AWG' : 'WG';
      for (const ip of ips) {
        opts.push({
          value: `src:${ip}`,
          kind: 'source',
          token: ip,
          label: `${c.email} · ${proto} · ${ip}`,
        });
      }
    }
    // NaiveProxy → Xray SOCKS bridge is tagged with the inbound's tag (not
    // per-user email). Picking a Naive client fills inboundTag so operators
    // can scatter users by attaching them to different Naive inbounds.
    if (isNaive && includeNaiveInbound) {
      for (const id of c.inboundIds || []) {
        const ib = byId.get(id);
        if (!ib || ib.protocol !== 'naive' || !ib.tag) continue;
        opts.push({
          value: `in:${ib.tag}`,
          kind: 'inbound',
          token: ib.tag,
          label: `${c.email} · Naive · ${ib.tag}`,
        });
      }
    }
    if (!isAwg || protos.size > 1) {
      const hasXrayUser = [...protos].some(
        (p) =>
          p !== 'awg' &&
          p !== 'amneziawg' &&
          p !== 'wireguard' &&
          p !== 'tun' &&
          p !== 'tunnel' &&
          p !== 'naive' &&
          p !== 'mtproto' &&
          p !== 'mieru' &&
          p !== 'trusttunnel',
      );
      if (
        hasXrayUser ||
        (!isAwg &&
          !isWg &&
          !isNaive &&
          !protos.has('mtproto') &&
          !protos.has('mieru') &&
          !protos.has('trusttunnel'))
      ) {
        const protoLabel =
          [...protos]
            .filter(
              (p) =>
                p !== 'awg' &&
                p !== 'amneziawg' &&
                p !== 'wireguard' &&
                p !== 'naive' &&
                p !== 'mieru' &&
                p !== 'trusttunnel',
            )
            .join('/') || 'xray';
        opts.push({
          value: `user:${c.email}`,
          kind: 'user',
          token: c.email,
          label: `${c.email} · ${protoLabel}`,
        });
      }
    }
  }
  opts.sort((a, b) => a.label.localeCompare(b.label));
  return [...new Map(opts.map((option) => [option.value, option])).values()];
}

function looksLikeSourceToken(value: string): boolean {
  const trimmed = value.trim();
  if (trimmed === '') return false;
  const lower = trimmed.toLowerCase();
  if (lower.startsWith('geoip:') || lower.startsWith('ext:')) return true;
  if (/^(?:\d{1,3}\.){3}\d{1,3}(?:\/\d{1,2})?$/.test(trimmed)) return true;
  if (trimmed.includes(':') && /^[0-9a-fA-F:.]+(?:\/\d{1,3})?$/.test(trimmed)) return true;
  return false;
}

function normalizeSourceCidr(ip: string): string {
  if (ip.includes('/')) return ip;
  if (/^[0-9a-fA-F:]+$/.test(ip) && ip.includes(':')) return `${ip}/128`;
  if (ip.includes(':')) return ip;
  return `${ip}/32`;
}

function seedClientPick(user: string, sourceIP: string): string[] {
  const pick: string[] = [];
  for (const u of csv(user)) pick.push(`user:${u}`);
  for (const ip of csv(sourceIP)) {
    pick.push(`src:${normalizeSourceCidr(ip)}`);
  }
  return pick;
}

function sourceTokensFromPick(pick: string[]): string[] {
  const out: string[] = [];
  for (const v of pick) {
    if (v.startsWith('src:')) out.push(v.slice(4));
    else if (!v.startsWith('in:') && !v.startsWith('user:') && looksLikeSourceToken(v)) out.push(v);
  }
  return out;
}

export default function RuleFormModal({
  open,
  rule,
  inboundTags,
  outboundTags,
  availability,
  balancerTags,
  shared,
  takenRuleTags = [],
  onClose,
  onConfirm,
}: RuleFormModalProps) {
  const { t } = useTranslation();
  const [messageApi, messageContextHolder] = message.useMessage();
  const methods = useForm<RuleFormValues>({ defaultValues: initialForm() });
  const isEdit = rule != null;
  const initialMatchersRef = useRef<MatcherSnapshot | null>(null);
  const [clientPick, setClientPick] = useState<string[]>([]);
  const [clientSearch, setClientSearch] = useState('');
  const [pickedLabels, setPickedLabels] = useState<Map<string, string>>(() => new Map());
  const [formError, setFormError] = useState('');
  const [attrErrors, setAttrErrors] = useState<string[]>([]);
  const [checkingAttrs, setCheckingAttrs] = useState(false);

  const openRule = open ? rule : undefined;
  const [checkedRule, setCheckedRule] = useState<typeof openRule>(undefined);
  if (openRule !== checkedRule) {
    setCheckedRule(openRule);
    setFormError('');
    setAttrErrors([]);
  }

  const { data: inboundOptions } = useInboundOptions();
  const inboundList = useMemo(() => inboundOptions ?? [], [inboundOptions]);
  const remarkByTag = useMemo(() => buildRemarkByTag(inboundList), [inboundList]);

  const { data: clients = [], isFetching: loadingClients } = useRoutingClientOptions(
    open ? clientSearch.trim() : null,
  );

  const clientOptions = useMemo(
    () => buildClientOptions(clients, inboundList, !shared),
    [clients, inboundList, shared],
  );

  const clientOptByValue = useMemo(() => {
    const m = new Map<string, ClientOpt>();
    for (const o of clientOptions) m.set(o.value, o);
    return m;
  }, [clientOptions]);

  // Cache labels for seeded/selected chips as soon as options resolve so searching
  // another client in edit mode does not degrade existing chips to raw tokens.
  useEffect(() => {
    if (!open || clientPick.length === 0 || clientOptByValue.size === 0) return;
    setPickedLabels((previous) => {
      let changed = false;
      const next = new Map(previous);
      for (const value of clientPick) {
        if (next.has(value)) continue;
        const label = clientOptByValue.get(value)?.label;
        if (label) {
          next.set(value, label);
          changed = true;
        }
      }
      return changed ? next : previous;
    });
  }, [open, clientPick, clientOptByValue]);

  useEffect(() => {
    if (!open) return;
    setClientSearch('');
    setPickedLabels(new Map());
    if (rule) {
      const domainRaw = resolveEffectiveRuleDomain(rule);
      const sourceRaw = resolveEffectiveRuleSource(rule);
      const domainDisplay = arrJoin(domainRaw) ?? '';
      const ipDisplay = arrJoin(rule.ip) ?? '';
      const sourceIPDisplay = arrJoin(sourceRaw) ?? '';
      const userDisplay = arrJoin(rule.user) ?? '';
      initialMatchersRef.current = {
        domain: snapshotMatcher(domainRaw, splitMatcherCsv),
        ip: snapshotMatcher(rule.ip, splitMatcherCsv),
        sourceIP: snapshotMatcher(sourceRaw, splitMatcherCsv),
        localIP: snapshotMatcher(rule.localIP, splitMatcherCsv),
        user: snapshotMatcher(rule.user, csv),
      };
      methods.clearErrors();
      methods.reset({
        enabled: rule.enabled !== false,
        comment: rule.comment || '',
        domain: domainDisplay,
        ip: ipDisplay,
        port: rule.port != null && rule.port !== '' ? String(rule.port) : '',
        sourcePort:
          rule.sourcePort != null && rule.sourcePort !== '' ? String(rule.sourcePort) : '',
        vlessRoute:
          rule.vlessRoute != null && rule.vlessRoute !== '' ? String(rule.vlessRoute) : '',
        network: arrJoin(rule.network) ?? '',
        sourceIP: sourceIPDisplay,
        user: userDisplay,
        inboundTag: toMatcherEntries(rule.inboundTag),
        protocol: toMatcherEntries(rule.protocol),
        attrs: rule.attrs ? Object.entries(rule.attrs) : [],
        localIP: arrJoin(rule.localIP) ?? '',
        localPort: rule.localPort != null ? String(rule.localPort) : '',
        process: toMatcherEntries(rule.process),
        localOS: toMatcherEntries(rule.localOS),
        outboundTag: rule.outboundTag || '',
        balancerTag: rule.balancerTag || '',
        ruleTag: rule.ruleTag || '',
        webhookUrl: rule.webhook?.url || '',
        webhookDeduplication: rule.webhook?.deduplication ?? null,
        webhookHeaders: rule.webhook?.headers ?? {},
      });
      // inboundTag is NOT seeded here: tags live only in the inboundTag
      // Select below, so erasing picker chips can never rewrite them.
      setClientPick(seedClientPick(userDisplay, sourceIPDisplay));
    } else {
      initialMatchersRef.current = null;
      methods.clearErrors();
      methods.reset(initialForm());
      setClientPick([]);
    }
  }, [open, rule, methods]);

  const attrs = useWatch({ control: methods.control, name: 'attrs' }) ?? [];
  const webhookUrl = useWatch({ control: methods.control, name: 'webhookUrl' }) ?? '';

  function setAttrs(next: [string, string][]) {
    setAttrErrors([]);
    methods.setValue('attrs', next);
  }

  function applyClientPick(values: string[]) {
    setClientPick(values);
    setClientSearch('');
    // Remote search replaces the option list. Preserve labels for selected
    // tokens even when those clients are outside the current result page.
    setPickedLabels((previous) => {
      const labels = new Map<string, string>();
      for (const value of values) {
        const label = clientOptByValue.get(value)?.label ?? previous.get(value);
        if (label) labels.set(value, label);
      }
      return labels;
    });
    const users: string[] = [];
    const sources: string[] = [];
    const inboundFromPick: string[] = [];
    for (const v of values) {
      const opt = clientOptByValue.get(v);
      if (opt) {
        if (opt.kind === 'user') users.push(opt.token);
        else if (opt.kind === 'inbound') inboundFromPick.push(opt.token);
        else sources.push(opt.token);
        continue;
      }
      if (v.startsWith('in:')) {
        if (!shared) inboundFromPick.push(v.slice(3));
      } else if (v.startsWith('src:')) {
        sources.push(v.slice(4));
      } else if (v.startsWith('user:')) {
        users.push(v.slice(5));
      } else if (looksLikeSourceToken(v)) {
        sources.push(v);
      } else {
        users.push(v);
      }
    }
    methods.setValue('user', users.join(','), { shouldDirty: true });
    const previousSources = sourceTokensFromPick(clientPick);
    const previousNorm = new Set(previousSources.map(normalizeSourceCidr));
    const nextNorm = new Set(sources.map(normalizeSourceCidr));
    const currentSources = csv(methods.getValues('sourceIP'));
    const keptSources = currentSources.filter((v) => {
      const norm = normalizeSourceCidr(v);
      return !previousNorm.has(norm) || nextNorm.has(norm);
    });
    const keptNorm = new Set(keptSources.map(normalizeSourceCidr));
    const addedSources = sources.filter(
      (v) => !previousNorm.has(normalizeSourceCidr(v)) && !keptNorm.has(normalizeSourceCidr(v)),
    );
    methods.setValue('sourceIP', [...new Set([...keptSources, ...addedSources])].join(','), {
      shouldDirty: true,
    });
    if (!shared) {
      const existing = (methods.getValues('inboundTag') as string[] | undefined) || [];
      const merged = [...new Set([...existing, ...inboundFromPick.filter(Boolean)])];
      methods.setValue('inboundTag', merged, { shouldDirty: true });
    }
  }

  function resolveSubmittedMatcher(
    field: MatcherArrayField,
    current: string,
  ): { ok: true; value: unknown; preserveRaw?: boolean } | { ok: false } {
    const snap = initialMatchersRef.current?.[field];
    if (snap && current === snap.display) {
      methods.clearErrors(field);
      if (snap.raw == null) {
        return { ok: true, value: undefined };
      }
      if (typeof snap.raw === 'string') {
        return { ok: true, value: snap.raw, preserveRaw: true };
      }
      if (Array.isArray(snap.raw) && snap.raw.length === 0) {
        return { ok: true, value: [] };
      }
      return { ok: true, value: [...snap.entries], preserveRaw: true };
    }
    if (snap?.lossy) {
      if (snap.display !== '' && current.trim() === '') {
        methods.clearErrors(field);
        return { ok: true, value: [] };
      }
      methods.setError(field, {
        type: 'manual',
        message: snap.display === '' ? EMPTY_MATCHER_EDIT_ERROR : COMPLEX_MATCHER_EDIT_ERROR,
      });
      return { ok: false };
    }
    if (current.trim() === '') {
      methods.clearErrors(field);
      return { ok: true, value: [] };
    }
    methods.clearErrors(field);
    return {
      ok: true,
      value: field === 'user' ? csv(current) : splitMatcherCsv(current),
    };
  }

  async function submit() {
    methods.clearErrors();
    setFormError('');
    const validated = RuleFormSchema.safeParse(methods.getValues());
    if (!validated.success) {
      const [issue] = validated.error.issues;
      setFormError(`${issue.path.join('.')}: ${issue.message}`);
      return;
    }
    const v = validated.data;
    const domainRes = resolveSubmittedMatcher('domain', v.domain);
    const ipRes = resolveSubmittedMatcher('ip', v.ip);
    const sourceIPRes = resolveSubmittedMatcher('sourceIP', v.sourceIP);
    const localIPRes = resolveSubmittedMatcher('localIP', v.localIP);
    const userRes = resolveSubmittedMatcher('user', v.user);
    if (!domainRes.ok || !ipRes.ok || !sourceIPRes.ok || !localIPRes.ok || !userRes.ok) return;
    const built: Record<string, unknown> = {
      type: 'field',
      enabled: v.enabled,
      comment: v.comment,
      domain: domainRes.value,
      ip: ipRes.value,
      port: v.port,
      sourcePort: v.sourcePort,
      vlessRoute: v.vlessRoute,
      network: v.network,
      sourceIP: sourceIPRes.value,
      user: userRes.value,
      inboundTag: v.inboundTag,
      protocol: v.protocol,
      attrs: Object.fromEntries(v.attrs.filter(([k]) => k)),
      localIP: localIPRes.value,
      localPort: v.localPort,
      process: v.process,
      localOS: v.localOS,
      outboundTag: v.outboundTag === '' ? undefined : v.outboundTag,
      balancerTag: v.balancerTag === '' ? undefined : v.balancerTag,
      ruleTag: v.ruleTag.trim(),
      webhook: webhookToWire(v, rule?.webhook),
    };
    const preservedEmptyStringMatchers = new Set<string>();
    if (domainRes.preserveRaw && domainRes.value === '') preservedEmptyStringMatchers.add('domain');
    if (ipRes.preserveRaw && ipRes.value === '') preservedEmptyStringMatchers.add('ip');
    if (sourceIPRes.preserveRaw && sourceIPRes.value === '') {
      preservedEmptyStringMatchers.add('sourceIP');
    }
    if (localIPRes.preserveRaw && localIPRes.value === '') {
      preservedEmptyStringMatchers.add('localIP');
    }
    if (userRes.preserveRaw && userRes.value === '') preservedEmptyStringMatchers.add('user');
    const managedKeys = new Set([...Object.keys(built), 'source', 'domains']);
    const out: Record<string, unknown> = {};
    if (rule) {
      for (const [key, value] of Object.entries(rule)) {
        if (!managedKeys.has(key) && value !== undefined) out[key] = value;
      }
    }
    for (const [k, v] of Object.entries(built)) {
      if (v == null) continue;
      if (Array.isArray(v) && v.length === 0) continue;
      if (typeof v === 'object' && !Array.isArray(v) && Object.keys(v).length === 0) continue;
      if (v === '' && !preservedEmptyStringMatchers.has(k)) continue;
      out[k] = v;
    }
    // A rule that is switched off never reaches the core, so it may stay unfinished.
    if (v.enabled) {
      const problems = findRuleProblems(v, out, {
        storedRuleTag: rule?.ruleTag ?? '',
        takenRuleTags,
      });
      problems.forEach(({ field, message }, i) => {
        if (field === 'conditions') setFormError(t(message));
        else methods.setError(field, { type: 'manual', message }, { shouldFocus: i === 0 });
      });
      if (problems.length > 0) return;
      if (v.attrs.length > 0) {
        // Until the panel answers the dialog takes no second confirm and does not close.
        setCheckingAttrs(true);
        const errors = await Promise.all(
          v.attrs.map(([name, pattern]) => (name ? validateGoRegex(pattern) : '')),
        );
        setCheckingAttrs(false);
        setAttrErrors(errors);
        if (errors.some(Boolean)) return;
      }
    }
    // LUCX-HOOK: sourceIP and user are AND-ed by the core — one connection
    // carries only one of them (a tunnel leg has no user, a proxied leg does
    // not dial from the tunnel IP), so this shape can never match traffic.
    const submittedSource = Array.isArray(out.sourceIP)
      ? (out.sourceIP as string[])
      : csv(typeof out.sourceIP === 'string' ? out.sourceIP : '');
    const submittedUser = Array.isArray(out.user)
      ? (out.user as string[])
      : csv(typeof out.user === 'string' ? out.user : '');
    if (submittedSource.length > 0 && submittedUser.length > 0) {
      messageApi.warning(t('pages.xray.ruleForm.sourceAndUserWarning'));
    }
    // END LUCX-HOOK
    onConfirm(out);
  }

  function applyMatchAllPreset() {
    methods.setValue('domain', 'domain:');
    messageApi.info(t('pages.xray.ruleForm.matchAllApplied'));
  }

  const title = isEdit
    ? `${t('edit')} ${t('pages.xray.Routings')}`
    : `+ ${t('pages.xray.Routings')}`;
  const okText = isEdit ? t('pages.clients.submitEdit') : t('create');

  return (
    <>
      {messageContextHolder}
      <Modal
        open={open}
        title={title}
        okText={okText}
        cancelText={t('close')}
        mask={{ closable: false }}
        width={640}
        confirmLoading={checkingAttrs}
        // LUCX-HOOK: closed modal must drop the client-pick listbox before axe runs.
        destroyOnHidden
        onOk={submit}
        onCancel={onClose}
      >
        <FormProvider {...methods}>
          <Form
            className="compact-form"
            colon={false}
            labelCol={{ md: { span: 8 } }}
            wrapperCol={{ md: { span: 14 } }}
          >
            <FormField name="enabled" label={t('enable')} valueProp="checked">
              <Switch disabled={isApiRule(rule ?? {})} />
            </FormField>

            <FormField name="comment" label={t('comment')}>
              <Input maxLength={200} showCount placeholder={t('comment')} />
            </FormField>

            <FormField
              name="ruleTag"
              label={t('pages.xray.ruleForm.ruleTag')}
              tooltip={t('pages.xray.ruleForm.ruleTagDesc')}
            >
              <Input />
            </FormField>

            {/* LUCX-HOOK: AWG outbound — routing-rule validation UX. */}
            <Form.Item label=" " colon={false}>
              <Space orientation="vertical" style={{ width: '100%' }}>
                <Button
                  size="small"
                  type="dashed"
                  icon={<PlusOutlined aria-hidden />}
                  onClick={applyMatchAllPreset}
                >
                  {t('pages.xray.ruleForm.matchAllPreset')}
                </Button>
              </Space>
            </Form.Item>
            {/* END LUCX-HOOK */}

            <FormField
              name="sourceIP"
              label={t('pages.xray.ruleForm.sourceIps')}
              tooltip={t('pages.xray.rules.useComma')}
            >
              <GeoTokenInput kind="ip" placeholder="0.0.0.0/8, fc00::/7, geoip:ir" />
            </FormField>

            <FormField
              name="sourcePort"
              label={t('pages.xray.ruleForm.sourcePort')}
              tooltip={t('pages.xray.rules.useComma')}
            >
              <Input placeholder="53,443,1000-2000" />
            </FormField>

            <FormField
              name="vlessRoute"
              label={t('pages.xray.ruleForm.vlessRoute')}
              tooltip={t('pages.xray.rules.useComma')}
            >
              <Input placeholder="53,443,1000-2000" />
            </FormField>

            <FormField name="network" label={t('pages.inbounds.network')}>
              <Select options={NETWORKS.map((n) => ({ value: n, label: n || '(any)' }))} />
            </FormField>

            <FormField name="protocol" label={t('pages.inbounds.protocol')}>
              <Select
                mode="multiple"
                tagRender={selectTagRender}
                options={PROTOCOLS.map((p) => ({ value: p, label: p }))}
              />
            </FormField>

            <Form.Item label={t('pages.xray.ruleForm.attributes')}>
              <Button
                size="small"
                aria-label={t('add')}
                icon={<PlusOutlined aria-hidden />}
                onClick={() => setAttrs([...attrs, ['', ''] as [string, string]])}
              />
            </Form.Item>
            {attrs.length > 0 && (
              <Form.Item wrapperCol={{ span: 24 }}>
                {attrs.map((attr, idx) => (
                  <Space.Compact key={idx} block className="mb-8">
                    <InputAddon>{`${idx + 1}`}</InputAddon>
                    <Input
                      value={attr[0]}
                      aria-label={t('pages.nodes.name')}
                      placeholder={t('pages.nodes.name')}
                      onChange={(e) => {
                        const next = attrs.map((a, i) =>
                          i === idx ? ([e.target.value, a[1]] as [string, string]) : a,
                        );
                        setAttrs(next);
                      }}
                    />
                    <GoRegexInput
                      value={attr[1]}
                      ariaLabel={t('pages.xray.ruleForm.value')}
                      placeholder={t('pages.xray.ruleForm.value')}
                      externalError={attrErrors[idx] || undefined}
                      onChange={(pattern) => {
                        const next = attrs.map((a, i) =>
                          i === idx ? ([a[0], pattern] as [string, string]) : a,
                        );
                        setAttrs(next);
                      }}
                    />
                    <Button
                      aria-label={t('remove')}
                      icon={<MinusOutlined aria-hidden />}
                      onClick={() => setAttrs(attrs.filter((_, i) => i !== idx))}
                    />
                  </Space.Compact>
                ))}
              </Form.Item>
            )}

            <FormField name="ip" label="IP" tooltip={t('pages.xray.rules.useComma')}>
              <GeoTokenInput kind="ip" placeholder="0.0.0.0/8, fc00::/7, geoip:ir" />
            </FormField>

            <FormField
              name="domain"
              label={t('domainName')}
              tooltip={t('pages.xray.rules.useComma')}
            >
              <GeoTokenInput kind="domain" placeholder="google.com, geosite:cn" />
            </FormField>

            <Form.Item
              htmlFor="clientPick"
              validateStatus={methods.formState.errors.user ? 'error' : undefined}
              help={methods.formState.errors.user?.message}
              label={
                <Tooltip title={t('pages.xray.ruleForm.clientPickHint')}>
                  {t('pages.xray.ruleForm.user')} <QuestionCircleOutlined aria-hidden="true" />
                </Tooltip>
              }
            >
              <Select
                id="clientPick"
                // LUCX-HOOK: Tooltip label leaves the open listbox unnamed for axe.
                aria-label={t('pages.xray.ruleForm.user')}
                mode="tags"
                tagRender={selectTagRender}
                labelRender={({ value, label }) => pickedLabels.get(String(value)) ?? label}
                showSearch={{
                  searchValue: clientSearch,
                  onSearch: setClientSearch,
                  filterOption: false,
                }}
                loading={loadingClients}
                allowClear
                value={clientPick}
                onChange={applyClientPick}
                placeholder={t('pages.xray.ruleForm.clientPickPlaceholder')}
                options={clientOptions}
              />
            </Form.Item>
            <Alert
              type="info"
              showIcon
              style={{ marginBottom: 16 }}
              title={t('pages.xray.ruleForm.clientPickAwgNote')}
            />
            <FormField name="user" noStyle>
              <Input type="hidden" aria-label="user" />
            </FormField>

            <FormField
              name="port"
              label={t('pages.inbounds.port')}
              tooltip={t('pages.xray.rules.useComma')}
            >
              <Input placeholder="53,443,1000-2000" />
            </FormField>

            <FormField
              name="localIP"
              label={t('pages.xray.ruleForm.localIps')}
              tooltip={t('pages.xray.rules.useComma')}
            >
              <GeoTokenInput kind="ip" placeholder="0.0.0.0/8, fc00::/7, geoip:ir" />
            </FormField>

            <FormField
              name="localPort"
              label={t('pages.xray.ruleForm.localPort')}
              tooltip={t('pages.xray.rules.useComma')}
            >
              <Input placeholder="53,443,1000-2000" />
            </FormField>

            <FormField
              name="process"
              label={t('pages.xray.ruleForm.process')}
              tooltip={t('pages.xray.ruleForm.processDesc')}
            >
              <Select
                mode="tags"
                tagRender={selectTagRender}
                tokenSeparators={[',']}
                options={PROCESS_SUGGESTIONS.map((value) => ({ value, label: value }))}
              />
            </FormField>

            <FormField
              name="localOS"
              label={t('pages.xray.ruleForm.localOS')}
              tooltip={t('pages.xray.ruleForm.localOSDesc')}
            >
              <Select
                mode="tags"
                tagRender={selectTagRender}
                tokenSeparators={[',']}
                options={OPERATING_SYSTEMS.map((value) => ({ value, label: value }))}
              />
            </FormField>

            {!shared && (
              <FormField name="inboundTag" label={t('pages.xray.ruleForm.inboundTags')}>
                <Select
                  mode="multiple"
                  tagRender={selectTagRender}
                  options={inboundTags.map((tag) => ({
                    value: tag,
                    label: formatInboundTag(tag, remarkByTag),
                  }))}
                />
              </FormField>
            )}

            <FormField name="outboundTag" label={t('pages.xray.ruleForm.outboundTag')}>
              {shared ? (
                <AutoComplete options={outboundTags.map((tag) => ({ value: tag }))} />
              ) : (
                <Select
                  options={[
                    { value: '', label: '(none)' },
                    ...outboundTagOptions(
                      outboundTags.filter(Boolean),
                      availability?.outbounds,
                      t('disabled'),
                    ),
                  ]}
                />
              )}
            </FormField>

            <FormField
              name="balancerTag"
              label={t('pages.xray.ruleForm.balancerTag')}
              tooltip={t('pages.xray.ruleForm.balancerTagTooltip')}
            >
              {shared ? (
                <AutoComplete options={balancerTags.map((tag) => ({ value: tag }))} />
              ) : (
                <Select
                  options={[
                    { value: '', label: '(none)' },
                    ...outboundTagOptions(
                      balancerTags.filter(Boolean),
                      availability?.balancers,
                      t('disabled'),
                    ),
                  ]}
                />
              )}
            </FormField>

            <FormField
              name="webhookUrl"
              label={t('pages.xray.ruleForm.webhookUrl')}
              extra={t('pages.xray.ruleForm.webhookDesc')}
            >
              <Input placeholder="https://example.com/hook" />
            </FormField>
            {webhookUrl.trim() !== '' && (
              <>
                <FormField
                  name="webhookDeduplication"
                  label={t('pages.xray.ruleForm.webhookDeduplication')}
                  tooltip={t('pages.xray.ruleForm.webhookDeduplicationDesc')}
                >
                  <InputNumber
                    min={0}
                    max={4294967295}
                    precision={0}
                    suffix={t('pages.xray.seconds')}
                    style={{ width: '100%' }}
                  />
                </FormField>
                <FormField name="webhookHeaders" label={t('pages.inbounds.form.headers')}>
                  <HeaderMapEditor mode="v1" />
                </FormField>
              </>
            )}

            {formError && <Alert type="error" showIcon title={formError} />}
          </Form>
        </FormProvider>
      </Modal>
    </>
  );
}
