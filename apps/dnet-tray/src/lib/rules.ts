/**
 * Helpers for the Rules page (pure, no DOM): a filter over the rules, and a plain-words check of what a person typed
 * before it is sent. The service still decides what is valid; this only saves a round trip and says what is wrong in
 * words a person can act on. A value this refuses is never sent, and a value this accepts is still checked by the service.
 */
import type { RuleView } from './model';

export type OriginFilter = 'all' | 'mine' | 'builtin';
export type ActionFilter = 'all' | 'tunnel' | 'bypass' | 'other';

export interface RuleFilters {
  origin: OriginFilter;
  action: ActionFilter;
  text: string;
}

export const NO_RULE_FILTERS: RuleFilters = { origin: 'all', action: 'all', text: '' };

export function isFilteringRules(f: RuleFilters): boolean {
  return f.origin !== 'all' || f.action !== 'all' || f.text.trim() !== '';
}

/** Which of the three groups a rule's action belongs to. The service's words for an action are shown as they are. */
export function actionGroup(action: string): Exclude<ActionFilter, 'all'> {
  const a = action.toLowerCase();
  if (a.includes('tunnel')) return 'tunnel';
  if (a.includes('bypass') || a.includes('direct')) return 'bypass';
  return 'other';
}

export function filterRules(rules: readonly RuleView[], f: RuleFilters): RuleView[] {
  const needle = f.text.trim().toLowerCase();
  return rules.filter((r) => {
    if (f.origin === 'mine' && r.builtin) return false;
    if (f.origin === 'builtin' && !r.builtin) return false;
    if (f.action !== 'all' && actionGroup(r.action) !== f.action) return false;
    if (needle === '') return true;
    return `${r.value} ${r.kind} ${r.action}`.toLowerCase().includes(needle);
  });
}

export type RuleKindInput = 'domain' | 'domain_suffix' | 'ip_cidr' | 'application';

/** What would be wrong with `value` as this kind of rule, in the window's words, or `null` when nothing is. */
export type ValueProblem = 'scheme' | 'path' | 'space' | 'domain' | 'range' | 'prefix' | 'plainAddress' | 'programPath' | null;

const LABEL = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/i;

/** What is sent: trimmed, and for a program without the quotes Explorer's "Copy as path" puts round it (T256). */
export function cleanValue(kind: RuleKindInput, raw: string): string {
  const value = raw.trim();
  return kind === 'application' ? value.replace(/^"(.*)"$/, '$1').trim() : value;
}

export function valueProblem(kind: RuleKindInput, raw: string): ValueProblem {
  const value = cleanValue(kind, raw);
  if (value === '') return null; // nothing typed yet is not a mistake
  // A program is matched by its whole path, which may hold spaces; a bare name would never match.
  if (kind === 'application') return /^[a-z]:\\(.+\\)?[^\\]+\.exe$/i.test(value) ? null : 'programPath';
  if (/\s/.test(value)) return 'space';
  if (kind === 'ip_cidr') {
    if (!value.includes('/')) return /^[0-9a-f.:]+$/i.test(value) ? 'plainAddress' : 'range';
    const [address = '', prefix = ''] = value.split('/');
    if (!/^\d{1,3}$/.test(prefix) && !/^\d{1,3}$/.test(prefix.trim())) return 'prefix';
    const bits = Number(prefix);
    if (address.includes(':')) {
      return /^[0-9a-f:.]+$/i.test(address) && bits >= 0 && bits <= 128 ? null : 'range';
    }
    const parts = address.split('.');
    const octets = parts.length === 4 && parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) <= 255);
    if (!octets) return 'range';
    return bits >= 0 && bits <= 32 ? null : 'prefix';
  }
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(value)) return 'scheme';
  if (/[/?#]/.test(value)) return 'path';
  const name = value.replace(/^\*\./, '').replace(/\.$/, '');
  const labels = name.split('.');
  if (labels.length < 2 && kind === 'domain_suffix' && labels[0] !== '' && LABEL.test(labels[0] ?? '')) return null;
  return labels.every((l) => LABEL.test(l)) && name.length <= 253 ? null : 'domain';
}

/** An example of what to type for each kind, shown as the field's placeholder. */
export const EXAMPLE: Record<RuleKindInput, string> = {
  domain_suffix: 'example.com',
  domain: 'www.example.com',
  ip_cidr: '198.51.100.0/24',
  application: 'C:\\Program Files\\App\\app.exe',
};
