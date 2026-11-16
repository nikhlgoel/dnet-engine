/**
 * Sorting what happened into piles a person can filter by (pure, no DOM). The service's event names are the service's;
 * this only decides which pile a name belongs to, and the filters on top of it never change a word that is shown.
 */
import type { ActivityItem } from './model';

export type ActivityKind = 'problem' | 'network' | 'connection';
export type KindFilter = 'all' | ActivityKind;
export type WindowFilter = 'all' | 'hour' | 'ten';

/** A name that says something went wrong or was refused or stopped. */
const PROBLEM = /fail|block|unreach|error|refus|drop|lost|stopp|crash|reject|denied|expired|invalid/i;
/** A name that is about the networks the computer has, rather than the connection made over them. */
const NETWORK = /path|network|adapter|wifi|interface|cable|portal|route/i;

export function kindOf(event: string): ActivityKind {
  if (PROBLEM.test(event)) return 'problem';
  if (NETWORK.test(event)) return 'network';
  return 'connection';
}

/** Milliseconds a time window reaches back; `Infinity` for the whole session. */
export function windowMs(window: WindowFilter): number {
  return window === 'ten' ? 10 * 60_000 : window === 'hour' ? 60 * 60_000 : Number.POSITIVE_INFINITY;
}

export interface Filters {
  kind: KindFilter;
  window: WindowFilter;
  /** Matched against the event name and its reason, ignoring case and extra spaces. */
  text: string;
}

export const NO_FILTERS: Filters = { kind: 'all', window: 'all', text: '' };

export function isFiltering(f: Filters): boolean {
  return f.kind !== 'all' || f.window !== 'all' || f.text.trim() !== '';
}

/** The items that pass every filter, in the order given (newest first stays newest first). */
export function filterActivity(items: readonly ActivityItem[], f: Filters, now: number): ActivityItem[] {
  const needle = f.text.trim().toLowerCase().replace(/\s+/g, ' ');
  const oldest = now - windowMs(f.window);
  return items.filter((item) => {
    if (f.kind !== 'all' && kindOf(item.event) !== f.kind) return false;
    if (item.atMs < oldest) return false;
    if (needle === '') return true;
    return `${item.event} ${item.because}`.toLowerCase().replace(/\s+/g, ' ').includes(needle);
  });
}

/** How many items each pile has, for the labels of the filter (counted before the other filters, so a number is a promise). */
export function countKinds(items: readonly ActivityItem[]): Record<KindFilter, number> {
  const counts: Record<KindFilter, number> = { all: items.length, problem: 0, network: 0, connection: 0 };
  for (const item of items) counts[kindOf(item.event)] += 1;
  return counts;
}

/** How many to show at first and each time more is asked for: a screenful, not a scroll. */
export const PAGE = 20;

export function pageOf<T>(items: readonly T[], pages: number): T[] {
  return items.slice(0, Math.max(1, pages) * PAGE);
}
