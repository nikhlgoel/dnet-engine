/**
 * The pure helpers behind the Activity and Rules filters, and the plain-words check of a typed rule. They decide
 * which items a person sees and what is said about a mistake, so the cases are the ones a person will actually hit.
 */
import { describe, expect, it } from 'vitest';
import {
  NO_FILTERS,
  PAGE,
  countKinds,
  filterActivity,
  isFiltering,
  kindOf,
  pageOf,
  windowMs,
} from '../src/lib/activity';
import { NO_RULE_FILTERS, actionGroup, filterRules, isFilteringRules, valueProblem } from '../src/lib/rules';
import type { ActivityItem, RuleView } from '../src/lib/model';

const item = (event: string, because: string, atMs: number): ActivityItem => ({ seq: null, event, because, atMs });

describe('Activity: sorting events into piles', () => {
  it('puts a failure in problems, a path change in network and the rest in connection', () => {
    expect(kindOf('EndpointUnreachable')).toBe('problem');
    expect(kindOf('PathChanged')).toBe('network');
    expect(kindOf('Connected')).toBe('connection');
    // A problem wins over a network word: "path lost" is a problem first.
    expect(kindOf('PathLost')).toBe('problem');
  });

  it('counts each pile before the other filters, so a number on a button is a promise', () => {
    const items = [item('Connected', '', 1), item('PathChanged', '', 2), item('CoreFailed', '', 3), item('CoreFailed', '', 4)];
    expect(countKinds(items)).toEqual({ all: 4, problem: 2, network: 1, connection: 1 });
  });
});

describe('Activity: filtering', () => {
  const now = 10 * 60 * 60_000;
  const items = [
    item('Connected', 'you asked', now - 1_000),
    item('EndpointUnreachable', 'no answer from the server', now - 5 * 60_000),
    item('PathChanged', 'Wi-Fi came up', now - 30 * 60_000),
    item('CoreFailed', 'exited', now - 3 * 60 * 60_000),
  ];

  it('with no filter returns everything in the order given', () => {
    expect(filterActivity(items, NO_FILTERS, now)).toEqual(items);
    expect(isFiltering(NO_FILTERS)).toBe(false);
  });

  it('keeps only the pile asked for', () => {
    const got = filterActivity(items, { ...NO_FILTERS, kind: 'problem' }, now).map((i) => i.event);
    expect(got).toEqual(['EndpointUnreachable', 'CoreFailed']);
  });

  it('keeps only what is inside the time window', () => {
    expect(filterActivity(items, { ...NO_FILTERS, window: 'ten' }, now)).toHaveLength(2);
    expect(filterActivity(items, { ...NO_FILTERS, window: 'hour' }, now)).toHaveLength(3);
    expect(windowMs('all')).toBe(Number.POSITIVE_INFINITY);
  });

  it('matches typed text against the name and the reason, ignoring case and extra spaces', () => {
    const got = filterActivity(items, { ...NO_FILTERS, text: '  WI-FI   came ' }, now);
    expect(got.map((i) => i.event)).toEqual(['PathChanged']);
    expect(isFiltering({ ...NO_FILTERS, text: 'x' })).toBe(true);
    expect(isFiltering({ ...NO_FILTERS, text: '   ' })).toBe(false);
  });

  it('combines the filters: all of them must pass', () => {
    const f = { kind: 'problem' as const, window: 'ten' as const, text: 'server' };
    expect(filterActivity(items, f, now).map((i) => i.event)).toEqual(['EndpointUnreachable']);
  });

  it('shows a screenful at first and a screenful more each time, never less than one', () => {
    const many = Array.from({ length: PAGE * 2 + 3 }, (_, i) => i);
    expect(pageOf(many, 1)).toHaveLength(PAGE);
    expect(pageOf(many, 2)).toHaveLength(PAGE * 2);
    expect(pageOf(many, 9)).toHaveLength(many.length);
    expect(pageOf(many, 0)).toHaveLength(PAGE);
  });
});

const rule = (value: string, action: string, builtin: boolean, kind = 'DomainSuffix'): RuleView =>
  ({ value, action, builtin, kind, id: value }) as unknown as RuleView;

describe('Rules: filtering', () => {
  const rules = [
    rule('example.com', 'Tunnel', false),
    rule('bank.example', 'Bypass', false),
    rule('10.0.0.0/8', 'Bypass', true, 'IpCidr'),
    rule('captive.example', 'Block', true),
  ];

  it("groups the service's action words into three piles without changing them", () => {
    expect(actionGroup('Tunnel')).toBe('tunnel');
    expect(actionGroup('Direct')).toBe('bypass');
    expect(actionGroup('Block')).toBe('other');
  });

  it('with no filter returns every rule', () => {
    expect(filterRules(rules, NO_RULE_FILTERS)).toHaveLength(4);
    expect(isFilteringRules(NO_RULE_FILTERS)).toBe(false);
  });

  it('separates the rules a person added from the ones that come with the program', () => {
    expect(filterRules(rules, { ...NO_RULE_FILTERS, origin: 'mine' }).map((r) => r.value)).toEqual(['example.com', 'bank.example']);
    expect(filterRules(rules, { ...NO_RULE_FILTERS, origin: 'builtin' })).toHaveLength(2);
  });

  it('matches text against the value, the kind and the action', () => {
    expect(filterRules(rules, { ...NO_RULE_FILTERS, text: 'cidr' }).map((r) => r.value)).toEqual(['10.0.0.0/8']);
    expect(filterRules(rules, { ...NO_RULE_FILTERS, text: 'BANK' })).toHaveLength(1);
  });
});

describe('Rules: what is said about a value that cannot be a rule', () => {
  it('says nothing while nothing is typed', () => {
    expect(valueProblem('domain', '')).toBeNull();
    expect(valueProblem('ip_cidr', '   ')).toBeNull();
  });

  it('accepts good names, wildcards and a single-label suffix', () => {
    expect(valueProblem('domain', 'www.example.com')).toBeNull();
    expect(valueProblem('domain_suffix', '*.example.com')).toBeNull();
    expect(valueProblem('domain_suffix', 'local')).toBeNull();
  });

  it('names the mistake a person is likely to make', () => {
    expect(valueProblem('domain', 'https://example.com')).toBe('scheme');
    expect(valueProblem('domain', 'example.com/path')).toBe('path');
    expect(valueProblem('domain', 'two words.com')).toBe('space');
    expect(valueProblem('domain', 'bad_name.com')).toBe('domain');
  });

  it('checks ranges: an address alone, a bad octet, a prefix that is too long', () => {
    expect(valueProblem('ip_cidr', '198.51.100.0/24')).toBeNull();
    expect(valueProblem('ip_cidr', '2001:db8::/32')).toBeNull();
    expect(valueProblem('ip_cidr', '198.51.100.7')).toBe('plainAddress');
    expect(valueProblem('ip_cidr', '300.1.1.1/24')).toBe('range');
    expect(valueProblem('ip_cidr', '10.0.0.0/33')).toBe('prefix');
    expect(valueProblem('ip_cidr', '10.0.0.0/x')).toBe('prefix');
    expect(valueProblem('ip_cidr', 'example.com')).toBe('range');
  });
});

describe('Rules: a program is named by its whole path (T256)', () => {
  it('takes a full path, with spaces and with the quotes Explorer adds', () => {
    expect(valueProblem('application', 'C:\\Program Files\\Parsec\\parsecd.exe')).toBeNull();
    expect(valueProblem('application', '"D:\\Games\\a b\\game.EXE"')).toBeNull();
  });

  it('refuses a bare file name or a folder, which would never match', () => {
    expect(valueProblem('application', 'parsecd.exe')).toBe('programPath');
    expect(valueProblem('application', 'C:\\Games')).toBe('programPath');
  });
});
