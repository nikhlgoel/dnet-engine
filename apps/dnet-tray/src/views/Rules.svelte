<script lang="ts">
  import { onMount } from 'svelte';
  import type { AppState } from '../lib/app.svelte';
  import DisconnectNote from '../components/DisconnectNote.svelte';
  import PendingChanges from '../components/PendingChanges.svelte';
  import { en, fill } from '../lib/messages';
  import type { RuleView } from '../lib/model';
  import type { NewRuleInput } from '../lib/bridge';
  import { cleanValue, EXAMPLE, filterRules, isFilteringRules, NO_RULE_FILTERS, valueProblem, type ActionFilter, type OriginFilter, type RuleFilters } from '../lib/rules';

  let { app }: { app: AppState } = $props();

  const t = en.views.rules;
  let rules = $state<RuleView[]>([]);
  let error = $state<string | null>(null);
  let changeError = $state<string | null>(null);
  let kind = $state<NewRuleInput['kind']>('domain_suffix');
  let value = $state('');
  let action = $state<NewRuleInput['action']>('tunnel');
  let busy = $state(false);
  /** A rule this view asked for waits for the person's approval (T160); how many times it has asked. */
  let held = $state(false);
  let asked = $state(0);

  const connected = $derived(app.tunnelUp);

  async function load(): Promise<void> {
    try {
      rules = (await app.bridge.rules()).rules;
      error = null;
    } catch (e) {
      error = app.reason(e);
    }
  }

  onMount(load);

  function describe(rule: RuleView): string {
    return t.describe[rule.kind].replace('{value}', rule.value);
  }

  async function add(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    busy = true;
    const outcome = await app.bridge.addRule({ kind, value: cleanValue(kind, value), action });
    busy = false;
    // A rule held for approval was not refused: it waits in the list above (T160).
    const waits = !outcome.ok && outcome.code === 'ApprovalRequired';
    changeError = outcome.ok || waits ? null : outcome.reason;
    held = waits;
    if (waits) asked += 1;
    if (outcome.ok || waits) value = '';
    if (outcome.ok) await load();
  }

  /** A waiting change was approved or dropped in the list: the rules are read again. */
  async function settled(): Promise<void> {
    held = false;
    await load();
  }

  async function remove(rule: RuleView): Promise<void> {
    const outcome = await app.bridge.removeRule(rule.id);
    changeError = outcome.ok ? null : outcome.reason;
    if (outcome.ok) await load();
  }

  const own = $derived(rules.filter((r) => !r.builtin));
  const builtin = $derived(rules.filter((r) => r.builtin));

  // A filter over the list, and a plain-words check of what is being typed (the service still decides what is valid).
  let filters = $state<RuleFilters>({ ...NO_RULE_FILTERS });
  const f = t.filters;
  const visible = $derived(filterRules([...own, ...builtin], filters));
  const problem = $derived(valueProblem(kind, value));
  const showProblem = $derived(problem === null ? '' : t.problems[problem]);
</script>

<section class="view" aria-labelledby="rules-title">
  <h1 id="rules-title">{t.title}</h1>
  <p class="lede">{t.explainer}</p>

  <PendingChanges {app} {asked} onsettled={settled} />

  {#if held}
    <p class="notice" role="status">{t.held}</p>
  {/if}
  {#if error}
    <p class="notice" role="alert">{error}</p>
  {:else}
    <h2 class="cat">{t.add}</h2>
    <form class="card add" onsubmit={add}>
      <div class="fields">
        <label>
          {t.match}
          <select class="input" bind:value={kind} disabled={connected || busy}>
            <option value="domain_suffix">{t.matchSuffix}</option>
            <option value="domain">{t.matchDomain}</option>
            <option value="ip_cidr">{t.matchCidr}</option>
            <option value="application">{t.matchProgram}</option>
          </select>
        </label>
        <label>
          {kind === 'application' ? t.programFile : t.value}
          <input class="input" type="text" autocomplete="off" spellcheck="false" placeholder={EXAMPLE[kind]} aria-invalid={problem !== null} aria-describedby={problem !== null ? 'rule-problem' : undefined} bind:value disabled={connected || busy} />
        </label>
        <label>
          {t.sendIt}
          <select class="input" bind:value={action} disabled={connected || busy}>
            <option value="tunnel">{t.tunnel}</option>
            <option value="bypass">{t.bypass}</option>
          </select>
        </label>
        <button type="submit" class="btn primary" disabled={connected || busy || value.trim() === '' || problem !== null}>{t.addButton}</button>
      </div>
      {#if problem !== null}
        <p id="rule-problem" class="help-line problem" role="status">{showProblem}</p>
      {:else}
        <p class="help-line">{kind === 'application' ? t.programHelp : t.valueHelp}</p>
      {/if}
      {#if connected}
        <DisconnectNote {app} />
      {:else}
        <p class="help-line">{t.appliesNext}</p>
      {/if}
      {#if changeError}
        <p class="notice" role="alert">{changeError}</p>
      {/if}
    </form>

    <h2 class="cat">{t.listTitle}</h2>
    {#if own.length === 0}
      <p class="empty">{t.empty}</p>
    {/if}

    <div class="filterbar" role="search" aria-label={f.label}>
      <input class="input search" type="search" aria-label={f.search} placeholder={f.placeholder} bind:value={filters.text} />
      <div class="segmented" role="radiogroup" aria-label={f.label}>
        {#each ['all', 'mine', 'builtin'] as const as origin (origin)}
          <label>
            <input type="radio" name="rule-origin" value={origin} checked={filters.origin === origin} onchange={() => (filters.origin = origin as OriginFilter)} />
            {f.origin[origin]}
          </label>
        {/each}
      </div>
      <select class="input action" aria-label={f.action.label} value={filters.action} onchange={(e) => (filters.action = e.currentTarget.value as ActionFilter)}>
        {#each ['all', 'tunnel', 'bypass', 'other'] as const as a (a)}
          <option value={a}>{f.action[a]}</option>
        {/each}
      </select>
      <span class="num count">{fill(f.showing, { shown: visible.length, total: rules.length })}</span>
      {#if isFilteringRules(filters)}
        <button type="button" class="btn" onclick={() => (filters = { ...NO_RULE_FILTERS })}>{f.clear}</button>
      {/if}
    </div>

    <div class="panel">
      {#if visible.length === 0}
        <p class="empty row">{f.none}</p>
      {/if}
      <table class:hidden={visible.length === 0}>
        <thead>
          <tr>
            <th>{t.precedence}</th>
            <th>{t.matches}</th>
            <th>{t.action}</th>
            <th>{t.kind}</th>
            <th><span class="sr-only">{t.origin}</span></th>
          </tr>
        </thead>
        <tbody>
          {#each visible as rule (rule.id)}
            <tr>
              <td class="num order">{rule.precedence}</td>
              <td class="match">{describe(rule)}</td>
              <td>{rule.action}</td>
              <!-- Best-effort is said in the row itself, not in a tooltip (Principle VI). -->
              <td class:best={rule.reliability === 'BestEffort'}>
                {rule.reliability === 'BestEffort' ? t.bestEffort : t.reliable}
              </td>
              <td class="dim end">
                {#if rule.builtin}
                  {t.builtin}
                {:else}
                  <button
                    type="button"
                    class="btn"
                    disabled={connected}
                    aria-label={t.removeLabel.replace('{value}', rule.value)}
                    onclick={() => remove(rule)}>{t.remove}</button
                  >
                {/if}
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
    <p class="help-line">{t.bestEffortNote}</p>
  {/if}
</section>

<style>
  table {
    width: 100%;
    border-collapse: collapse;
    font-size: var(--fs-sm);
  }

  th,
  td {
    text-align: left;
    padding: var(--s-3) var(--s-4);
    border-top: 1px solid var(--c-line);
    vertical-align: middle;
  }

  thead th {
    color: var(--c-text-3);
    font-weight: 500;
    font-size: var(--fs-xs);
    border-top: 0;
  }

  .order {
    width: 1%;
    white-space: nowrap;
  }

  .end {
    text-align: right;
  }

  .best {
    font-weight: 600;
  }

  /* Name, value, where it goes, and the button, on one line; two by two in a narrow window. */
  .fields {
    display: grid;
    /* The lists are as wide as their longest words; the address takes what is left. */
    grid-template-columns: auto minmax(0, 1fr) auto auto;
    gap: var(--s-3);
    align-items: end;
  }

  .fields input {
    width: 100%;
    min-width: 0;
  }

  .fields label {
    display: grid;
    gap: var(--s-1);
    font-size: var(--fs-sm);
    font-weight: 500;
  }

  @media (max-width: 720px) {
    .fields {
      grid-template-columns: 1fr 1fr;
    }
  }

  .match {
    overflow-wrap: anywhere;
  }

  .problem {
    color: var(--c-warn);
  }

  .filterbar {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--s-3);
    margin-bottom: var(--s-3);
  }

  .search {
    flex: 1 1 14ch;
    min-width: 12ch;
  }

  .count {
    color: var(--c-text-3);
    font-size: var(--fs-sm);
  }

  table.hidden {
    display: none;
  }

  .dim,
  .help-line {
    color: var(--c-text-2);
    font-size: var(--fs-sm);
  }
</style>
