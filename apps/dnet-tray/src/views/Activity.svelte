<script lang="ts">
  import { onMount } from 'svelte';
  import type { AppState } from '../lib/app.svelte';
  import { en, fill } from '../lib/messages';
  import HelpActions from '../components/HelpActions.svelte';
  import { countKinds, eventTitle, filterActivity, isFiltering, kindOf, NO_FILTERS, pageOf, PAGE, partName, type Filters, type KindFilter, type WindowFilter } from '../lib/activity';
  import type { ActivityRow } from '../lib/app.svelte';
  import type { ComponentsView } from '../lib/model';

  let { app }: { app: AppState } = $props();

  const t = en.views.activity;
  const p = t.parts;
  /** The lamp for a part's state: what the service said, drawn, never decoration. */
  const lampOf: Record<ComponentsView['parts'][number]['state'], string> = {
    Unknown: '',
    Off: '',
    Starting: 'probe',
    Ok: 'ok',
    Degraded: 'warn',
    Blocked: 'warn',
    Failed: 'fail',
  };

  // The history: filtered, shown a page at a time (not one long scroll), and pausable so a list being read does not move.
  let filters = $state<Filters>({ ...NO_FILTERS });
  let pages = $state(1);
  let paused = $state(false);
  let frozen = $state<ActivityRow[]>([]);
  let partsOpen = $state(true);
  const source = $derived(paused ? frozen : app.activity);
  const counts = $derived(countKinds(source));
  const matching = $derived(filterActivity(source, filters, app.now));
  const shown = $derived(pageOf(matching, pages));
  const fresh = $derived(paused ? Math.max(0, app.activity.length - frozen.length) : 0);
  const f = t.filters;

  function setKind(kind: KindFilter): void {
    filters.kind = kind;
    pages = 1;
  }
  function setWindow(window: WindowFilter): void {
    filters.window = window;
    pages = 1;
  }
  function clearFilters(): void {
    filters = { ...NO_FILTERS };
    pages = 1;
  }
  function togglePause(): void {
    if (!paused) frozen = [...app.activity];
    paused = !paused;
  }

  let map = $state<ComponentsView | null>(null);
  let mapError = $state<string | null>(null);

  async function loadMap(): Promise<void> {
    try {
      map = await app.bridge.components();
      mapError = null;
    } catch (e) {
      // A map that could not be read is said so; it is not drawn as "no parts" and not as "fine".
      map = null;
      mapError = app.reason(e);
    }
  }

  // Read while this view is open and no longer: nothing runs while the window is hidden (ADR-0007 R2).
  onMount(() => {
    void loadMap();
    const timer = setInterval(() => void loadMap(), 5000);
    return () => clearInterval(timer);
  });

  function age(seconds: number): string {
    if (seconds < 60) return `${seconds} s`;
    if (seconds < 3600) return `${Math.floor(seconds / 60)} min`;
    return `${Math.floor(seconds / 3600)} h`;
  }

  function clock(ms: number): string {
    return new Date(ms).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', second: '2-digit' });
  }
</script>

<section class="view" aria-labelledby="activity-title">
  <h1 id="activity-title">{t.title}</h1>
  <p class="lede">{t.note}</p>

  <div class="cat-row">
    <h2 class="cat">{p.title}</h2>
    <button type="button" class="link" aria-expanded={partsOpen} aria-controls="parts-list" onclick={() => (partsOpen = !partsOpen)}>
      {partsOpen ? f.partsHide : f.partsShow}
    </button>
  </div>
  {#if !partsOpen}
    <!-- folded: the history below is what most visits are for -->
  {:else if mapError}
    <p class="notice" role="alert">{mapError}</p>
  {:else if map && !map.supported}
    <p class="notice" role="status">{p.unsupported}</p>
  {:else if map}
    <p class="hint">{p.note}</p>
    <ul class="panel parts" id="parts-list" aria-label={p.title}>
      {#each map.parts as part (part.kind + part.id)}
        {@const name = partName(part, app.snapshot?.paths.paths ?? [])}
        <li class="row part">
          <span class={`dot ${lampOf[part.state]}`} aria-hidden="true"></span>
          <span class="text">
            <strong class="title">{name || p.kinds[part.kind]}</strong>
            <span class="desc">{part.reason}</span>
            <span class="meta num">
              <span>{fill(p.for, { age: age(part.ageSeconds) })}</span>
              {#if part.latencyMs !== null}<span>{fill(p.latency, { ms: part.latencyMs })}</span>{/if}
              {#if part.lossPermille !== null}<span>{fill(p.loss, { percent: part.lossPermille / 10 })}</span>{/if}
              {#if part.restarts !== null && part.restarts > 0}<span>{fill(p.restarts, { count: part.restarts })}</span>{/if}
            </span>
          </span>
          <span class={`state ${part.state.toLowerCase()}`}>{p.states[part.state]}</span>
        </li>
      {/each}
    </ul>
  {/if}

  <div class="cat-row">
    <h2 class="cat">{p.log}</h2>
    <button type="button" class="link" aria-pressed={paused} onclick={togglePause}>
      {paused ? f.resume : f.pause}{#if paused && fresh > 0}<span class="num">, {fill(f.paused, { count: fresh })}</span>{/if}
    </button>
  </div>
  {#if source.length === 0}
    <div class="panel"><p class="empty row">{t.empty}</p></div>
  {:else}
    <div class="filterbar" role="search" aria-label={f.label}>
      <input class="input search" type="search" aria-label={f.search} placeholder={f.placeholder} bind:value={filters.text} oninput={() => (pages = 1)} />
      <div class="segmented" role="radiogroup" aria-label={f.label}>
        {#each ['all', 'problem', 'network', 'connection'] as const as kind (kind)}
          <label>
            <input type="radio" name="activity-kind" value={kind} checked={filters.kind === kind} onchange={() => setKind(kind)} />
            {f.kinds[kind]} <span class="num count">{counts[kind]}</span>
          </label>
        {/each}
      </div>
      <select class="input window" aria-label={f.window.label} value={filters.window} onchange={(e) => setWindow(e.currentTarget.value as WindowFilter)}>
        <option value="all">{f.window.all}</option>
        <option value="hour">{f.window.hour}</option>
        <option value="ten">{f.window.ten}</option>
      </select>
    </div>
    {#if matching.length === 0}
      <div class="panel">
        <p class="empty row">{f.none}</p>
        <div class="row"><button type="button" class="btn" onclick={clearFilters}>{f.clear}</button></div>
      </div>
    {:else}
      <!-- Newest first. Each line says what happened and why (principle 3); a bare "Reconnecting…" is not acceptable. -->
      <ol class="panel log">
        {#each shown as item (item.key)}
          <li class="row entry" data-kind={kindOf(item.event)}>
            {#if item.atMs === null}
              <span class="time num">{t.timeUnknown}</span>
            {:else}
              <time class="time num" datetime={new Date(item.atMs).toISOString()}>{clock(item.atMs)}</time>
            {/if}
            <span class="text">
              <strong class="title">{eventTitle(item.event)}</strong>
              <span class="desc">{item.because}</span>
            </span>
          </li>
        {/each}
      </ol>
      <div class="pager">
        <span class="num">{fill(f.showing, { shown: shown.length, total: matching.length })}</span>
        {#if shown.length < matching.length}
          <button type="button" class="btn" onclick={() => (pages += 1)}>{fill(f.more, { count: Math.min(PAGE, matching.length - shown.length) })}</button>
        {/if}
        {#if isFiltering(filters)}
          <button type="button" class="link" onclick={clearFilters}>{f.clear}</button>
        {/if}
      </div>
    {/if}
  {/if}

  <HelpActions {app} quiet />
</section>

<style>
  .cat-row {
    display: flex;
    align-items: baseline;
    justify-content: space-between;
    gap: var(--s-3);
  }

  .link {
    padding: var(--s-1) var(--s-2);
    border: 0;
    border-radius: var(--r-ctl);
    background: transparent;
    color: var(--c-text-2);
    font: 500 var(--fs-sm) / 1 var(--font-ui);
    cursor: pointer;
  }

  .link:hover {
    color: var(--c-text);
    background: var(--c-card);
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

  .window {
    flex: none;
  }

  .count {
    margin-left: var(--s-1);
    color: var(--c-text-3);
    font-size: var(--fs-xs);
  }

  .pager {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--s-3);
    margin-top: var(--s-3);
    color: var(--c-text-3);
    font-size: var(--fs-sm);
  }

  .entry[data-kind='problem'] .title {
    color: var(--c-warn);
  }

  .hint {
    color: var(--c-text-2);
    font-size: var(--fs-sm);
  }

  .part {
    align-items: flex-start;
  }

  .part .dot {
    margin-top: var(--s-2);
  }

  .part .meta {
    display: flex;
    flex-wrap: wrap;
    column-gap: var(--s-4);
    color: var(--c-text-3);
    font-size: var(--fs-sm);
  }

  /* The state in words, in its lamp colour; the dot beside it repeats it, and neither is the only sign. */
  .state {
    flex: none;
    font-weight: 600;
    font-size: var(--fs-sm);
  }

  .state.ok {
    color: var(--c-ok);
  }

  .state.degraded,
  .state.blocked {
    color: var(--c-warn);
  }

  .state.failed {
    color: var(--c-fail);
  }

  .entry {
    align-items: flex-start;
    justify-content: flex-start;
    gap: var(--s-4);
  }

  .entry .time {
    flex: none;
    min-width: 6.5em;
    color: var(--c-text-3);
    font-size: var(--fs-sm);
    padding-top: 2px;
  }
</style>
