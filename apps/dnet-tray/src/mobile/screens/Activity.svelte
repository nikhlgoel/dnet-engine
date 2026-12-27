<script lang="ts">
  import Icon, { type IconName } from '../../components/Icon.svelte';
  import { plain } from '../../lib/sanitize';
  import { amount, dayKey, lasted, type Phone } from '../phone.svelte';
  import type { Entry } from '../types';
  import { fill, w } from '../words';

  let { app }: { app: Phone } = $props();

  type Group = 'connection' | 'problem' | 'blocking' | 'change';
  const groups: Record<string, Group> = { connected: 'connection', back: 'connection', off: 'connection', paused: 'connection', network: 'connection', failed: 'problem', lost: 'problem', revoked: 'problem', blocking: 'blocking' };
  const icons: Record<string, IconName> = { connected: 'shield', back: 'shield', off: 'power', paused: 'power', network: 'signal', failed: 'alert', lost: 'alert', revoked: 'alert', blocking: 'ban', update: 'download' };
  const groupOf = (e: Entry): Group => groups[e.kind] ?? 'change';

  let filter = $state<'all' | Group>('all');
  const shown = $derived(app.state.activity.filter((e) => filter === 'all' || groupOf(e) === filter));

  const days = $derived.by(() => {
    const out: Array<{ key: string; title: string; entries: Entry[] }> = [];
    const today = dayKey(Date.now());
    const yesterday = dayKey(Date.now() - 86_400_000);
    for (const entry of shown) {
      const key = dayKey(entry.at);
      let day = out[out.length - 1];
      if (day?.key !== key) {
        const title = key === today ? w.activity.today : key === yesterday ? w.activity.yesterday : new Date(entry.at).toLocaleDateString(undefined, { weekday: 'long', day: 'numeric', month: 'short' });
        day = { key, title, entries: [] };
        out.push(day);
      }
      day.entries.push(entry);
    }
    return out;
  });

  const most = $derived(Math.max(1, ...app.state.usage.map((d) => d.down + d.up)));
  const weekday = (key: string) => (key === dayKey(Date.now()) ? w.activity.today : new Date(`${key}T12:00:00`).toLocaleDateString(undefined, { weekday: 'short' }));
  const time = (at: number) => new Date(at).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' });

  /** What the app counted, put into a sentence. */
  function figures(e: Entry): string {
    if (e.names !== undefined) return fill(w.activity.names, { names: e.names.toLocaleString() });
    if (e.seconds === undefined) return '';
    if (e.kind === 'off' || e.kind === 'revoked') return fill(w.activity.lasted, { time: lasted(e.seconds), down: amount(e.down ?? 0), up: amount(e.up ?? 0) });
    return fill(e.kind === 'back' ? w.activity.away : w.activity.took, { time: lasted(e.seconds) });
  }

  async function report() {
    const text = await app.run<string>('report');
    if (text) await app.run('share', { text });
  }
</script>

<div class="page docked">
  <h1>{w.activity.title}</h1>

  {#if app.state.usage.length}
    <section class="plate" aria-label={w.activity.usage}>
      <h2>{w.activity.usage}</h2>
      <ul class="usage">
        {#each app.state.usage as day (day.day)}
          <li>
            <span class="day">{weekday(day.day)}</span>
            <span class="track" aria-hidden="true"><span class="bar" style:width="{Math.max(1, ((day.down + day.up) / most) * 100)}%"></span></span>
            <span class="num">{amount(day.down + day.up)}</span>
          </li>
        {/each}
      </ul>
    </section>
  {/if}

  <div class="chips" role="group" aria-label={w.activity.filter}>
    {#each ['all', 'connection', 'problem', 'blocking', 'change'] as const as kind (kind)}
      <button class="chip" aria-pressed={filter === kind} onclick={() => (filter = kind)}>{w.activity.filters[kind]}</button>
    {/each}
  </div>

  {#if app.state.activity.length === 0}
    <p class="say">{w.activity.none}</p>
  {:else if shown.length === 0}
    <p class="say">{w.activity.noneOfKind}</p>
  {:else}
    {#each days as day (day.key)}
      <section class="group">
        <h2>{day.title}</h2>
        <ul>
          {#each day.entries as entry, i (i)}
            <li class="entry" data-group={groupOf(entry)}>
              <span class="tile"><Icon name={icons[entry.kind] ?? 'sliders'} size={18} /></span>
              <span class="text">
                <b>{plain(entry.title, 120)}</b>
                {#if entry.detail}<span>{plain(entry.detail, 400)}</span>{/if}
                {#if figures(entry)}<span>{figures(entry)}</span>{/if}
              </span>
              <span class="when num">{time(entry.at)}</span>
            </li>
          {/each}
        </ul>
      </section>
    {/each}
  {/if}
  <div class="grow"></div>
  {#if app.problem}<p class="problem" role="alert">{app.problem}</p>{/if}
  <div class="stack center">
    <button class="btn" onclick={report}>{w.activity.report}</button>
    {#if app.state.activity.length}<button class="linkish" onclick={() => void app.run('clear_activity')}>{w.activity.clear}</button>{/if}
  </div>
</div>

<style>
  .usage {
    display: flex;
    flex-direction: column;
    gap: var(--s-2);
    padding: 0;
    list-style: none;
  }

  .usage li {
    display: grid;
    grid-template-columns: var(--s-7) 1fr auto;
    align-items: center;
    gap: var(--s-3);
    font-size: var(--fs-sm);
  }

  .day {
    color: var(--c-text-3);
  }

  .bar {
    display: block;
    height: var(--bar-h);
    border-radius: 0 var(--r-ctl) var(--r-ctl) 0;
    background: var(--c-accent);
  }

  .chips {
    display: flex;
    flex-wrap: wrap;
    gap: var(--s-2);
  }

  .chip {
    min-height: var(--hit);
    padding: 0 var(--s-4);
    border: 1px solid var(--c-line-strong);
    border-radius: var(--r-pill);
    background: var(--c-card);
    color: var(--c-text-2);
    transition:
      background var(--dur-2) var(--ease),
      color var(--dur-2) var(--ease);
  }

  .chip[aria-pressed='true'] {
    border-color: var(--c-paper);
    background: var(--c-paper);
    color: var(--c-on-paper);
  }

  .entry {
    display: flex;
    align-items: flex-start;
    gap: var(--s-3);
    padding: var(--s-3) var(--s-4);
  }

  .entry[data-group='problem'] .tile {
    background: var(--c-fail-bg);
    color: var(--c-fail);
  }

  .text {
    flex: 1;
    min-width: 0;
    overflow-wrap: anywhere;
  }

  .text b {
    display: block;
    font-weight: 600;
  }

  .text span {
    display: block;
    font-size: var(--fs-sm);
    color: var(--c-text-3);
  }

  .when {
    font-size: var(--fs-sm);
    color: var(--c-text-3);
    white-space: nowrap;
  }
</style>
