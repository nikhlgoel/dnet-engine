<script lang="ts">
  import { onMount } from 'svelte';
  import type { AppState } from '../lib/app.svelte';
  import { copyText } from '../lib/clipboard';
  import { en, fill } from '../lib/messages';
  import { WATCHERS, type SignalLevel, type SignalView } from '../lib/model';

  let { app }: { app: AppState } = $props();

  const t = en.views.notices;
  /** The lamp for a level: what was seen, drawn; never decoration, and the words beside it say the same. */
  const lampOf: Record<SignalLevel, string> = { Info: '', Notice: 'warn', Warning: 'warn', Critical: 'fail' };
  let copied = $state<number | null>(null);

  // The ones that were new when this page opened keep their mark while it is open; they are marked seen on leaving.
  let newOnArrival = $state<Set<number>>(new Set());

  // What notices is only worth trusting if it is working: any watcher that is not running is said before anything else.
  const notWorking = $derived((app.signals?.watchers ?? []).filter((w) => w.state !== 'Running'));
  // All clear only when every one of the three is listed and running: a reply that leaves one out says nothing about it.
  const allRunning = $derived(
    app.signals !== null && WATCHERS.every((id) => app.signals?.watchers.some((w) => w.watcher === id && w.state === 'Running')),
  );

  /** The page showed the list (a failed read shows an error and no list): only then is anything on it "seen". */
  const shown = (): boolean => app.signalsError === null && app.signals !== null && app.signals.supported;

  onMount(() => {
    void app.refreshSignals().then(() => {
      if (!shown()) return;
      newOnArrival = new Set((app.signals?.signals ?? []).filter((s) => app.isUnseen(s.lastAtUnixMs)).map((s) => s.id));
      app.markSignalsSeen();
    });
    return () => {
      if (shown()) app.markSignalsSeen();
    };
  });

  function clock(ms: number): string {
    return new Date(ms).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'medium' });
  }

  /** The record as plain lines: what a person would paste into a report. Nothing here was sent anywhere. */
  function asText(s: SignalView): string {
    return [
      `${t.kinds[s.kind]} (${t.levels[s.level]})`,
      s.title,
      `${t.first}: ${clock(s.firstAtUnixMs)}`,
      `${t.last}: ${clock(s.lastAtUnixMs)}`,
      ...s.facts.map((f) => `${f.label}: ${f.value}`),
    ].join('\n');
  }

  async function copy(s: SignalView): Promise<void> {
    if (await copyText(asText(s))) {
      copied = s.id;
      setTimeout(() => {
        if (copied === s.id) copied = null;
      }, 2000);
    }
  }
</script>

<section class="view" aria-labelledby="notices-title">
  <h1 id="notices-title">{t.title}</h1>
  <p class="lede">{t.note}</p>

  {#if app.signalsError}
    <p class="notice" role="alert">{app.signalsError}</p>
  {:else if app.signals && !app.signals.supported}
    <p class="notice" role="status">{t.unsupported}</p>
  {:else if app.signals && app.signals.signals.length === 0}
    {#each notWorking as w (w.watcher)}
      <p class="notice" role="status">{t.watchers[w.watcher]}: {t.watcherStates[w.state]}{w.note ? ` (${w.note})` : ''}.</p>
    {/each}
    <p class="hint" role="status">{allRunning ? t.none : t.noneButBlind}</p>
  {:else if app.signals}
    {#each notWorking as w (w.watcher)}
      <p class="notice" role="status">{t.watchers[w.watcher]}: {t.watcherStates[w.state]}{w.note ? ` (${w.note})` : ''}.</p>
    {/each}
    <ul class="panel" aria-label={t.title}>
      {#each app.signals.signals as s (s.id)}
        <li class="row item">
          <span class={`dot ${lampOf[s.level]}`} aria-hidden="true"></span>
          <span class="text">
            <strong class="title">
              {s.title}
              {#if newOnArrival.has(s.id)}<span class="fresh">{fill(t.unseen, { count: 1 })}</span>{/if}
            </strong>
            <span class="meta num">
              <span>{t.levels[s.level]}</span><span>{t.kinds[s.kind]}</span><span>{clock(s.lastAtUnixMs)}</span>
              {#if s.count > 1}<span>{fill(t.seenTimes, { count: s.count })}</span>{/if}
            </span>
            <details>
              <summary>{t.details}</summary>
              <dl class="facts">
                <dt>{t.first}</dt>
                <dd class="num">{clock(s.firstAtUnixMs)}</dd>
                <dt>{t.last}</dt>
                <dd class="num">{clock(s.lastAtUnixMs)}</dd>
                {#each s.facts as f, i (i)}
                  <dt>{f.label}</dt>
                  <dd class="num">{f.value}</dd>
                {/each}
              </dl>
              <button type="button" class="btn" onclick={() => void copy(s)}>
                {copied === s.id ? t.copied : t.copy}
              </button>
            </details>
          </span>
        </li>
      {/each}
    </ul>
  {:else}
    <p class="hint" role="status">{en.heartbeat.none}</p>
  {/if}
</section>

<style>
  .hint {
    color: var(--c-text-2);
    font-size: var(--fs-sm);
  }

  .item {
    align-items: flex-start;
  }

  .item .dot {
    margin-top: var(--s-2);
  }

  .meta {
    display: flex;
    flex-wrap: wrap;
    column-gap: var(--s-4);
    color: var(--c-text-3);
    font-size: var(--fs-sm);
  }

  .fresh {
    margin-left: var(--s-2);
    color: var(--c-warn);
    font-size: var(--fs-sm);
    font-weight: 600;
  }

  details {
    margin-top: var(--s-2);
  }

  summary {
    cursor: pointer;
    color: var(--c-text-2);
    font-size: var(--fs-sm);
  }

  .facts {
    display: grid;
    grid-template-columns: max-content 1fr;
    gap: var(--s-1) var(--s-4);
    margin: var(--s-2) 0 var(--s-3);
    font-size: var(--fs-sm);
  }

  .facts dt {
    color: var(--c-text-3);
  }

  .facts dd {
    margin: 0;
    overflow-wrap: anywhere;
  }
</style>
