<script lang="ts">
  import { chips, formatDuration, formatLoss, formatMs, type Facts } from '../lib/describe';
  import { en, fill } from '../lib/messages';
  import type { Snapshot } from '../lib/model';

  let { snapshot, facts, onclose }: { snapshot: Snapshot; facts: Facts | null; onclose: () => void } = $props();

  const rows = $derived(chips(snapshot));
  const measuredById = $derived(new Map(snapshot.paths.paths.map((p) => [p.id, p])));
  const stats = $derived(snapshot.stats);

  /** A press outside the drawer closes it, except on the button that toggles it. */
  function onpointerdown(event: PointerEvent): void {
    const target = event.target;
    if (!(target instanceof Element)) return;
    if (target.closest('#drawer') !== null || target.closest('[aria-controls="drawer"]') !== null) return;
    if (document.querySelector('dialog[open]') !== null) return;
    onclose();
  }

  /** Esc closes it, unless a dialog is open: that Esc belongs to the dialog. */
  function onkeydown(event: KeyboardEvent): void {
    if (event.key === 'Escape' && document.querySelector('dialog[open]') === null) {
      event.stopPropagation();
      onclose();
    }
  }
</script>

<!-- An overlay, so opening it moves nothing. Esc closes it, and so does a press anywhere outside it (the button that
     opens it toggles it by itself, so it is left alone); the caller returns focus to the chevron. -->
<svelte:window {onkeydown} {onpointerdown} />

<div class="drawer" id="drawer" role="region" aria-label={en.drawer.networks}>
  {#if facts || snapshot.warnings.includes('EncryptedDnsOverridden')}
    <div class="how">
      <h2>{en.facts.title}</h2>
      {#if facts}
      <dl>
        <dt>{en.facts.method}</dt>
        <dd>{facts.method}</dd>
        <dt>{en.facts.tier}</dt>
        <dd>{facts.tier}</dd>
        {#if facts.server}
          <dt>{en.facts.server}</dt>
          <dd>{facts.server}</dd>
        {/if}
        {#if facts.network}
          <dt>{en.facts.network}</dt>
          <dd>{facts.network}</dd>
        {/if}
      </dl>
      {#if snapshot.lastBecause}
        <p class="latest"><b>{en.facts.latest}</b> {snapshot.lastBecause}</p>
      {/if}
      {/if}
      {#if snapshot.warnings.includes('EncryptedDnsOverridden')}
        <p class="latest">{en.notices.EncryptedDnsOverridden}</p>
      {/if}
    </div>
  {/if}
  <div class="nets">
    <h2>{en.drawer.networks}</h2>
    {#if rows.length === 0}
      <p class="fine">{en.drawer.notWatching}</p>
    {:else}
      <table>
        <thead>
          <tr>
            <th>{en.drawer.columns.network}</th>
            <th>{en.drawer.columns.role}</th>
            <th>{en.drawer.columns.latency}</th>
            <th>{en.drawer.columns.jitter}</th>
            <th>{en.drawer.columns.loss}</th>
          </tr>
        </thead>
        <tbody>
          {#each rows as row (row.id)}
            {@const p = measuredById.get(row.id)}
            {@const has = p?.measured === true && row.role !== 'lost'}
            <tr>
              <td>{row.title}</td>
              <td>{row.roleText}</td>
              <td class="num">{has ? `${formatMs(p?.rttMs ?? null)} ms` : '—'}</td>
              <td class="num">{has ? `${formatMs(p?.jitterMs ?? null)} ms` : '—'}</td>
              <td class="num">{has ? `${formatLoss(p?.loss ?? null)} %` : '—'}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    {/if}
  </div>
  <div>
    <h2>{en.drawer.since}</h2>
    <dl>
      <dt>{en.drawer.connectedFor}</dt>
      <dd class="num">{stats.connected ? formatDuration(stats.connectedForS) : '—'}</dd>
      <dt>{en.drawer.networkChanges}</dt>
      <dd class="num">{stats.connected ? stats.networkChanges : '—'}</dd>
      <dt>{en.drawer.dropping}</dt>
      <dd class="num">{stats.connected ? stats.changesThatDropConnections : '—'}</dd>
      <dt>{en.drawer.methodSwitches}</dt>
      <dd class="num">{stats.connected ? stats.methodSwitches : '—'}</dd>
      <dt>{en.drawer.endpointSwitches}</dt>
      <dd class="num">{stats.connected ? stats.endpointSwitches : '—'}</dd>
      <dt>{en.drawer.poorSpells}</dt>
      <dd class="num">{stats.connected ? (stats.stream ? stats.stream.poorSpells : stats.degradedPeriods) : '—'}</dd>
      {#if stats.connected && stats.stream}
        <dt>{en.drawer.stream}</dt>
        <dd class="num">
          {fill(en.drawer.streamLine, {
            loss: (stats.stream.lossPermille / 10).toFixed(1),
            rtt: stats.stream.rttMs,
            jitter: stats.stream.jitterMs,
          })}
        </dd>
      {/if}
      <dt>{en.drawer.longestPoor}</dt>
      <dd class="num">{stats.connected ? formatDuration(stats.longestDegradedS) : '—'}</dd>
    </dl>
  </div>
  <p class="fine">{en.drawer.fine}</p>
</div>

<style>
  /* In the page's own row of the window's grid, above the floating bar: it never covers the navigation. */
  .drawer {
    grid-row: 2;
    grid-column: 1;
    align-self: end;
    z-index: 6;
    max-height: calc(100% - var(--dock-space) - var(--toast-space) - var(--s-2));
    overflow: auto;
    margin: 0 var(--s-4) calc(var(--dock-space) + var(--toast-space));
    padding: var(--s-4) var(--s-5);
    border: 1px solid var(--c-line-strong);
    border-radius: var(--r-card);
    /* Translucent: what is behind it still shows through, softened, so it reads as a layer and not a wall. */
    background: color-mix(in srgb, var(--c-raised) 80%, transparent);
    -webkit-backdrop-filter: blur(16px);
    backdrop-filter: blur(16px);
    box-shadow:
      var(--plate-mark),
      var(--shadow-dialog);
    animation: drawer-in var(--dur-3) var(--ease) backwards;
    display: grid;
    gap: var(--s-4);
    grid-template-columns: 1fr 1fr;
    align-content: start;
  }

  .nets {
    grid-column: 1 / -1;
    order: 1;
    overflow-x: auto;
  }

  .latest {
    margin-top: var(--s-2);
    color: var(--c-text-2);
    font-size: var(--fs-sm);
  }

  @keyframes drawer-in {
    from {
      opacity: 0;
      transform: translateY(var(--s-2));
    }
  }

  :global([data-motion='reduce']) .drawer {
    animation: none;
  }

  @container (max-width: 720px) {
    .drawer {
      grid-template-columns: 1fr;
    }
  }

  h2 {
    font: 600 var(--fs-lg) / var(--lh-tight) var(--font-display);
    color: var(--c-text);
    margin-bottom: var(--s-2);
  }

  table {
    width: 100%;
    border-collapse: collapse;
    font-size: var(--fs-sm);
  }

  th,
  td {
    text-align: left;
    padding: 5px var(--s-2) 5px 0;
    border-top: 1px solid var(--c-line);
    white-space: nowrap;
  }

  th {
    color: var(--c-text-3);
    font-weight: 500;
    font-size: var(--fs-xs);
    border-top: 0;
  }

  dl {
    margin: 0;
    display: grid;
    grid-template-columns: 1fr auto;
    font-size: var(--fs-sm);
  }

  dt {
    color: var(--c-text-2);
    padding: var(--s-1) 0;
    border-top: 1px solid var(--c-line);
  }

  dd {
    margin: 0;
    padding: var(--s-1) 0 var(--s-1) var(--s-4);
    border-top: 1px solid var(--c-line);
    text-align: right;
  }

  dt:first-of-type,
  dd:first-of-type {
    border-top: 0;
  }

  .fine {
    order: 2;
    grid-column: 1 / -1;
    font-size: var(--fs-xs);
    color: var(--c-text-3);
  }
</style>
