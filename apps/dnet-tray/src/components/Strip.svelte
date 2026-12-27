<script lang="ts">
  /**
   * T250 — one quiet line of readouts under Home's button, and the control that opens the details. A figure that was
   * not measured is not drawn, and figures that were not measured through the tunnel say so.
   */
  import type { Cell } from '../lib/describe';
  import { en } from '../lib/messages';
  import { tip } from '../lib/tip';

  let {
    cells,
    expanded,
    ontoggle,
    chevron = $bindable(null),
  }: {
    cells: Cell[];
    expanded: boolean;
    ontoggle: () => void;
    /** The details button, so the caller can return focus to it when the drawer closes. */
    chevron?: HTMLButtonElement | null;
  } = $props();

  // Stability is the drawer's; only "poor right now" is worth a place on the line.
  const figures = $derived(cells.filter((c) => c.key !== 'stability' && !c.none));
  const poorNow = $derived(cells.some((c) => c.poorNow === true));
  const inTunnel = $derived(figures[0]?.inTunnel === true);
  const label = (cell: Cell): string => (cell.key === 'loss' ? en.instruments.loss : cell.label);
</script>

<div class="readouts">
  {#if figures.length > 0}
    <section class="figures" aria-label={en.home.readouts}>
      <span class="where">{inTunnel ? en.home.inTunnel : en.home.notInTunnel}</span>
      {#each figures as cell (cell.key)}
        <div class="figure" role="group" aria-label={cell.name} use:tip={cell.context}>
          <span class="k" aria-hidden="true">{label(cell)}</span>
          <span class="v num" aria-hidden="true">{cell.value} {cell.unit}</span>
        </div>
      {/each}
      {#if poorNow}<span class="poor">{en.instruments.poorNow}</span>{/if}
    </section>
  {/if}
  <button type="button" class="details" bind:this={chevron} aria-expanded={expanded} aria-controls="drawer" onclick={ontoggle}>
    {en.instruments.details}
  </button>
</div>

<style>
  .readouts {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: center;
    column-gap: var(--s-4);
    padding: 0 var(--s-5) var(--s-3);
    font-size: var(--fs-sm);
  }

  .figures {
    display: contents;
  }

  .where {
    color: var(--c-text-3);
  }

  .figure {
    display: inline-flex;
    gap: var(--s-1);
    white-space: nowrap;
  }

  .k {
    color: var(--c-text-3);
  }

  .v {
    color: var(--c-text);
  }

  .poor {
    color: var(--c-warn);
  }

  .details {
    min-height: var(--hit);
    padding: 0 var(--s-2);
    border: 0;
    border-radius: var(--r-ctl);
    background: none;
    color: var(--c-accent);
    font-weight: 500;
    cursor: pointer;
  }

  .details:hover {
    background: var(--c-card);
  }
</style>
