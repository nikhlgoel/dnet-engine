<script lang="ts">
  import { onDestroy } from 'svelte';
  import type { Cell } from '../lib/describe';
  import { en } from '../lib/messages';
  import Icon from './Icon.svelte';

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

  /** How many readings a trace keeps, and how long a number takes to ease to a new reading. */
  const KEEP = 40;
  const EASE_MS = 600;

  /**
   * What the window has seen of each figure since it opened: a trace for a figure the service does not trace itself (the ones
   * measured through the tunnel). It is this window's own record and nothing else; a lost reading is a gap, not a zero.
   */
  let seen = $state<Record<string, (number | null)[]>>({});
  /** The figure on screen, easing toward the latest reading so that it moves instead of jumping. */
  let eased = $state<Record<string, number>>({});
  const frames = new Map<string, number>();
  let last = '';

  const stillMotion = (): boolean => document.documentElement.hasAttribute('data-motion');

  function ease(key: string, to: number): void {
    const from = eased[key];
    const pending = frames.get(key);
    if (pending !== undefined) cancelAnimationFrame(pending);
    if (from === undefined || stillMotion() || Math.abs(to - from) < 0.05) {
      eased[key] = to;
      return;
    }
    const start = performance.now();
    const step = (now: number): void => {
      const k = Math.min(1, (now - start) / EASE_MS);
      // ease-out cubic: quick at first and settling, which reads as the figure arriving.
      const e = 1 - Math.pow(1 - k, 3);
      eased[key] = from + (to - from) * e;
      if (k < 1) frames.set(key, requestAnimationFrame(step));
      else frames.delete(key);
    };
    frames.set(key, requestAnimationFrame(step));
  }

  $effect(() => {
    // One look per new set of readings (the snapshot is new every second or so), not one per redraw.
    const stamp = cells.map((c) => `${c.key}:${c.raw}`).join('|');
    if (stamp === last) return;
    last = stamp;
    for (const cell of cells) {
      if (cell.raw === null) {
        // No reading: the figure goes, and the trace keeps a gap so that a silence is visible as one.
        delete eased[cell.key];
        if (seen[cell.key]?.length) seen[cell.key] = [...seen[cell.key]!, null].slice(-KEEP);
        continue;
      }
      seen[cell.key] = [...(seen[cell.key] ?? []), cell.raw].slice(-KEEP);
      ease(cell.key, cell.raw);
    }
  });

  onDestroy(() => {
    for (const frame of frames.values()) cancelAnimationFrame(frame);
  });

  /** The figure as shown: the eased number, to the same places as the real reading. */
  function shown(cell: Cell): string {
    if (cell.raw === null) return cell.value;
    const v = eased[cell.key] ?? cell.raw;
    return cell.decimals > 0 && v < 10 ? v.toFixed(cell.decimals) : String(Math.round(v));
  }

  /** The service's own trace when it sends one, else what this window has seen. */
  function series(cell: Cell): (number | null)[] {
    return cell.trace.length > 1 ? cell.trace : (seen[cell.key] ?? []);
  }

  /**
   * A smooth line through a trace in a 64 × 22 box (Catmull-Rom turned into Bezier curves), in runs: a lost reading breaks the
   * line instead of being drawn as a zero. Returns the path and the last point (for the dot at the end of the line).
   */
  function curve(trace: (number | null)[]): { d: string; end: [number, number] | null } {
    const values = trace.filter((v): v is number => v !== null);
    if (values.length < 2) return { d: '', end: null };
    const lo = Math.min(...values);
    const hi = Math.max(...values);
    // A flat trace is drawn flat in the middle, not stretched into noise.
    const span = Math.max(hi - lo, 1);
    const n = trace.length;
    const x = (i: number): number => (i / (n - 1)) * 64;
    const y = (v: number): number => 20 - ((v - lo) / span) * 17 - (hi - lo < 1 ? -7 : 0);
    let d = '';
    let end: [number, number] | null = null;
    let run: [number, number][] = [];
    const flush = (): void => {
      if (run.length === 1) {
        const [px, py] = run[0]!;
        d += `M${px.toFixed(1)},${py.toFixed(1)}h0.01`;
      } else if (run.length > 1) {
        d += `M${run[0]![0].toFixed(1)},${run[0]![1].toFixed(1)}`;
        for (let k = 0; k < run.length - 1; k++) {
          const p0 = run[k - 1] ?? run[k]!;
          const p1 = run[k]!;
          const p2 = run[k + 1]!;
          const p3 = run[k + 2] ?? p2;
          const c1: [number, number] = [p1[0] + (p2[0] - p0[0]) / 6, p1[1] + (p2[1] - p0[1]) / 6];
          const c2: [number, number] = [p2[0] - (p3[0] - p1[0]) / 6, p2[1] - (p3[1] - p1[1]) / 6];
          d += `C${c1[0].toFixed(1)},${c1[1].toFixed(1)} ${c2[0].toFixed(1)},${c2[1].toFixed(1)} ${p2[0].toFixed(1)},${p2[1].toFixed(1)}`;
        }
      }
      if (run.length > 0) end = run[run.length - 1]!;
      run = [];
    };
    trace.forEach((v, i) => {
      if (v === null) flush();
      else run.push([x(i), y(v)]);
    });
    flush();
    return { d, end };
  }
</script>

<section class="strip" aria-label="Connection quality">
  {#each cells as cell (cell.key)}
    {@const line = curve(series(cell))}
    <div class="cell" role="group" aria-label={cell.name}>
      <div class="k" aria-hidden="true">{cell.label}</div>
      <div class="v num" class:na={cell.none} aria-hidden="true">
        {shown(cell)}{#if cell.unit}<small>{cell.unit}</small>{/if}
      </div>
      {#if line.d !== '' && !cell.none}
        <svg class="t" viewBox="0 0 64 22" aria-hidden="true">
          <path d={line.d} fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" vector-effect="non-scaling-stroke" />
          {#if line.end}<circle cx={line.end[0]} cy={line.end[1]} r="1.6" fill="currentColor" />{/if}
        </svg>
      {:else}
        <span></span>
      {/if}
      <div class="d" aria-hidden="true">{cell.context}</div>
    </div>
  {/each}
  <button type="button" class="more" bind:this={chevron} aria-expanded={expanded} aria-controls="drawer" aria-label={en.instruments.details} onclick={ontoggle}>
    <Icon name="chevron" />
  </button>
</section>

<style>
  .strip {
    position: relative;
    margin: 0 var(--s-5) var(--s-3);
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr)) auto;
    border-radius: var(--r-card);
    background: color-mix(in srgb, var(--c-card) 78%, transparent);
  }

  .cell {
    display: grid;
    grid-template-columns: 1fr auto;
    grid-template-rows: auto auto;
    column-gap: var(--s-3);
    padding: 10px var(--s-4);
    border-left: 1px solid var(--c-line);
    min-width: 0;
    align-items: end;
  }

  .cell:first-child {
    border-left: 0;
  }

  .k {
    grid-column: 1 / -1;
    font: 500 10px / 1.4 var(--font-display);
    letter-spacing: 0.16em;
    text-transform: uppercase;
    color: var(--c-text-3);
  }

  .v {
    font: 400 24px / 1.1 var(--font-num);
    font-variant-numeric: tabular-nums;
    white-space: nowrap;
  }

  .v small {
    font: 12px var(--font-display);
    letter-spacing: 0.04em;
    color: var(--c-text-2);
    margin-left: 3px;
  }

  .v.na {
    color: var(--c-text-3);
  }

  .t {
    width: 64px;
    height: 22px;
    color: var(--c-text-3);
    align-self: center;
  }

  .d {
    grid-column: 1 / -1;
    font-size: var(--fs-xs);
    color: var(--c-text-2);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .more {
    display: grid;
    place-items: center;
    width: 44px;
    border: 0;
    border-left: 1px solid var(--c-line);
    background: none;
    cursor: pointer;
    color: var(--c-text-2);
    border-radius: 0 var(--r-card) var(--r-card) 0;
  }

  .more:hover {
    background: var(--c-raised);
    color: var(--c-text);
  }

  .more :global(svg) {
    transition: transform var(--dur-2) var(--ease);
  }

  .more[aria-expanded='true'] :global(svg) {
    transform: rotate(180deg);
  }

  @container (max-width: 720px) {
    .strip {
      grid-template-columns: repeat(2, minmax(0, 1fr)) auto;
    }

    .cell:nth-child(3) {
      border-left: 0;
      border-top: 1px solid var(--c-line);
    }

    .cell:nth-child(4) {
      border-top: 1px solid var(--c-line);
    }

    .more {
      grid-row: 1 / 3;
      grid-column: 3;
    }
  }
</style>
