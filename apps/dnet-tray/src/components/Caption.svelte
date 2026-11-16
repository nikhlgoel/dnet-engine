<script lang="ts">
  import type { Look } from '../lib/describe';
  import { en } from '../lib/messages';
  import type { Warning } from '../lib/model';

  let {
    look,
    warnings,
    notice,
    onaction,
  }: {
    look: Look;
    warnings: Warning[];
    /** Something the person asked for was refused: the service's reason. */
    notice: string | null;
    onaction: () => void;
  } = $props();

  /** A failure's explanation is behind an arrow: the headline says it in one line, the rest is for whoever wants it. */
  let open = $state(false);
  const failed = $derived(look.lamp === 'fail');
  const hasDetails = $derived(failed && (look.because !== '' || look.advice !== ''));
  // A different failure starts closed again. The headline is read through a derived string, so the effect runs when
  // the words change and not each time the service sends a fresh snapshot with the same ones (which would close the
  // card under a person's eyes every second).
  const headline = $derived(look.headline);
  $effect(() => {
    void headline;
    open = false;
  });
</script>

<div class="caption" data-fail={look.lamp === 'fail' ? '' : undefined}>
  {#key look.headline}
    <h1 id="headline" class="swap">{look.headline}</h1>
  {/key}
  {#if look.facts}
    <p class="facts num">{look.facts}</p>
  {/if}
  {#if hasDetails}
    <button
      type="button"
      class="more"
      aria-expanded={open}
      aria-controls="failure-details"
      onclick={() => (open = !open)}
    >
      <span>{open ? en.details.less : en.details.more}</span>
      <svg class="chev" class:up={open} width="12" height="12" viewBox="0 0 12 12" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M2.5 4.5 6 8l3.5-3.5" /></svg>
    </button>
    <div id="failure-details" class="detail-card" hidden={!open}>
      {#if look.because}
        <p class="dl"><b>{en.details.happened}</b><span>{look.because}</span></p>
      {/if}
      {#if look.advice}
        <p class="dl"><b>{en.details.toTry}</b><span>{look.advice}</span></p>
      {/if}
    </div>
  {:else}
    {#key look.because}
      <p class="because swap">{look.because}</p>
    {/key}
    {#if look.advice}
      <p class="because advice">{look.advice}</p>
    {/if}
  {/if}
  <!-- The orb above is the switch. This line says so, and says what it is doing now, in words and not only colour. -->
  <p class="hint">
    <span class="w">{look.switch.word}</span>
    <span class="dotsep" aria-hidden="true">·</span>
    <span>{look.switch.busy ? en.switch.hintBusy : look.switch.on ? en.switch.hintOn : en.switch.hintOff}</span>
  </p>
  <div class="row-actions">
    {#if look.action}
      <button type="button" class="btn primary" onclick={onaction}>{look.action.label}</button>
    {/if}
  </div>
  {#if notice}
    <p class="notice" role="alert">{notice}</p>
  {/if}
  {#each warnings as w (w)}
    <p class="notice">{en.notices[w]}</p>
  {/each}
</div>

<style>
  .caption {
    display: grid;
    justify-items: center;
    gap: var(--s-2);
    padding: 0 var(--s-5) var(--s-3);
    text-align: center;
  }

  /* The words arrive when they change: a small rise and fade, so a new state is seen to land, not swapped. */
  .swap {
    animation: land var(--dur-3) var(--ease) backwards;
  }

  @keyframes land {
    from {
      opacity: 0;
      transform: translateY(var(--s-1));
    }
  }

  :global([data-motion='reduce']) .swap {
    animation: none;
  }

  h1 {
    font: 500 30px / 1.1 var(--font-display);
    letter-spacing: -0.005em;
    font-variation-settings: 'wdth' 92;
  }

  .caption[data-fail] h1 {
    font-size: var(--fs-xl);
  }

  .facts {
    color: var(--c-text-2);
    font-size: var(--fs-sm);
  }

  .more {
    display: inline-flex;
    align-items: center;
    gap: var(--s-2);
    padding: var(--s-1) var(--s-3);
    border: 0;
    border-radius: var(--r-pill);
    background: transparent;
    color: var(--c-text-2);
    font: 500 var(--fs-sm) / 1 var(--font-ui);
    cursor: pointer;
    transition: background var(--dur-1) var(--ease);
  }

  .more:hover {
    background: color-mix(in srgb, var(--c-card) 70%, transparent);
    color: var(--c-text);
  }

  .chev {
    transition: transform var(--dur-2) var(--ease);
  }

  .chev.up {
    transform: rotate(180deg);
  }

  .detail-card {
    display: grid;
    gap: var(--s-3);
    max-width: 54ch;
    padding: var(--s-3) var(--s-4);
    text-align: left;
    border: 1px solid var(--c-line);
    border-radius: var(--r-card);
    background: color-mix(in srgb, var(--c-card) 72%, transparent);
    backdrop-filter: blur(8px);
    animation: land var(--dur-2) var(--ease) backwards;
  }

  .detail-card[hidden] {
    display: none;
  }

  .dl {
    display: grid;
    gap: var(--s-1);
    margin: 0;
    color: var(--c-text-2);
    font-size: var(--fs-sm);
    line-height: var(--lh-body);
  }

  .dl b {
    font: 500 var(--fs-xs) / 1 var(--font-display);
    letter-spacing: 0.08em;
    text-transform: uppercase;
    color: var(--c-text-3);
  }

  .because {
    color: var(--c-text-2);
    max-width: 54ch;
    min-height: 3em;
  }

  .row-actions {
    display: flex;
    gap: var(--s-3);
    align-items: center;
    justify-content: center;
    flex-wrap: wrap;
  }

  .hint {
    display: inline-flex;
    align-items: center;
    gap: var(--s-2);
    color: var(--c-text-3);
    font-size: var(--fs-sm);
  }

  .w {
    font: 500 var(--fs-sm) / 1 var(--font-display);
    letter-spacing: 0.08em;
    text-transform: uppercase;
    color: var(--c-text-2);
  }
</style>
