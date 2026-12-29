<script lang="ts">
  /**
   * T250 — what Home says, ranked: the state in large words, one plain sentence, one button. A failure's
   * explanation is behind its own control, and the button is then the way out.
   */
  import type { Look } from '../lib/describe';
  import { en } from '../lib/messages';
  import type { Warning } from '../lib/model';

  let {
    look,
    warnings,
    notice,
    onaction,
    ontoggle,
    yields = false,
  }: {
    look: Look;
    warnings: Warning[];
    /** Something the person asked for was refused: the service's reason. */
    notice: string | null;
    onaction: () => void;
    /** Turn on, turn off, cancel or stop trying: what the orb does. */
    ontoggle: () => void;
    /** Something above holds the way out (the kill switch): nothing here competes with it (T247). */
    yields?: boolean;
  } = $props();

  /** A failure's explanation is behind an arrow: the headline says it in one line, the rest is for whoever wants it. */
  let open = $state(false);
  const failed = $derived(look.lamp === 'fail');
  const hasDetails = $derived(failed && (look.because !== '' || look.advice !== ''));
  const word = $derived(look.switch.busy ? en.home.cancel : look.switch.on ? en.home.turnOff : en.home.turnOn);
  // Home keeps what changes what a person should expect. That programs' own name lookups are blocked is a setting
  // working as chosen: it is in the details and in Settings.
  const standing = $derived(warnings.filter((w) => w !== 'EncryptedDnsOverridden'));
  // A different failure starts closed again. The headline is read through a derived string, so the effect runs when
  // the words change and not each time the service sends a fresh snapshot with the same ones (which would close the
  // card under a person's eyes every second).
  const headline = $derived(look.headline);
  $effect(() => {
    void headline;
    open = false;
  });
</script>

<div class="caption" data-fail={failed ? '' : undefined}>
  {#key look.headline}
    <h1 id="headline" class="swap">{look.headline}</h1>
  {/key}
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
  {:else if !failed}
    {#key look.sentence}
      <p class="sentence swap">{look.sentence}</p>
    {/key}
  {:else if look.advice}
    <p class="sentence">{look.advice}</p>
  {/if}
  <div class="row-actions">
    {#if look.action}
      <button type="button" class="btn main" class:primary={!yields} onclick={onaction}>{look.action.label}</button>
      {#if look.switch.on}
        <button type="button" class="btn quiet" onclick={ontoggle}>{en.home.stopTrying}</button>
      {/if}
    {:else}
      <button type="button" class="btn main" class:primary={!look.switch.on && !yields} onclick={ontoggle}>{word}</button>
    {/if}
  </div>
  {#if failed && look.switch.on}
    <p class="standing">{en.home.stillTrying}</p>
  {/if}
  {#if notice}
    <p class="notice" role="alert">{notice}</p>
  {/if}
  {#each standing as w (w)}
    <p class="standing">{en.notices[w]}</p>
  {/each}
</div>

<style>
  .caption {
    display: grid;
    justify-items: center;
    gap: var(--s-2);
    padding: 0 var(--s-5) var(--s-2);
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

  /* The words are sized to the room Home has: larger in a large window, smaller in a small one. */
  h1 {
    font: 600 clamp(var(--fs-2xl), 8cqh, var(--fs-state-large)) / 1.1 var(--font-display);
    user-select: none;
    letter-spacing: -0.01em;
    font-variation-settings: 'wdth' 92;
  }

  .caption[data-fail] h1 {
    font-size: var(--fs-2xl);
  }

  .sentence {
    text-wrap: balance;
    color: var(--c-text-2);
    font-size: clamp(var(--fs-md), 3.6cqh, var(--fs-lg));
    max-width: 52ch;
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
    font-size: var(--fs-md);
    cursor: pointer;
    transition: background var(--dur-1) var(--ease);
  }

  .more:hover {
    background: var(--c-card);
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
  }

  .dl b {
    font-weight: 600;
    color: var(--c-text);
  }

  .row-actions {
    display: flex;
    gap: var(--s-3);
    align-items: center;
    justify-content: center;
    flex-wrap: wrap;
    margin-top: var(--s-2);
  }

  .main {
    min-width: 12em;
  }

  .standing {
    color: var(--c-text-2);
    font-size: var(--fs-sm);
    max-width: 62ch;
  }

  @media (max-height: 520px) {
    .caption {
      gap: var(--s-1);
    }

    .row-actions {
      margin-top: var(--s-1);
    }

    .standing {
      font-size: var(--fs-xs);
    }
  }
</style>
