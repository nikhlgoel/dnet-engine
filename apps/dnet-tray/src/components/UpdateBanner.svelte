<script lang="ts">
  /**
   * T250 (ADR-0014) — the line above the navigation when a newer version has been downloaded: it names it and
   * offers to restart. While it installs it says so, calmly, and offers nothing.
   */
  import type { AppState } from '../lib/app.svelte';
  import { en, fill } from '../lib/messages';

  let { app }: { app: AppState } = $props();

  const update = $derived(app.update);
</script>

{#if update && update.phase === 'ready'}
  <div class="update" role="status">
    <span class="words">{fill(en.update.ready, { version: update.latest ?? '' })}</span>
    <button type="button" class="btn primary" disabled={app.updateBusy} onclick={() => void app.installUpdate()}>{en.update.restart}</button>
    {#if app.updateError}<p class="why">{app.updateError}</p>{/if}
  </div>
{:else if update && app.installing}
  <div class="update" role="status">
    <span class="words">{fill(en.update.installing, { version: update.latest ?? '' })}</span>
  </div>
{/if}

<style>
  /* A toast floating just above the navigation bar. */
  .update {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: center;
    gap: var(--s-2) var(--s-4);
    padding: var(--s-1) var(--s-1) var(--s-1) var(--s-4);
    min-height: var(--hit);
    border: 1px solid var(--c-line-strong);
    border-radius: var(--r-pill);
    background: color-mix(in srgb, var(--c-raised) 86%, transparent);
    -webkit-backdrop-filter: blur(var(--blur-float));
    backdrop-filter: blur(var(--blur-float));
    box-shadow: var(--shadow-dialog);
    pointer-events: auto;
  }

  .update:has(.why) {
    border-radius: var(--r-card);
  }

  .update .btn {
    border-radius: var(--r-pill);
  }

  .words {
    font-weight: 500;
  }

  .why {
    color: var(--c-warn);
    font-size: var(--fs-sm);
  }

  @media (max-height: 520px) {
    .update {
      font-size: var(--fs-sm);
    }
  }
</style>
