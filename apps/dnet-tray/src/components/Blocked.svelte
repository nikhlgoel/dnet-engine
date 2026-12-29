<script lang="ts">
  /**
   * T247 — the kill switch is why nothing gets through, said on Status with the way out beside it. The same request as
   * Settings → "Take the guard out".
   */
  import type { AppState } from '../lib/app.svelte';
  import { en } from '../lib/messages';

  let { app }: { app: AppState } = $props();

  const t = en.blocked;
</script>

{#if app.blocked}
  <div class="blocked" role="alert">
    <strong>{app.blocked === 'yes' ? t.title : t.maybeTitle}</strong>
    <span>{app.blocked === 'yes' ? t.body : t.maybeBody}</span>
    <button type="button" class="btn primary main" disabled={app.releasing} onclick={() => void app.releaseGuard()}>{t.release}</button>
    {#if app.guardError}<span>{app.guardError}</span>{/if}
  </div>
{:else if app.guardNote}
  <p class="released" role="status">{app.guardNote}</p>
{/if}

<style>
  .blocked {
    display: grid;
    justify-items: center;
    gap: var(--s-2);
    margin: 0 auto var(--s-3);
    padding: var(--s-3) var(--s-4);
    max-width: 54ch;
    border-left: 3px solid var(--c-fail);
    border-radius: 0 var(--r-card) var(--r-card) 0;
    background: var(--c-fail-bg);
    text-align: center;
    font-size: var(--fs-sm);
  }

  strong {
    font-size: var(--fs-md);
  }

  .released {
    text-align: center;
    color: var(--c-text-2);
    font-size: var(--fs-sm);
    padding-bottom: var(--s-3);
  }
</style>
