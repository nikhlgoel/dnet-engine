<script lang="ts">
  /**
   * T247 — Status while the background service is not answering. It replaces the whole scene: no lamp, no switch and
   * no last reading, because none of them is known to be true any more. The one thing to press starts the service.
   */
  import type { AppState } from '../lib/app.svelte';
  import { en, words } from '../lib/messages';
  import HelpActions from './HelpActions.svelte';
  import Mark from './Mark.svelte';

  let { app }: { app: AppState } = $props();

  const t = en.down;
</script>

<section class="view down" aria-labelledby="down-title">
  <Mark lamp="off" size={56} />
  <h1 id="down-title">{t.title}</h1>
  <p class="lede">{t.body}</p>
  <div>
    <button type="button" class="btn primary main" disabled={app.starting} onclick={() => void app.startService()}>
      {app.starting ? t.starting : words.start}
    </button>
  </div>
  <p class="hint">{t.hint}</p>
  {#if app.startError}<p class="notice" role="alert">{app.startError}</p>{/if}
  <HelpActions {app} quiet />
</section>

<style>
  /* Home's one message, centred like the state it stands in for. */
  .down {
    justify-items: center;
    align-content: safe center;
    text-align: center;
  }

  .down h1 {
    max-width: 24ch;
  }

  .hint {
    color: var(--c-text-2);
    font-size: var(--fs-sm);
  }
</style>
