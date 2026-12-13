<script lang="ts">
  /**
   * The notice that follows an upgrade: this build is not the one the person last saw. It says what version this is and what
   * the version is about, once, and sends them to the full notes. It is dismissed for good for that version; the notes stay
   * on the About page.
   */
  import { en, fill } from '../lib/messages';
  import { releaseFor } from '../lib/whatsnew';

  let { version, onsee, ondismiss }: { version: string; onsee: () => void; ondismiss: () => void } = $props();

  const release = $derived(releaseFor(version));
  const t = en.whatsNew;
</script>

<aside class="notice" aria-label={fill(t.updated, { version })}>
  <div class="words">
    <strong class="disp">{fill(t.updated, { version })}</strong>
    {#if release}<span>{release.headline}</span>{/if}
  </div>
  <div class="acts">
    <button type="button" class="btn primary" onclick={onsee}>{t.see}</button>
    <button type="button" class="btn" onclick={ondismiss}>{t.dismiss}</button>
  </div>
</aside>

<style>
  .notice {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: var(--s-2) var(--s-4);
    padding: var(--s-3) var(--s-4);
    border-left: 3px solid var(--c-accent);
    background: var(--c-accent-bg);
    border-radius: 0 var(--r-card) var(--r-card) 0;
    max-width: 720px;
    margin: 0 auto var(--s-3);
  }

  .words {
    display: grid;
    gap: var(--s-1);
    font-size: var(--fs-sm);
    color: var(--c-text-2);
  }

  .words strong {
    color: var(--c-text);
    font-size: var(--fs-md);
  }

  .acts {
    display: flex;
    gap: var(--s-2);
  }
</style>
