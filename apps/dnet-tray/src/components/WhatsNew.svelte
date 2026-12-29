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

<aside class="news" aria-label={fill(t.updated, { version })}>
  <div class="words">
    <strong class="disp">{fill(t.updated, { version })}</strong>
    {#if release}<span>{release.headline}</span>{/if}
  </div>
  <div class="acts">
    <button type="button" class="btn" onclick={onsee}>{t.see}</button>
    <button type="button" class="btn quiet" onclick={ondismiss}>{t.dismiss}</button>
  </div>
</aside>

<style>
  /* One slim line: it tells, and takes no more of Home than it must. */
  .news {
    display: flex;
    flex: none;
    align-items: center;
    gap: var(--s-3);
    max-width: calc(100% - 2 * var(--s-4));
    margin: var(--s-2) auto 0;
    padding: var(--s-1) var(--s-1) var(--s-1) var(--s-4);
    border: 1px solid var(--c-line);
    border-radius: var(--r-pill);
    background: color-mix(in srgb, var(--c-card) 74%, transparent);
    -webkit-backdrop-filter: blur(var(--blur-float));
    backdrop-filter: blur(var(--blur-float));
  }

  .words {
    display: flex;
    gap: var(--s-2);
    min-width: 0;
    font-size: var(--fs-sm);
    color: var(--c-text-2);
    white-space: nowrap;
  }

  .words strong {
    color: var(--c-text);
  }

  .words span {
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .acts {
    display: flex;
    flex: none;
    gap: var(--s-1);
  }

  .acts .btn {
    min-height: calc(var(--hit) - var(--s-1));
    border-radius: var(--r-pill);
  }

  @container (max-width: 760px) {
    .words span {
      display: none;
    }
  }
</style>
