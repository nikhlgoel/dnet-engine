<script lang="ts">
  /**
   * About: the one UI surface permitted to name the third-party components it runs (Constitution, licence
   * obligation 1; `cargo xtask lint-branding` allows exactly this path). The wording follows
   * THIRD-PARTY-NOTICES.md, which is the authority; nothing here endorses or promotes by the vendors' names.
   */
  import HelpActions from '../components/HelpActions.svelte';
  import Mark from '../components/Mark.svelte';
  import type { AppState } from './app.svelte';
  import { en, fill } from './messages';
  import { RELEASES } from './whatsnew';

  let { app, onclose, version = null }: { app: AppState; onclose: () => void; version?: string | null } = $props();

  const t = en.views.about;
  const u = en.update;

  // T250 (ADR-0014): the version, when the service last looked, and the one button that looks now.
  const update = $derived(app.update);
  const shownVersion = $derived(version ?? update?.current ?? null);
  const working = $derived(
    app.updateBusy || update?.phase === 'checking' || update?.phase === 'downloading' || app.installing,
  );
  /** Where the update stands, in one sentence; empty when there is nothing to say. */
  const standing = $derived.by(() => {
    if (!update) return '';
    const latest = update.latest ?? '';
    if (app.installing) return fill(u.installing, { version: latest });
    if (update.phase === 'downloading') {
      return update.percent === null
        ? fill(u.downloading, { version: latest })
        : fill(u.downloadingPercent, { version: latest, percent: Math.round(update.percent) });
    }
    if (update.phase === 'ready') return fill(u.ready, { version: latest });
    if (update.phase === 'checking' || app.updateBusy) return u.checking;
    if (update.phase === 'current') return u.current;
    if (update.phase === 'failed') return u.failed;
    return '';
  });

  function when(seconds: number): string {
    return new Date(seconds * 1000).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
  }
</script>

<section class="view" aria-labelledby="about-title">
  <Mark lamp="off" size={56} draw />
  <h1 id="about-title">{t.title}</h1>
  <p class="lede">{t.body}</p>

  <h2 class="cat">{u.title}</h2>
  <div class="panel versions">
    <div class="row">
      <div class="text">
        {#if shownVersion}<p class="title num">{fill(t.version, { version: shownVersion })}</p>{/if}
        {#if update}
          <p class="desc">{update.checkedAt === null ? u.neverChecked : fill(u.checkedAt, { when: when(update.checkedAt) })}</p>
        {:else if app.updateRefusal}
          <p class="desc">{app.updateRefusal}</p>
        {/if}
      </div>
    </div>
    {#if update}
      <div class="stack">
        <p class="state" role="status">{standing}</p>
        {#if update.message}<p class="desc">{update.message}</p>{/if}
        {#if update.phase === 'downloading'}
          <progress aria-label={u.progress} max="100" value={update.percent ?? undefined}></progress>
        {/if}
        <div class="buttons">
          {#if update.phase === 'ready'}
            <button type="button" class="btn primary" disabled={app.updateBusy} onclick={() => void app.installUpdate()}>{u.restart}</button>
          {/if}
          <button type="button" class="btn" disabled={working} aria-describedby="check-help" onclick={() => void app.checkForUpdates()}>{u.check}</button>
        </div>
        <p class="desc" id="check-help">{u.checkHelp}</p>
        {#if app.updateError}<p class="notice" role="alert">{app.updateError}</p>{/if}
      </div>
    {/if}
  </div>

  <h2 class="cat">{en.help.label}</h2>
  <HelpActions {app} guide />

  <h2 class="cat">{t.whatsNewTitle}</h2>
  <ol class="releases">
    {#each RELEASES as release (release.version)}
      <li class="card release" class:current={release.version === version}>
        <h3 class="disp">
          <span class="num">{release.version}</span>
          <small class="num">{release.date}</small>
          {#if release.version === version}<em>{t.thisVersion}</em>{/if}
        </h3>
        <p class="headline">{release.headline}</p>
        <ul>
          {#each release.items as item (item.title)}
            <li><strong>{item.title}.</strong> {item.body}</li>
          {/each}
        </ul>
      </li>
    {/each}
  </ol>

  <h2 class="cat">{t.limitsTitle}</h2>
  <p class="lede">{t.limits}</p>
  <p class="lede">{t.attribution}</p>

  <ul class="parts">
    <li class="card">
      <h2 class="disp">sing-box</h2>
      <p>
        The primary transport core. Licensed under the GNU General Public License, version 3 or later, with an
        additional term permitted by section 7(e): no derivative work may use the name or imply association with
        this application without prior consent. DNet Engine does not use that project’s name in its branding and
        does not imply association with or endorsement by it.
      </p>
      <p>
        The bundled executable is built from the pinned upstream source with two changes to its TUN library, made by
        the DNet Engine project. On 2026-09-11, the Windows adapter loader was changed to load the separately shipped,
        signed adapter library from beside the executable, instead of an embedded copy. On 2026-12-18, the queue for
        each UDP connection was enlarged from 64 to 512 packets, so that bursts are no longer lost. Both changes are
        part of the corresponding source.
      </p>
    </li>
    <li class="card">
      <h2 class="disp">amneziawg-go</h2>
      <p>Licensed under the MIT licence. Its copyright notice is kept with the installed files.</p>
    </li>
    <li class="card">
      <h2 class="disp">Wintun</h2>
      <p>
        The prebuilt, vendor-signed adapter library, shipped as a separate file and used only through its documented
        interface by the two supervised programs above. It is distributed under its own “Prebuilt Binaries
        License”, which is not a free-software licence; the text is installed beside it. This notice is
        attribution, not endorsement.
      </p>
    </li>
  </ul>

  <p class="lede">The full licence texts are installed with the program, in THIRD-PARTY-NOTICES.md.</p>
  <div>
    <button type="button" class="btn" onclick={onclose}>{t.close}</button>
  </div>
</section>

<style>
  .versions .title {
    font-weight: 600;
  }

  .stack {
    display: grid;
    gap: var(--s-2);
    justify-items: start;
    padding: var(--s-3) var(--s-4);
  }

  .state {
    color: var(--c-text);
    font-weight: 500;
  }

  .state:empty {
    display: none;
  }

  .stack .desc {
    color: var(--c-text-2);
    font-size: var(--fs-sm);
    max-width: 62ch;
  }

  progress {
    width: min(100%, 36ch);
    height: var(--s-2);
    accent-color: var(--c-accent);
  }

  .buttons {
    display: flex;
    flex-wrap: wrap;
    gap: var(--s-2);
  }

  .releases {
    display: grid;
    gap: var(--s-3);
  }

  .release h3 {
    display: flex;
    flex-wrap: wrap;
    align-items: baseline;
    gap: var(--s-3);
    margin: 0;
    font-size: var(--fs-md);
    font-weight: 600;
  }

  .release h3 small {
    color: var(--c-text-3);
    font-size: var(--fs-xs);
    font-weight: 400;
  }

  .release h3 em {
    font-style: normal;
    font-size: var(--fs-xs);
    color: var(--c-accent);
  }

  .release.current {
    border-left: 3px solid var(--c-accent);
  }

  .headline {
    color: var(--c-text);
    margin: var(--s-1) 0 var(--s-2);
  }

  .release ul {
    display: grid;
    gap: var(--s-2);
    color: var(--c-text-2);
    font-size: var(--fs-sm);
  }

  .release li strong {
    color: var(--c-text);
  }

  .parts {
    display: grid;
    gap: var(--s-3);
  }

  .parts h2 {
    font-size: var(--fs-lg);
    font-weight: 600;
  }

  .card p {
    color: var(--c-text-2);
    max-width: 68ch;
  }
</style>
