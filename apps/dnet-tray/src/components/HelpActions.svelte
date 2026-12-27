<script lang="ts">
  /**
   * T247 — where to get help, how to find a newer version, and a problem report to hand to whoever helps. The pages
   * are named, never addressed: the Rust side holds the addresses. The report is shown before it can be copied, and
   * this window sends it nowhere.
   */
  import type { AppState } from '../lib/app.svelte';
  import type { HelpPage } from '../lib/bridge';
  import { copyText } from '../lib/clipboard';
  import { en } from '../lib/messages';

  let {
    app,
    guide = false,
    quiet = false,
  }: {
    app: AppState;
    /** Offer the written guide too. */
    guide?: boolean;
    /** Beside a way out (Home, the service not answering): present, but not asking to be pressed (T250). */
    quiet?: boolean;
  } = $props();

  const t = en.help;
  const uid = $props.id();
  let error = $state<string | null>(null);
  let copied = $state(false);
  let copyFailed = $state(false);

  async function open(page: HelpPage): Promise<void> {
    const outcome = await app.bridge.openPage(page);
    error = outcome.ok ? null : outcome.reason;
  }

  async function make(): Promise<void> {
    copied = false;
    copyFailed = false;
    await app.makeReport();
  }

  async function copy(): Promise<void> {
    if (app.report === null) return;
    const ok = await copyText(app.report);
    copied = ok;
    copyFailed = !ok;
  }
</script>

<div class="helpbar">
  <div class="buttons">
    <button type="button" class="btn" class:quiet onclick={() => open('help')}>{t.getHelp}</button>
    <button type="button" class="btn" class:quiet onclick={() => open('releases')}>{t.newer}</button>
    {#if guide}
      <button type="button" class="btn" class:quiet onclick={() => open('readme')}>{t.guide}</button>
    {/if}
    <button type="button" class="btn" class:quiet disabled={app.reportBusy} onclick={make}>{app.reportBusy ? t.making : t.report}</button>
  </div>

  {#if error}<p class="notice" role="alert">{error}</p>{/if}
  {#if app.reportError}<p class="notice" role="alert">{app.reportError}</p>{/if}

  {#if app.report !== null}
    <div class="card report">
      <p id="{uid}-intro">{t.reportIntro}</p>
      <label for="{uid}-report">{t.reportLabel}</label>
      <textarea id="{uid}-report" aria-describedby="{uid}-intro" readonly rows="10" spellcheck="false" value={app.report}></textarea>
      <div class="buttons">
        <button type="button" class="btn" onclick={copy}>{t.copyReport}</button>
        <button type="button" class="btn" onclick={() => (app.report = null)}>{t.hideReport}</button>
      </div>
      {#if copied}<p class="help" role="status">{t.copied}</p>{/if}
      {#if copyFailed}<p class="notice" role="status">{t.copyFailed}</p>{/if}
    </div>
  {/if}
</div>

<style>
  .helpbar {
    display: grid;
    gap: var(--s-3);
    padding: var(--s-2) 0 var(--s-3);
    width: 100%;
    max-width: 720px;
  }

  /* On Home the bar sits under the centred words; on a page it lines up with them. */
  :global(:is(.stage, .said)) > .helpbar {
    margin: 0 auto;
    padding-left: var(--s-5);
    padding-right: var(--s-5);
  }

  :global(:is(.stage, .said)) > .helpbar > .buttons {
    justify-content: center;
  }

  .buttons {
    display: flex;
    flex-wrap: wrap;
    gap: var(--s-2);
  }

  .report {
    text-align: left;
  }

  label {
    font-weight: 500;
  }

  textarea {
    width: 100%;
    padding: var(--s-2) var(--s-3);
    border: 1px solid var(--c-line-strong);
    border-radius: var(--r-ctl);
    background: var(--c-base);
    font-family: var(--font-num);
    font-size: var(--fs-xs);
    resize: vertical;
  }

  .help,
  .report p {
    color: var(--c-text-2);
    font-size: var(--fs-sm);
  }
</style>
