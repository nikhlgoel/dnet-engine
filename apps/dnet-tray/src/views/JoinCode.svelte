<script lang="ts">
  /** T262 — join a server with the short code its owner reads out (ADR-0018). */
  import PendingChanges from '../components/PendingChanges.svelte';
  import type { AppState } from '../lib/app.svelte';
  import { en } from '../lib/messages';

  let { app }: { app: AppState } = $props();

  const t = en.views.joinCode;

  let code = $state('');
  let name = $state<string>(en.views.join.defaultName);
  let busy = $state(false);
  let error = $state<string | null>(null);
  let held = $state(false);
  let dropped = $state(false);
  let done = $state(false);
  let asked = $state(0);

  const connected = $derived(app.tunnelUp);

  /** The first time it waits for approval; asked again after it, the server's answer is handed over. */
  async function join(): Promise<void> {
    busy = true;
    error = null;
    dropped = false;
    const outcome = await app.bridge.joinWithCode(code.trim(), name.trim());
    busy = false;
    if (outcome.ok) {
      held = false;
      done = true;
      code = '';
    } else if (outcome.code === 'ApprovalRequired') {
      held = true;
      asked += 1;
    } else {
      held = false;
      error = outcome.reason;
    }
  }

  function submit(event: Event): void {
    event.preventDefault();
    void join();
  }

  async function settled(applied: boolean, gone: boolean): Promise<void> {
    if (!held) return;
    if (gone) {
      held = false;
      dropped = true;
      return;
    }
    // The question was left unanswered (the prompt was closed): it is still waiting.
    if (!applied && (await app.bridge.pending().catch(() => [])).length > 0) return;
    await join();
  }
</script>

<section class="view" aria-labelledby="joincode-title">
  <h1 id="joincode-title">{t.title}</h1>
  <p class="lede">{t.lede}</p>

  {#if done}
    <div class="card">
      <h2>{t.doneTitle}</h2>
      <p>{t.doneBody}</p>
      <div class="actions">
        <button type="button" class="btn primary" onclick={() => app.go('endpoints')}>{t.toServers}</button>
      </div>
    </div>
  {:else if held}
    <PendingChanges {app} {asked} onsettled={(applied, gone) => void settled(applied, gone)} />
    <p class="notice" role="status">{t.held}</p>
  {:else}
    <form class="form" onsubmit={submit}>
      <div class="field">
        <label for="jc-code">{t.codeLabel}</label>
        <input id="jc-code" class="code" bind:value={code} required maxlength="48" autocomplete="off" autocapitalize="characters" spellcheck="false" />
        <span class="help">{t.codeHelp}</span>
      </div>
      <div class="field">
        <label for="jc-name">{t.nameLabel}</label>
        <input id="jc-name" bind:value={name} required maxlength="32" autocomplete="off" spellcheck="false" />
        <span class="help">{t.nameHelp}</span>
      </div>
      {#if dropped}<p class="notice" role="status">{t.dropped}</p>{/if}
      {#if error}<p class="notice" role="alert">{error}</p>{/if}
      {#if busy}<p class="notice" role="status">{t.joining}</p>{/if}
      <div class="actions">
        <button type="submit" class="btn primary" disabled={busy || connected || code.trim() === '' || name.trim() === ''}>{t.join}</button>
      </div>
    </form>
  {/if}

  <div class="actions leave">
    <button type="button" class="btn" onclick={() => app.go('endpoints')}>{t.back}</button>
    {#if !done && !held}
      <button type="button" class="btn quiet" onclick={() => app.go('join')}>{t.inviteInstead}</button>
    {/if}
  </div>
</section>

<style>
  h2 {
    font-weight: 600;
  }

  .help {
    color: var(--c-text-2);
  }

  .form {
    display: grid;
    gap: var(--s-4);
    max-width: 560px;
  }

  .code {
    font-family: var(--font-num);
    font-size: var(--fs-xl);
    text-transform: uppercase;
  }

  .actions {
    display: flex;
    gap: var(--s-3);
    flex-wrap: wrap;
  }

  .leave {
    margin-top: var(--s-4);
    padding-top: var(--s-4);
    border-top: 1px solid var(--c-line);
  }
</style>
