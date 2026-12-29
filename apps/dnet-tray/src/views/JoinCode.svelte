<script lang="ts">
  /** T269 — add a friend's server from the link they send, or the text of their code (ADR-0019). */
  import PendingChanges from '../components/PendingChanges.svelte';
  import type { AppState } from '../lib/app.svelte';
  import { heldId } from '../lib/held';
  import { en } from '../lib/messages';

  let { app }: { app: AppState } = $props();

  const t = en.views.joinCode;

  let link = $state('');
  let name = $state('');
  let busy = $state(false);
  let error = $state<string | null>(null);
  let held = $state(false);
  /** How many servers there were when the server was held for approval. */
  let before = 0;
  let dropped = $state(false);
  let done = $state(false);
  let asked = $state(0);
  let start = $state<string | null>(null);

  const connected = $derived(app.tunnelUp);

  async function count(): Promise<number> {
    return (await app.bridge.endpoints()).length;
  }

  async function add(event: Event): Promise<void> {
    event.preventDefault();
    busy = true;
    error = null;
    dropped = false;
    try {
      before = await count();
    } catch {
      before = 0;
    }
    const outcome = await app.bridge.acceptInvite(link.trim(), name.trim() === '' ? undefined : name.trim());
    busy = false;
    if (outcome.ok) {
      link = '';
      done = true;
    } else if (outcome.code === 'ApprovalRequired') {
      // The service holds the server until the person approves it: the link is not kept here.
      link = '';
      held = true;
      asked += 1;
      start = heldId(outcome.reason);
    } else {
      error = outcome.reason;
    }
  }

  /** A waiting change was approved or dropped in the list: has the server arrived? */
  async function settled(): Promise<void> {
    if (!held) return;
    try {
      const arrived = (await count()) > before;
      held = false;
      done = arrived;
      dropped = !arrived;
    } catch {
      // No answer now: the list above is still on screen and can be used again.
    }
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
    <PendingChanges {app} {asked} {start} onsettled={() => void settled()} />
    <p class="notice" role="status">{t.held}</p>
  {:else}
    <form class="form" onsubmit={add}>
      <div class="field">
        <label for="jc-link">{t.linkLabel}</label>
        <textarea id="jc-link" class="link" bind:value={link} rows="4" spellcheck="false" autocomplete="off" required></textarea>
        <span class="help">{t.linkHelp}</span>
      </div>
      <div class="field">
        <label for="jc-name">{t.nameLabel}</label>
        <input id="jc-name" bind:value={name} maxlength="64" autocomplete="off" />
      </div>
      {#if dropped}<p class="notice" role="status">{t.dropped}</p>{/if}
      {#if error}<p class="notice" role="alert">{error}</p>{/if}
      {#if connected}<p class="notice" role="status">{t.disconnectFirst}</p>{/if}
      <div class="actions">
        <button type="submit" class="btn primary" disabled={busy || connected || link.trim() === ''}>{t.add}</button>
      </div>
    </form>
  {/if}

  <div class="actions leave">
    <button type="button" class="btn" onclick={() => app.go('endpoints')}>{t.back}</button>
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

  .link {
    font-family: var(--font-num);
    word-break: break-all;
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
