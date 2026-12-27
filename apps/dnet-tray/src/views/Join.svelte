<script lang="ts">
  import { onMount } from 'svelte';
  import PendingChanges from '../components/PendingChanges.svelte';
  import type { AppState } from '../lib/app.svelte';
  import { copyText } from '../lib/clipboard';
  import { JoinFlow } from '../lib/flows.svelte';
  import { en, fill } from '../lib/messages';

  let { app }: { app: AppState } = $props();

  const t = en.views.join;

  /** The place in the flow is the app's, so looking at another page does not start it again (T247). */
  const flow = $derived(app.join);
  let copied = $state(false);
  let copyFailed = $state(false);

  const connected = $derived(app.tunnelUp);

  $effect(() => flow.save());

  onMount(() => {
    const f = app.join;
    // A request whose key has run out would only get an invite that cannot be used.
    if (f.request !== null && f.expiresAt <= Date.now()) f.request = null;
    if (f.held) void checkHeld();
    // The window was closed with a request waiting: the same name brings the same request back.
    else if (!f.done && f.request === null && f.requestedName !== '' && f.expiresAt > Date.now()) void ask(f.requestedName);
    return () => {
      if (app.join.done) app.join = new JoinFlow();
    };
  });

  async function ask(name: string): Promise<void> {
    const f = flow;
    f.busy = true;
    f.error = null;
    const outcome = await app.bridge.requestJoin(name);
    f.busy = false;
    if (outcome.ok && outcome.request) {
      f.request = outcome.request;
      f.requestedName = name;
      f.expiresAt = Date.now() + outcome.request.validForMinutes * 60_000;
    } else {
      f.error = outcome.ok ? null : outcome.reason;
    }
    f.save();
  }

  function make(event: Event): void {
    event.preventDefault();
    void ask(flow.name.trim());
  }

  async function copy(): Promise<void> {
    if (flow.request === null) return;
    const ok = await copyText(flow.request.text);
    copied = ok;
    copyFailed = !ok;
  }

  async function add(event: Event): Promise<void> {
    event.preventDefault();
    const f = flow;
    f.busy = true;
    f.error = null;
    f.dropped = false;
    try {
      f.before = (await app.bridge.endpoints()).length;
    } catch {
      f.before = 0;
    }
    const outcome = await app.bridge.acceptInvite(f.invite, f.serverName.trim() === '' ? undefined : f.serverName.trim());
    f.busy = false;
    if (outcome.ok) {
      // The invite is dropped as soon as the service has it.
      f.invite = '';
      f.done = true;
    } else if (outcome.code === 'ApprovalRequired') {
      // Not refused: the service holds the server, and the invite with it, until the person approves it.
      f.invite = '';
      f.held = true;
      f.asked += 1;
    } else {
      f.error = outcome.reason;
    }
    f.save();
  }

  /** A waiting change was approved or dropped in the list: has the server arrived? */
  async function settled(): Promise<void> {
    const f = flow;
    if (!f.held) return;
    try {
      const servers = await app.bridge.endpoints();
      f.held = false;
      if (servers.length > f.before) f.done = true;
      else f.dropped = true;
      f.save();
    } catch {
      // No answer now: the list above is still on screen and can be used again.
    }
  }

  /** Back on the page while a server was waiting: it may have been decided elsewhere in the meantime. */
  async function checkHeld(): Promise<void> {
    try {
      if ((await app.bridge.pending()).length === 0) await settled();
    } catch {
      // No answer now: the list on the page is read again by itself.
    }
  }
</script>

<section class="view" aria-labelledby="join-title">
  <h1 id="join-title">{t.title}</h1>
  <p class="lede">{t.lede}</p>

  {#if flow.done}
    <div class="card">
      <h2>{t.doneTitle}</h2>
      <p>{t.doneBody}</p>
      <div class="actions">
        <button type="button" class="btn primary" onclick={() => app.go('endpoints')}>{t.toServers}</button>
      </div>
    </div>
  {:else if flow.held}
    <h2>{t.stepInvite}</h2>
    <p class="notice" role="status">{t.held}</p>
    <PendingChanges {app} asked={flow.asked} onsettled={() => void settled()} />
    <div class="actions leave">
      <button type="button" class="btn" onclick={() => app.go('endpoints')}>{t.back}</button>
    </div>
  {:else}
    <h2>{t.stepRequest}</h2>
    <form class="form" onsubmit={make}>
      <div class="field">
        <label for="join-name">{t.nameLabel}</label>
        <input id="join-name" bind:value={flow.name} required maxlength="32" autocomplete="off" spellcheck="false" />
        <span class="help">{t.nameHelp}</span>
      </div>
      {#if flow.error && flow.request === null}<p class="notice" role="alert">{flow.error}</p>{/if}
      <div class="actions">
        <button type="submit" class="btn" class:primary={flow.request === null} disabled={flow.busy || flow.name.trim() === ''}>{t.make}</button>
      </div>
    </form>

    {#if flow.request}
      <div class="card">
        <h3>{t.sendTitle}</h3>
        <p>{t.sendBody}</p>
        <pre class="code" data-testid="join-request">{flow.request.text}</pre>
        <div class="actions">
          <button type="button" class="btn primary" aria-label={`${t.copy}: ${t.sendTitle}`} onclick={copy}>{t.copy}</button>
        </div>
        {#if copied}<span class="help" role="status">{t.copied}</span>{/if}
        {#if copyFailed}<p class="notice" role="status">{t.copyFailed}</p>{/if}
        <p class="help">{fill(t.keepKey, { minutes: flow.request.validForMinutes })}</p>
      </div>

      <h2>{t.stepInvite}</h2>
      {#if flow.dropped}<p class="notice" role="status">{t.dropped}</p>{/if}
      <form class="form" onsubmit={add}>
        <div class="field">
          <label for="join-invite">{t.inviteLabel}</label>
          <textarea id="join-invite" bind:value={flow.invite} rows="5" spellcheck="false" required></textarea>
          <span class="help">{t.inviteHelp}</span>
        </div>
        <div class="field">
          <label for="join-server">{t.serverLabel}</label>
          <input id="join-server" bind:value={flow.serverName} maxlength="64" autocomplete="off" />
          <span class="help">{t.serverHelp}</span>
        </div>
        {#if flow.error}<p class="notice" role="alert">{flow.error}</p>{/if}
        <div class="actions">
          <button type="submit" class="btn primary" disabled={flow.busy || connected || flow.invite.trim() === ''}>{t.add}</button>
        </div>
      </form>
    {:else}
      <p class="help">{t.needRequest}</p>
    {/if}

    <div class="actions leave">
      <button type="button" class="btn" onclick={() => app.go('endpoints')}>{t.back}</button>
    </div>
  {/if}
</section>

<style>
  h2,
  h3 {
    font-weight: 600;
  }

  .help {
    color: var(--c-text-2);
  }

  .code {
    font-family: var(--font-num);
    white-space: pre-wrap;
    word-break: break-all;
    border: 1px solid var(--c-text-3);
    border-radius: var(--r-ctl);
    padding: var(--s-2) var(--s-3);
    margin: var(--s-2) 0;
  }

  .form {
    display: grid;
    gap: var(--s-4);
    max-width: 560px;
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
