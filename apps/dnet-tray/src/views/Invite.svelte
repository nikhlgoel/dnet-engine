<script lang="ts">
  import { onMount } from 'svelte';
  import PendingChanges from '../components/PendingChanges.svelte';
  import type { AppState } from '../lib/app.svelte';
  import type { InvitedDevice, PreparedDevice } from '../lib/bridge';
  import { copyText } from '../lib/clipboard';
  import { wrapForPaste } from '../lib/guide';
  import { en, fill } from '../lib/messages';
  import type { EndpointView } from '../lib/model';

  let { app }: { app: AppState } = $props();

  const t = en.views.invite;

  /** Remembered per server, in this window's own storage: a user name and the path of a key file. Never the key. */
  const STORE = 'dnet.ssh.';
  const OTHER = '__other__';

  let servers = $state<EndpointView[]>([]);
  let loaded = $state(false);
  let serverId = $state('');
  let requestText = $state('');
  let user = $state('ubuntu');
  let keys = $state<string[]>([]);
  /** A path from the list, or `OTHER` to type one. */
  let keyChoice = $state<string>(OTHER);
  let keyPath = $state('');
  /** Doing it by hand: the script is shown to paste into a terminal, and what it printed is pasted back. */
  let manual = $state(false);
  let adding = $state(false);
  let prepared = $state<PreparedDevice | null>(null);
  let report = $state('');
  let invited = $state<InvitedDevice | null>(null);
  let busy = $state(false);
  let error = $state<string | null>(null);
  /** Making the invite waits for the person's approval (T160), because it holds the server's access details. */
  let held = $state(false);
  let dropped = $state(false);
  let asked = $state(0);
  let copied = $state<'script' | 'invite' | null>(null);
  let copyFailed = $state(false);

  /** What to paste into the server's terminal. The script comes from the service; it is shown and copied whole. */
  const block = $derived.by(() => {
    if (prepared === null) return '';
    try {
      return wrapForPaste(prepared.script, 'dnet-device.sh');
    } catch {
      return '';
    }
  });
  const serverName = $derived(servers.find((s) => s.id === serverId)?.label ?? '');
  const key = $derived(keyChoice === OTHER ? keyPath.trim() : keyChoice);

  function remembered(id: string): { user?: string; key?: string } {
    try {
      const value = JSON.parse(localStorage.getItem(STORE + id) ?? '{}') as Record<string, unknown>;
      return {
        user: typeof value.user === 'string' ? value.user : undefined,
        key: typeof value.key === 'string' ? value.key : undefined,
      };
    } catch {
      return {};
    }
  }

  function remember(): void {
    try {
      localStorage.setItem(STORE + serverId, JSON.stringify({ user: user.trim(), key }));
    } catch {
      // Not remembering is fine: the person types it again next time.
    }
  }

  /** Pick what was used last time for this server, or the one key file the computer has. */
  function recall(): void {
    const last = remembered(serverId);
    user = last.user ?? 'ubuntu';
    if (last.key !== undefined && keys.includes(last.key)) {
      keyChoice = last.key;
    } else if (last.key !== undefined) {
      keyChoice = OTHER;
      keyPath = last.key;
    } else if (keys.length === 1) {
      keyChoice = keys[0]!;
    } else {
      keyChoice = keys[0] ?? OTHER;
    }
  }

  onMount(() => {
    void (async () => {
      try {
        servers = await app.bridge.endpoints();
      } catch (e) {
        error = app.reason(e);
      }
      const wanted = app.inviteFor;
      serverId = servers.find((s) => s.id === wanted)?.id ?? servers[0]?.id ?? '';
      try {
        keys = await app.bridge.sshKeys();
      } catch {
        keys = [];
      }
      recall();
      loaded = true;
    })();
  });

  /** The whole thing in one go: add the device on the server over ssh, then ask for the invite. */
  async function addFriend(event: Event): Promise<void> {
    event.preventDefault();
    adding = true;
    error = null;
    dropped = false;
    const outcome = await app.bridge.addDeviceOverSsh(serverId, requestText.trim(), user.trim(), key);
    if (!outcome.ok || outcome.report === undefined) {
      adding = false;
      error = outcome.ok ? null : outcome.reason;
      return;
    }
    remember();
    report = outcome.report;
    adding = false;
    await makeInvite();
  }

  async function makeScript(event: Event): Promise<void> {
    event.preventDefault();
    busy = true;
    error = null;
    const outcome = await app.bridge.prepareDevice(serverId, requestText.trim());
    busy = false;
    if (outcome.ok && outcome.prepared) prepared = outcome.prepared;
    else error = outcome.ok ? null : outcome.reason;
  }

  async function copy(what: 'script' | 'invite', text: string): Promise<void> {
    const ok = await copyText(text);
    copied = ok ? what : null;
    copyFailed = !ok;
  }

  /** Ask for the invite. The first time it waits for approval; once approved, asking again returns it. */
  async function makeInvite(event?: Event): Promise<void> {
    event?.preventDefault();
    busy = true;
    error = null;
    dropped = false;
    const outcome = await app.bridge.finishDevice(serverId, requestText.trim(), report);
    busy = false;
    if (outcome.ok && outcome.invited) {
      invited = outcome.invited;
      held = false;
      // What was pasted is not kept: the invite is all that is left of it.
      report = '';
    } else if (!outcome.ok && outcome.code === 'ApprovalRequired') {
      held = true;
      asked += 1;
    } else {
      held = false;
      error = outcome.ok ? null : outcome.reason;
    }
  }

  /** A waiting change was approved or dropped in the list. Approved: ask again, and the invite is handed over. */
  async function settled(applied: boolean): Promise<void> {
    if (!held) return;
    if (applied) {
      await makeInvite();
    } else {
      held = false;
      dropped = true;
    }
  }

  /** The person approved it somewhere else (the command line): ask now. A request still waiting is not asked twice. */
  async function checkAgain(): Promise<void> {
    const waiting = await app.bridge.pending().catch(() => []);
    if (waiting.some((c) => c.what.includes('Making an invite'))) {
      error = null;
      return;
    }
    await makeInvite();
  }

  function another(): void {
    requestText = '';
    prepared = null;
    report = '';
    invited = null;
    error = null;
    held = false;
    dropped = false;
    copied = null;
    manual = false;
  }
</script>

<section class="view" aria-labelledby="invite-title">
  <h1 id="invite-title">{t.title}</h1>
  <p class="lede">{t.lede}</p>

  {#if loaded && servers.length === 0}
    <p class="notice" role="status">{t.noServers}</p>
  {:else if invited}
    <h2>{t.stepSend}</h2>
    <div class="card">
      <p>{fill(t.sendBody, { name: invited.name, address: invited.address })}</p>
      <pre class="code" data-testid="invite-text">{invited.invite}</pre>
      <div class="actions">
        <button type="button" class="btn primary" aria-label={`${t.copy}: ${t.stepSend}`} onclick={() => copy('invite', invited?.invite ?? '')}>{t.copy}</button>
        <button type="button" class="btn" onclick={another}>{t.another}</button>
      </div>
      {#if copied === 'invite'}<span class="help" role="status">{t.copied}</span>{/if}
      {#if copyFailed}<p class="notice" role="status">{t.copyFailed}</p>{/if}
      <p class="help">{t.removeNote}</p>
    </div>
  {:else if held}
    <h2>{t.heldTitle}</h2>
    <p class="notice" role="status">{t.held}</p>
    <PendingChanges {app} {asked} onsettled={(applied) => void settled(applied)} />
    <div class="actions">
      <button type="button" class="btn" onclick={() => void checkAgain()}>{t.checkAgain}</button>
    </div>
    {#if error}<p class="notice" role="alert">{error}</p>{/if}
  {:else if loaded}
    {#if servers.length > 1}
      <div class="field narrow">
        <label for="inv-server">{t.serverLabel}</label>
        <select id="inv-server" bind:value={serverId} onchange={recall} disabled={prepared !== null || adding}>
          {#each servers as s (s.id)}<option value={s.id}>{s.label}</option>{/each}
        </select>
      </div>
    {:else}
      <p class="help">{t.serverLabel}: <strong>{serverName}</strong></p>
    {/if}

    {#if dropped}<p class="notice" role="status">{t.dropped}</p>{/if}

    {#if prepared === null}
      <h2>{t.stepRequest}</h2>
      <form class="form" onsubmit={manual ? makeScript : addFriend}>
        <div class="field">
          <label for="inv-request">{t.requestLabel}</label>
          <textarea id="inv-request" bind:value={requestText} rows="4" spellcheck="false" required disabled={adding}></textarea>
          <span class="help">{t.requestHelp}</span>
        </div>

        {#if !manual}
          <h3>{t.loginTitle}</h3>
          <div class="field narrow">
            <label for="inv-user">{t.userLabel}</label>
            <input id="inv-user" bind:value={user} maxlength="32" autocomplete="off" spellcheck="false" required disabled={adding} />
            <span class="help">{t.userHelp}</span>
          </div>
          <div class="field">
            <label for="inv-key">{t.keyLabel}</label>
            <select id="inv-key" bind:value={keyChoice} disabled={adding}>
              {#each keys as k (k)}<option value={k}>{k}</option>{/each}
              <option value={OTHER}>{t.keyOther}</option>
            </select>
            {#if keyChoice === OTHER}
              <label class="sub" for="inv-key-path">{t.keyPathLabel}</label>
              <input id="inv-key-path" bind:value={keyPath} maxlength="1024" autocomplete="off" spellcheck="false" required disabled={adding} />
              <span class="help">{t.keyPathHelp}</span>
            {/if}
            <span class="help">{t.keyHelp}</span>
          </div>
        {/if}

        {#if error}<p class="notice" role="alert">{error}</p>{/if}
        {#if adding}<p class="notice" role="status">{t.adding}</p>{/if}
        <div class="actions">
          {#if manual}
            <button type="submit" class="btn primary" disabled={busy || requestText.trim() === ''}>{t.makeScript}</button>
          {:else}
            <button type="submit" class="btn primary" disabled={adding || busy || requestText.trim() === '' || user.trim() === '' || key === ''}>{t.addFriend}</button>
            <button type="button" class="btn" disabled={adding} onclick={() => (manual = true)}>{t.byHand}</button>
          {/if}
        </div>
        {#if !manual}<span class="help">{t.byHandNote}</span>{/if}
      </form>
    {:else}
      <h2>{t.stepRun}</h2>
      <p>{fill(t.runBody, { name: prepared.name })}</p>
      <div class="field">
        <label for="inv-block">{t.commands}</label>
        <textarea id="inv-block" readonly rows="8" value={block}></textarea>
      </div>
      <div class="actions">
        <button type="button" class="btn primary" aria-label={`${t.copy}: ${t.commands}`} onclick={() => copy('script', block)}>{t.copy}</button>
      </div>
      {#if copied === 'script'}<span class="help" role="status">{t.copied}</span>{/if}
      {#if copyFailed}<p class="notice" role="status">{t.copyFailed}</p>{/if}

      <h2>{t.stepReport}</h2>
      <form class="form" onsubmit={makeInvite}>
        <div class="field">
          <label for="inv-report">{t.reportLabel}</label>
          <textarea id="inv-report" bind:value={report} rows="6" spellcheck="false" required></textarea>
          <span class="help">{t.reportHelp}</span>
        </div>
        {#if error}<p class="notice" role="alert">{error}</p>{/if}
        <div class="actions">
          <button type="submit" class="btn primary" disabled={busy || report.trim() === ''}>{t.makeInvite}</button>
        </div>
      </form>
    {/if}
  {/if}

  <div class="actions leave">
    <button type="button" class="btn" onclick={() => app.go('endpoints')}>{t.back}</button>
  </div>
</section>

<style>
  h2,
  h3 {
    font-weight: 600;
  }

  .help {
    color: var(--c-text-2);
  }

  .narrow {
    max-width: 360px;
  }

  .sub {
    display: block;
    margin-top: var(--s-2);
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
