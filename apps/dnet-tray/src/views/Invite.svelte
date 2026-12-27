<script lang="ts">
  import { onMount } from 'svelte';
  import PendingChanges from '../components/PendingChanges.svelte';
  import Qr from '../components/Qr.svelte';
  import type { AppState } from '../lib/app.svelte';
  import type { InvitedDevice, PreparedDevice } from '../lib/bridge';
  import { copyText } from '../lib/clipboard';
  import { InviteFlow } from '../lib/flows.svelte';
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
  let keys = $state<string[]>([]);
  let copied = $state<'script' | 'invite' | null>(null);
  let copyFailed = $state(false);
  /** The code carries the invite, so it is on screen only when asked for. */
  let showCode = $state(false);

  /** The place in the flow is the app's, so looking at another page does not start it again (T247). */
  const flow = $derived(app.invite);

  /** What to paste into the server's terminal. The script comes from the service; it is shown and copied whole. */
  const block = $derived.by(() => {
    if (flow.prepared === null) return '';
    try {
      return wrapForPaste(flow.prepared.script, 'dnet-device.sh');
    } catch {
      return '';
    }
  });
  const serverName = $derived(servers.find((s) => s.id === flow.serverId)?.label ?? '');
  const key = $derived(flow.keyChoice === OTHER ? flow.keyPath.trim() : flow.keyChoice);

  $effect(() => flow.save());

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

  function remember(id: string, user: string, path: string): void {
    try {
      localStorage.setItem(STORE + id, JSON.stringify({ user, key: path }));
    } catch {
      // Not remembering is fine: the person types it again next time.
    }
  }

  /** Pick what was used last time for this server, or the one key file the computer has. */
  function recall(): void {
    const last = remembered(flow.serverId);
    flow.user = last.user ?? 'ubuntu';
    if (last.key !== undefined && keys.includes(last.key)) {
      flow.keyChoice = last.key;
    } else if (last.key !== undefined) {
      flow.keyChoice = OTHER;
      flow.keyPath = last.key;
    } else {
      flow.keyChoice = keys[0] ?? OTHER;
    }
  }

  onMount(() => {
    void (async () => {
      // Pressing "Add a friend's device" on another server is a new start; coming back to the same one is not.
      const wanted = app.inviteFor;
      app.inviteFor = null;
      if (wanted !== null && app.invite.serverId !== '' && wanted !== app.invite.serverId) app.invite = new InviteFlow();
      const f = app.invite;
      let read = false;
      try {
        servers = await app.bridge.endpoints();
        read = true;
      } catch (e) {
        f.error = app.reason(e);
      }
      // Never carried to another server: a script or an invite belongs to the server it was made for. A list that
      // could not be read says nothing about which server that is, so the choice is left as it was.
      if (read) f.serverId = servers.find((s) => s.id === (wanted ?? f.serverId))?.id ?? servers[0]?.id ?? '';
      else if (wanted !== null) f.serverId = wanted;
      try {
        keys = await app.bridge.sshKeys();
      } catch {
        keys = [];
      }
      if (f.keyChoice === '') recall();
      else if (f.keyChoice !== OTHER && !keys.includes(f.keyChoice)) {
        f.keyPath = f.keyChoice;
        f.keyChoice = OTHER;
      }
      loaded = true;
      // The window was closed with a script on screen: the same request brings it back.
      if (f.manual && f.scripted && f.prepared === null && f.invited === null) await prepare();
    })();
  });

  /** The whole thing in one go: add the device on the server over ssh, then ask for the invite. */
  async function addFriend(event: Event): Promise<void> {
    event.preventDefault();
    const f = flow;
    const path = key;
    f.adding = true;
    f.error = null;
    f.dropped = false;
    const outcome = await app.bridge.addDeviceOverSsh(f.serverId, f.requestText.trim(), f.user.trim(), path);
    if (!outcome.ok || outcome.report === undefined) {
      f.adding = false;
      f.error = outcome.ok ? null : outcome.reason;
      return;
    }
    remember(f.serverId, f.user.trim(), path);
    f.report = outcome.report;
    f.adding = false;
    await makeInvite();
  }

  async function prepare(): Promise<void> {
    const f = flow;
    f.busy = true;
    f.error = null;
    const outcome = await app.bridge.prepareDevice(f.serverId, f.requestText.trim());
    f.busy = false;
    if (outcome.ok && outcome.prepared) {
      f.prepared = outcome.prepared;
      f.scripted = true;
    } else {
      f.error = outcome.ok ? null : outcome.reason;
    }
    f.save();
  }

  function makeScript(event: Event): void {
    event.preventDefault();
    void prepare();
  }

  async function copy(what: 'script' | 'invite', text: string): Promise<void> {
    const ok = await copyText(text);
    copied = ok ? what : null;
    copyFailed = !ok;
  }

  /** Ask for the invite. The first time it waits for approval; once approved, asking again returns it. */
  async function makeInvite(event?: Event): Promise<void> {
    event?.preventDefault();
    const f = flow;
    f.busy = true;
    f.error = null;
    f.dropped = false;
    const outcome = await app.bridge.finishDevice(f.serverId, f.requestText.trim(), f.report);
    f.busy = false;
    if (outcome.ok && outcome.invited) {
      f.invited = outcome.invited;
      f.held = false;
      // What was pasted is not kept: the invite is all that is left of it.
      f.report = '';
    } else if (!outcome.ok && outcome.code === 'ApprovalRequired') {
      f.held = true;
      f.asked += 1;
    } else {
      f.held = false;
      f.error = outcome.ok ? null : outcome.reason;
    }
  }

  /** A waiting change was approved or dropped in the list. Approved: ask again, and the invite is handed over. */
  async function settled(applied: boolean): Promise<void> {
    if (!flow.held) return;
    if (applied) {
      await makeInvite();
    } else {
      flow.held = false;
      flow.dropped = true;
    }
  }

  /** The person approved it somewhere else (the command line): ask now. A request still waiting is not asked twice. */
  async function checkAgain(): Promise<void> {
    const waiting = await app.bridge.pending().catch(() => []);
    if (waiting.some((c) => c.what.includes('Making an invite'))) {
      flow.error = null;
      return;
    }
    await makeInvite();
  }

  function another(): void {
    const next = new InviteFlow();
    next.serverId = flow.serverId;
    app.invite = next;
    copied = null;
    showCode = false;
    recall();
  }
</script>

<section class="view" aria-labelledby="invite-title">
  <h1 id="invite-title">{t.title}</h1>
  <p class="lede">{t.lede}</p>

  {#if loaded && servers.length === 0}
    <p class="notice" role="status">{t.noServers}</p>
  {:else if flow.invited}
    <h2>{t.stepSend}</h2>
    <div class="card">
      <p>{fill(t.sendBody, { name: flow.invited.name, address: flow.invited.address })}</p>
      <pre class="code" data-testid="invite-text">{flow.invited.invite}</pre>
      <div class="actions">
        <button type="button" class="btn primary" aria-label={`${t.copy}: ${t.stepSend}`} onclick={() => copy('invite', flow.invited?.invite ?? '')}>{t.copy}</button>
        <button type="button" class="btn" aria-expanded={showCode} onclick={() => (showCode = !showCode)}>{showCode ? t.hideCode : t.showCode}</button>
        <button type="button" class="btn" onclick={another}>{t.another}</button>
      </div>
      {#if showCode}
        <Qr text={flow.invited.invite} label={t.codeLabel} />
        <p class="help">{t.codeHelp}</p>
      {/if}
      {#if copied === 'invite'}<span class="help" role="status">{t.copied}</span>{/if}
      {#if copyFailed}<p class="notice" role="status">{t.copyFailed}</p>{/if}
      <p class="help">{t.removeNote}</p>
    </div>
  {:else if flow.held}
    <h2>{t.heldTitle}</h2>
    <p class="notice" role="status">{t.held}</p>
    <PendingChanges {app} asked={flow.asked} onsettled={(applied) => void settled(applied)} />
    <div class="actions">
      <button type="button" class="btn" onclick={() => void checkAgain()}>{t.checkAgain}</button>
    </div>
    {#if flow.error}<p class="notice" role="alert">{flow.error}</p>{/if}
  {:else if loaded}
    {#if servers.length > 1}
      <div class="field narrow">
        <label for="inv-server">{t.serverLabel}</label>
        <select id="inv-server" bind:value={flow.serverId} onchange={recall} disabled={flow.prepared !== null || flow.adding}>
          {#each servers as s (s.id)}<option value={s.id}>{s.label}</option>{/each}
        </select>
      </div>
    {:else}
      <p class="help">{t.serverLabel}: <strong>{serverName}</strong></p>
    {/if}

    {#if flow.dropped}<p class="notice" role="status">{t.dropped}</p>{/if}

    {#if flow.prepared === null}
      <h2>{t.stepRequest}</h2>
      <form class="form" onsubmit={flow.manual ? makeScript : addFriend}>
        <div class="field">
          <label for="inv-request">{t.requestLabel}</label>
          <textarea id="inv-request" bind:value={flow.requestText} rows="4" spellcheck="false" required disabled={flow.adding}></textarea>
          <span class="help">{t.requestHelp}</span>
        </div>

        {#if !flow.manual}
          <h3>{t.loginTitle}</h3>
          <div class="field narrow">
            <label for="inv-user">{t.userLabel}</label>
            <input id="inv-user" bind:value={flow.user} maxlength="32" autocomplete="off" spellcheck="false" required disabled={flow.adding} />
            <span class="help">{t.userHelp}</span>
          </div>
          <div class="field">
            <label for="inv-key">{t.keyLabel}</label>
            <select id="inv-key" bind:value={flow.keyChoice} disabled={flow.adding}>
              {#each keys as k (k)}<option value={k}>{k}</option>{/each}
              <option value={OTHER}>{t.keyOther}</option>
            </select>
            {#if flow.keyChoice === OTHER}
              <label class="sub" for="inv-key-path">{t.keyPathLabel}</label>
              <input id="inv-key-path" bind:value={flow.keyPath} maxlength="1024" autocomplete="off" spellcheck="false" required disabled={flow.adding} />
              <span class="help">{t.keyPathHelp}</span>
            {/if}
            <span class="help">{t.keyHelp}</span>
          </div>
        {/if}

        {#if flow.error}<p class="notice" role="alert">{flow.error}</p>{/if}
        {#if flow.adding}<p class="notice" role="status">{t.adding}</p>{/if}
        <div class="actions">
          {#if flow.manual}
            <button type="submit" class="btn primary" disabled={flow.busy || flow.requestText.trim() === ''}>{t.makeScript}</button>
          {:else}
            <button type="submit" class="btn primary" disabled={flow.adding || flow.busy || flow.requestText.trim() === '' || flow.user.trim() === '' || key === ''}>{t.addFriend}</button>
            <button type="button" class="btn" disabled={flow.adding} onclick={() => (flow.manual = true)}>{t.byHand}</button>
          {/if}
        </div>
        {#if !flow.manual}<span class="help">{t.byHandNote}</span>{/if}
      </form>
    {:else}
      <h2>{t.stepRun}</h2>
      <p>{fill(t.runBody, { name: flow.prepared.name })}</p>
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
          <textarea id="inv-report" bind:value={flow.report} rows="6" spellcheck="false" required></textarea>
          <span class="help">{t.reportHelp}</span>
        </div>
        {#if flow.error}<p class="notice" role="alert">{flow.error}</p>{/if}
        <div class="actions">
          <button type="submit" class="btn primary" disabled={flow.busy || flow.report.trim() === ''}>{t.makeInvite}</button>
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
