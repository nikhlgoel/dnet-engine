<script lang="ts">
  /**
   * T262 — who can use one of your servers, and adding someone with a short code (ADR-0018). The server decides what
   * this computer may do; the page shows only the buttons that answer would allow.
   */
  import { onMount } from 'svelte';
  import PendingChanges from '../components/PendingChanges.svelte';
  import Qr from '../components/Qr.svelte';
  import type { AppState } from '../lib/app.svelte';
  import type { Member, MemberList, Outcome } from '../lib/bridge';
  import { copyText } from '../lib/clipboard';
  import { en, fill } from '../lib/messages';
  import type { EndpointView } from '../lib/model';

  let { app }: { app: AppState } = $props();

  const t = en.views.people;
  const ssh = en.views.invite;
  const OTHER = '__other__';

  let servers = $state<EndpointView[]>([]);
  let serverId = $state('');
  let loaded = $state(false);
  let list = $state.raw<MemberList | null>(null);
  let listError = $state<string | null>(null);
  let listing = $state(false);
  let alsoInvite = $state(false);
  let busy = $state(false);
  let error = $state<string | null>(null);
  let dropped = $state(false);
  /** What waits for approval: asking it again is how its answer is collected. */
  let held = $state.raw<{ again: () => Promise<Outcome>; code: boolean } | null>(null);
  let asked = $state(0);
  let made = $state.raw<{ code: string; until: number } | null>(null);
  let now = $state(Date.now());
  let copied = $state(false);
  let copyFailed = $state(false);
  let removing = $state<string | null>(null);
  let leaving = $state(false);

  let user = $state('ubuntu');
  let keys = $state<string[]>([]);
  let keyChoice = $state(OTHER);
  let keyPath = $state('');
  let turningOn = $state(false);
  let turnOnError = $state<string | null>(null);
  const key = $derived(keyChoice === OTHER ? keyPath.trim() : keyChoice);

  const secondsLeft = $derived(made === null ? 0 : Math.max(0, Math.ceil((made.until - now) / 1000)));
  const timeLeft = $derived(`${Math.floor(secondsLeft / 60)}:${String(secondsLeft % 60).padStart(2, '0')}`);
  const connected = $derived(app.tunnelUp);

  onMount(() => {
    const timer = setInterval(() => (now = Date.now()), 1000);
    void (async () => {
      const wanted = app.inviteFor;
      app.inviteFor = null;
      try {
        servers = await app.bridge.endpoints();
      } catch (e) {
        listError = app.reason(e);
      }
      serverId = servers.find((s) => s.id === wanted)?.id ?? servers[0]?.id ?? '';
      try {
        keys = await app.bridge.sshKeys();
      } catch {
        keys = [];
      }
      keyChoice = keys[0] ?? OTHER;
      loaded = true;
      if (serverId !== '') await load();
    })();
    return () => clearInterval(timer);
  });

  async function load(): Promise<void> {
    const id = serverId;
    listing = true;
    listError = null;
    const outcome = await app.bridge.members(id);
    // Another server was chosen while this one was answering: its answer is not shown under the other's name.
    if (id !== serverId) return;
    listing = false;
    if (outcome.ok && outcome.list) list = outcome.list;
    else {
      list = null;
      listError = outcome.ok ? null : outcome.reason;
    }
  }

  function choose(): void {
    list = null;
    made = null;
    held = null;
    error = null;
    dropped = false;
    removing = null;
    leaving = false;
    void load();
  }

  /** Ask for something that may wait for approval; `done` runs with its answer. */
  async function run<T extends Outcome>(ask: () => Promise<T>, done: (outcome: T) => void, code = false): Promise<void> {
    busy = true;
    error = null;
    dropped = false;
    const outcome = await ask();
    busy = false;
    if (outcome.ok) {
      held = null;
      done(outcome);
    } else if (outcome.code === 'ApprovalRequired') {
      held = { code, again: () => run(ask, done, code).then(() => ({ ok: true as const })) };
      asked += 1;
    } else {
      held = null;
      error = outcome.reason;
    }
  }

  async function settled(applied: boolean, gone: boolean): Promise<void> {
    const waiting = held;
    if (waiting === null) return;
    if (gone) {
      held = null;
      dropped = true;
      return;
    }
    // The question was left unanswered (the prompt was closed): it is still waiting.
    if (!applied && (await app.bridge.pending().catch(() => [])).length > 0) return;
    await waiting.again();
  }

  function makeCode(): void {
    const id = serverId;
    const may = alsoInvite;
    copied = false;
    copyFailed = false;
    void run(
      () => app.bridge.createJoinCode(id, may),
      (outcome) => {
        if (outcome.made) made = { code: outcome.made.code, until: Date.now() + outcome.made.validForSeconds * 1000 };
        now = Date.now();
      },
      true,
    );
  }

  function remove(member: Member): void {
    const id = serverId;
    removing = null;
    void run(
      () => app.bridge.removeMember(id, member.key),
      () => void load(),
    );
  }

  function allow(member: Member): void {
    const id = serverId;
    void run(
      () => app.bridge.setMemberInvite(id, member.key, !member.canInvite),
      () => void load(),
    );
  }

  function leave(): void {
    const id = serverId;
    leaving = false;
    void run(
      () => app.bridge.leaveServer(id),
      () => app.go('endpoints'),
    );
  }

  async function copy(text: string): Promise<void> {
    const ok = await copyText(text);
    copied = ok;
    copyFailed = !ok;
  }

  async function turnOn(event: Event): Promise<void> {
    event.preventDefault();
    turningOn = true;
    turnOnError = null;
    const outcome = await app.bridge.turnOnJoinCodes(serverId, user.trim(), key);
    turningOn = false;
    if (outcome.ok) await load();
    else turnOnError = outcome.reason;
  }

  function about(member: Member): string {
    const parts: string[] = [];
    if (member.me) parts.push(t.you);
    if (member.owner) parts.push(t.owner);
    else if (member.invitedBy !== null) parts.push(fill(t.invitedBy, { name: member.invitedBy }));
    if (member.canInvite && !member.owner) parts.push(t.canAdd);
    return parts.join(', ');
  }
</script>

<section class="view" aria-labelledby="people-title">
  <h1 id="people-title">{t.title}</h1>

  {#if loaded && servers.length === 0}
    <p class="notice" role="status">{t.noServers}</p>
  {:else if loaded}
    {#if servers.length > 1}
      <div class="field narrow">
        <label for="ppl-server">{t.serverLabel}</label>
        <select id="ppl-server" bind:value={serverId} onchange={choose} disabled={busy || held !== null || turningOn}>
          {#each servers as s (s.id)}<option value={s.id}>{s.label}</option>{/each}
        </select>
      </div>
    {:else}
      <p class="help">{t.serverLabel}: <strong>{servers[0]?.label}</strong></p>
    {/if}

    {#if held}
      <PendingChanges {app} {asked} onsettled={(applied, gone) => void settled(applied, gone)} />
      <p class="notice" role="status">{held.code ? t.held : t.heldChange}</p>
    {/if}
    {#if dropped}<p class="notice" role="status">{t.dropped}</p>{/if}
    {#if error}<p class="notice" role="alert">{error}</p>{/if}
    {#if listing || busy}<p class="notice" role="status">{t.asking}</p>{/if}

    {#if list}
      <h2>{t.addHeading}</h2>
      {#if !list.me.canInvite}
        <p class="help">{t.notAllowed}</p>
      {:else if made && secondsLeft > 0}
        <div class="card">
          <h3>{t.codeHeading}</h3>
          <p class="big" data-testid="join-code">{made.code}</p>
          <p class="help">{fill(t.expires, { time: timeLeft })}</p>
          <Qr text={made.code} label={t.codeLabel} />
          <div class="actions">
            <button type="button" class="btn primary" onclick={() => copy(made?.code ?? '')}>{t.copy}</button>
            <button type="button" class="btn" disabled={busy || held !== null} onclick={makeCode}>{t.another}</button>
          </div>
          {#if copied}<span class="help" role="status">{t.copied}</span>{/if}
          {#if copyFailed}<p class="notice" role="status">{t.copyFailed}</p>{/if}
        </div>
      {:else}
        <p class="help">{t.addBody}</p>
        {#if made}<p class="notice" role="status">{t.expired}</p>{/if}
        {#if list.me.owner}
          <label class="check"><input type="checkbox" bind:checked={alsoInvite} /> {t.alsoInvite}</label>
        {/if}
        <div class="actions">
          <button type="button" class="btn primary" disabled={busy || held !== null} onclick={makeCode}>{t.make}</button>
        </div>
      {/if}

      <h2>{t.listHeading}</h2>
      <ul class="panel" aria-label={t.listHeading}>
        {#each list.members as member (member.key)}
          <li class="row">
            <div class="text">
              <strong class="disp">{member.name}</strong>
              <span class="help">{removing === member.key ? fill(t.removeAsk, { name: member.name }) : about(member)}</span>
            </div>
            {#if !member.me && !member.owner && (list.me.owner || list.me.canInvite)}
              <div class="actions">
                {#if removing === member.key}
                  <button type="button" class="btn" disabled={busy || held !== null} onclick={() => remove(member)}>{t.removeYes}</button>
                  <button type="button" class="btn" onclick={() => (removing = null)}>{t.keep}</button>
                {:else}
                  {#if list.me.owner}
                    <button
                      type="button"
                      class="btn"
                      aria-label={fill(member.canInvite ? t.disallowLabel : t.allowLabel, { name: member.name })}
                      disabled={busy || held !== null}
                      onclick={() => allow(member)}>{member.canInvite ? t.disallow : t.allow}</button
                    >
                  {/if}
                  <button type="button" class="btn" aria-label={fill(t.removeLabel, { name: member.name })} disabled={busy || held !== null} onclick={() => (removing = member.key)}>{t.remove}</button>
                {/if}
              </div>
            {/if}
          </li>
        {/each}
      </ul>

      {#if !list.me.owner}
        {#if leaving}
          <p class="notice" role="status">{t.leaveAsk}</p>
          <div class="actions">
            <button type="button" class="btn" disabled={busy || connected} onclick={leave}>{t.leaveYes}</button>
            <button type="button" class="btn" onclick={() => (leaving = false)}>{t.stay}</button>
          </div>
        {:else}
          <div class="actions">
            <button type="button" class="btn" disabled={busy || connected} onclick={() => (leaving = true)}>{t.leave}</button>
          </div>
        {/if}
      {/if}
    {:else if listError}
      <p class="notice" role="alert">{listError}</p>
      <div class="actions">
        <button type="button" class="btn primary" disabled={listing} onclick={() => void load()}>{t.retry}</button>
      </div>

      <h2>{t.turnOnHeading}</h2>
      <p class="help">{t.turnOnBody}</p>
      <form class="form" onsubmit={turnOn}>
        <div class="field narrow">
          <label for="ppl-user">{ssh.userLabel}</label>
          <input id="ppl-user" bind:value={user} maxlength="32" autocomplete="off" spellcheck="false" required disabled={turningOn} />
          <span class="help">{ssh.userHelp}</span>
        </div>
        <div class="field">
          <label for="ppl-key">{ssh.keyLabel}</label>
          <select id="ppl-key" bind:value={keyChoice} disabled={turningOn}>
            {#each keys as k (k)}<option value={k}>{k}</option>{/each}
            <option value={OTHER}>{ssh.keyOther}</option>
          </select>
          {#if keyChoice === OTHER}
            <label class="sub" for="ppl-key-path">{ssh.keyPathLabel}</label>
            <input id="ppl-key-path" bind:value={keyPath} maxlength="1024" autocomplete="off" spellcheck="false" required disabled={turningOn} />
            <span class="help">{ssh.keyPathHelp}</span>
          {/if}
          <span class="help">{ssh.keyHelp}</span>
        </div>
        {#if turnOnError}<p class="notice" role="alert">{turnOnError}</p>{/if}
        {#if turningOn}<p class="notice" role="status">{t.turningOn}</p>{/if}
        <div class="actions">
          <button type="submit" class="btn" disabled={turningOn || user.trim() === '' || key === ''}>{t.turnOn}</button>
        </div>
        <span class="help">{t.turnOnAfter}</span>
      </form>
    {/if}
  {/if}

  <div class="actions leave">
    <button type="button" class="btn" onclick={() => app.go('endpoints')}>{t.back}</button>
    <button type="button" class="btn quiet" disabled={!loaded} onclick={() => { app.inviteFor = serverId || null; app.go('invite'); }}>{t.longWay}</button>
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

  .check {
    display: flex;
    gap: var(--s-2);
    align-items: center;
  }

  .big {
    font-family: var(--font-num);
    font-size: var(--fs-2xl);
    user-select: all;
    overflow-wrap: anywhere;
  }

  .form {
    display: grid;
    gap: var(--s-4);
    max-width: 560px;
  }

  .row {
    display: flex;
    gap: var(--s-3);
    align-items: center;
    flex-wrap: wrap;
  }

  .text {
    display: grid;
    flex: 1;
    min-width: 0;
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
