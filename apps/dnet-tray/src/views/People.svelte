<script lang="ts">
  /**
   * T262, T269 — who can use one of your servers, and adding someone by one scan or one link (ADR-0019). The server
   * decides what this computer may do; the page shows only the buttons that answer would allow.
   */
  import { onMount, untrack } from 'svelte';
  import PendingChanges from '../components/PendingChanges.svelte';
  import { heldId } from '../lib/held';
  import Qr from '../components/Qr.svelte';
  import type { AppState } from '../lib/app.svelte';
  import type { Member, MemberList, Outcome } from '../lib/bridge';
  import { copyText } from '../lib/clipboard';
  import { en, fill } from '../lib/messages';
  import type { EndpointView } from '../lib/model';

  let { app }: { app: AppState } = $props();

  const t = en.views.people;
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
  let held = $state.raw<{ again: () => Promise<Outcome>; adding: boolean } | null>(null);
  let asked = $state(0);
  let start = $state<string | null>(null);
  /** The new person's pass, on screen until "Done". Whoever holds it can use the server. */
  let made = $state.raw<string | null>(null);
  let theirName = $state('');
  let copied = $state(false);
  let copyFailed = $state(false);
  let removing = $state<string | null>(null);

  let user = $state('ubuntu');
  let keys = $state<string[]>([]);
  let keyChoice = $state(OTHER);
  let keyPath = $state('');
  let turningOn = $state(false);
  let turnOnError = $state<string | null>(null);
  const key = $derived(keyChoice === OTHER ? keyPath.trim() : keyChoice);

  const connected = $derived(app.tunnelUp);

  // The connection came up: the server can be asked now.
  $effect(() => {
    if (connected) untrack(() => {
      if (loaded && serverId !== '' && list === null && !listing) void load();
    });
  });

  onMount(() => {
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
    void load();
  }

  /** Ask for something that may wait for approval; `done` runs with its answer. */
  async function run<T extends Outcome>(ask: () => Promise<T>, done: (outcome: T) => void, adding = false, byItself = true): Promise<void> {
    busy = true;
    error = null;
    dropped = false;
    const outcome = await ask();
    busy = false;
    if (outcome.ok) {
      held = null;
      done(outcome);
    } else if (outcome.code === 'ApprovalRequired') {
      // Asked again only to collect an answer: should that be held anew, the person presses Approve.
      held = { adding, again: () => run(ask, done, adding, false).then(() => ({ ok: true as const })) };
      asked += 1;
      start = byItself ? heldId(outcome.reason) : null;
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

  function add(event: Event): void {
    event.preventDefault();
    const id = serverId;
    const name = theirName.trim() === '' ? t.unnamed : theirName.trim();
    const may = alsoInvite;
    copied = false;
    copyFailed = false;
    void run(
      () => app.bridge.createJoinCode(id, name, may),
      (outcome) => {
        if (outcome.made) made = outcome.made.pass;
      },
      true,
    );
  }

  /** The picture appears under the page's title: bring it up so that all of it can be seen. */
  function intoView(node: HTMLElement): void {
    node.scrollIntoView?.({ block: 'start' });
  }

  function finished(): void {
    made = null;
    theirName = '';
    void load();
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
      <PendingChanges {app} {asked} {start} onsettled={(applied, gone) => void settled(applied, gone)} />
      <p class="notice" role="status">{held.adding ? t.held : t.heldChange}</p>
    {/if}
    {#if dropped}<p class="notice" role="status">{t.dropped}</p>{/if}
    {#if error}<p class="notice" role="alert">{error}</p>{/if}
    {#if listing || busy}<p class="notice" role="status">{t.asking}</p>{/if}

    {#if made}
      <div class="card" use:intoView>
        <h2>{t.passHeading}</h2>
        <p>{t.passBody}</p>
        <Qr text={made} label={t.passLabel} />
        <p class="notice">{t.passWarning}</p>
        <div class="actions">
          <button type="button" class="btn primary" onclick={() => copy(made ?? '')}>{t.copy}</button>
          <button type="button" class="btn" onclick={finished}>{t.done}</button>
        </div>
        {#if copied}<span class="help" role="status">{t.copied}</span>{/if}
        {#if copyFailed}
          <p class="notice" role="status">{t.copyFailed}</p>
          <p class="pass" data-testid="pass">{made}</p>
        {/if}
      </div>
    {:else if list}
      <h2>{t.addHeading}</h2>
      {#if !list.me.canInvite}
        <p class="help">{t.notAllowed}</p>
      {:else}
        <p class="help">{t.addBody}</p>
        <form class="form" onsubmit={add}>
          <div class="field narrow">
            <label for="ppl-name">{t.nameLabel}</label>
            <input id="ppl-name" bind:value={theirName} maxlength="32" autocomplete="off" spellcheck="false" />
          </div>
          {#if list.me.owner}
            <label class="check"><input type="checkbox" bind:checked={alsoInvite} /> {t.alsoInvite}</label>
          {/if}
          <div class="actions">
            <button type="submit" class="btn primary" disabled={busy || held !== null}>{t.make}</button>
          </div>
        </form>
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

      {#if !list.me.owner}<p class="help">{t.leaveHow}</p>{/if}
    {:else if listError}
      <p class="notice" role="alert">{listError}</p>
      <div class="actions">
        {#if !connected}<button type="button" class="btn primary" onclick={() => void app.turnOn()}>{t.connect}</button>{/if}
        <button type="button" class="btn" class:primary={connected} disabled={listing} onclick={() => void load()}>{t.retry}</button>
      </div>

      <h2>{t.turnOnHeading}</h2>
      <p class="help">{t.turnOnBody}</p>
      <form class="form" onsubmit={turnOn}>
        <div class="field narrow">
          <label for="ppl-user">{t.userLabel}</label>
          <input id="ppl-user" bind:value={user} maxlength="32" autocomplete="off" spellcheck="false" required disabled={turningOn} />
          <span class="help">{t.userHelp}</span>
        </div>
        <div class="field">
          <label for="ppl-key">{t.keyLabel}</label>
          <select id="ppl-key" bind:value={keyChoice} disabled={turningOn}>
            {#each keys as k (k)}<option value={k}>{k}</option>{/each}
            <option value={OTHER}>{t.keyOther}</option>
          </select>
          {#if keyChoice === OTHER}
            <label class="sub" for="ppl-key-path">{t.keyPathLabel}</label>
            <input id="ppl-key-path" bind:value={keyPath} maxlength="1024" autocomplete="off" spellcheck="false" required disabled={turningOn} />
            <span class="help">{t.keyPathHelp}</span>
          {/if}
          <span class="help">{t.keyHelp}</span>
        </div>
        {#if turnOnError}<p class="notice" role="alert">{turnOnError}</p>{/if}
        {#if turningOn}<p class="notice" role="status">{t.turningOn}</p>{/if}
        <div class="actions">
          <button type="submit" class="btn" disabled={turningOn || user.trim() === '' || key === ''}>{t.turnOn}</button>
        </div>
      </form>
    {/if}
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

  .pass {
    font-family: var(--font-num);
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
