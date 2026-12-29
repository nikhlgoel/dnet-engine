<script lang="ts">
  /**
   * T262, T269 — who can use the server in use, and adding someone by one scan or one pasted link (ADR-0019). The
   * server is asked through the connection to it, so the page first asks for that. It shows only the buttons the
   * server's answer would allow.
   */
  import { untrack } from 'svelte';
  import Qr from '../../components/Qr.svelte';
  import { plain } from '../../lib/sanitize';
  import Back from '../Back.svelte';
  import type { Phone } from '../phone.svelte';
  import Toggle from '../Toggle.svelte';
  import type { Member, MemberList, PassMade } from '../types';
  import { fill, w } from '../words';

  let { app }: { app: Phone } = $props();

  // The server this page was opened for: a switch elsewhere does not turn a button on another one.
  const id = untrack(() => app.state.selected);

  let list = $state.raw<MemberList | null>(null);
  /** The new person's QR and link, on screen until "Done". Holding it is holding their place on the server. */
  let made = $state.raw<string | null>(null);
  let theirName = $state('');
  let busy = $state(false);
  let alsoInvite = $state(false);
  let removing = $state<string | null>(null);
  let leaving = $state(false);
  let copied = $state(false);

  const connected = $derived(app.state.connection.state === 'connected' && app.state.selected === id);
  const serverName = $derived(app.state.servers.find((s) => s.id === id)?.label ?? '');

  // Read the list once the connection to the server is there.
  $effect(() => {
    if (connected) untrack(() => void load());
  });

  async function ask<T>(command: string, args: Record<string, unknown> = {}): Promise<T | undefined> {
    busy = true;
    const answer = await app.run<T>(command, { id, ...args });
    busy = false;
    return answer;
  }

  async function load() {
    const found = await ask<MemberList>('members');
    const clean = (m: Member) => ({ ...m, name: plain(m.name, 32), invitedBy: m.invitedBy === null ? null : plain(m.invitedBy, 32) });
    if (found) list = { me: clean(found.me), members: found.members.map(clean) };
  }

  async function make() {
    copied = false;
    const answer = await ask<PassMade>('add_person', { name: theirName.trim(), canInvite: alsoInvite });
    if (answer) made = plain(answer.pass, 8192);
  }

  async function done() {
    made = null;
    theirName = '';
    await load();
  }

  async function change(what: 'remove' | 'allow' | 'disallow', member: Member) {
    removing = null;
    if ((await ask('member_change', { change: what, key: member.key })) !== undefined) await load();
  }

  async function leave() {
    leaving = false;
    if ((await ask('member_change', { change: 'leave' })) !== undefined) app.back();
  }

  async function copy(text: string) {
    await app.run('copy', { text });
    copied = true;
  }

  function about(member: Member): string {
    const parts: string[] = [];
    if (member.me) parts.push(w.people.you);
    if (member.owner) parts.push(w.people.owner);
    else if (member.invitedBy !== null) parts.push(fill(w.people.invitedBy, { name: member.invitedBy }));
    if (member.canInvite && !member.owner) parts.push(w.people.canAdd);
    return parts.join(', ');
  }
</script>

<div class="page docked">
  <Back {app} />
  <h1>{w.people.title}</h1>
  {#if app.problem}<p class="problem" role="alert">{app.problem}</p>{/if}
  {#if busy}<p class="quiet" role="status">{w.people.asking}</p>{/if}

  {#if made}
    <p class="say">{w.people.scanSay}</p>
    <div class="picture"><Qr text={made} label={w.people.picture} /></div>
    <p class="warning" role="status">{w.people.passWarning}</p>
    <div class="stack">
      <button class="btn primary" onclick={() => void app.run('share', { text: made })}>{w.people.share}</button>
      <div class="also">
        <button class="linkish" onclick={() => void copy(made ?? '')}>{copied ? w.people.copied : w.people.copy}</button>
        <button class="linkish" disabled={busy} onclick={done}>{w.people.done}</button>
      </div>
    </div>
  {:else if !connected}
    <p class="say">{fill(w.people.connectFirst, { server: serverName })}</p>
    <button class="btn primary" onclick={() => void app.turnOn()}>{w.people.connect}</button>
  {:else if list}
    <h2>{w.people.add}</h2>
    {#if !list.me.canInvite}
      <p class="quiet">{w.people.notAllowed}</p>
    {:else}
      <p class="say">{w.people.say}</p>
      <label class="field">
        {w.people.theirName}
        <input type="text" bind:value={theirName} maxlength="32" autocomplete="off" />
      </label>
      {#if list.me.owner}
        <div class="rows"><Toggle title={w.people.alsoInvite} help={w.people.alsoInviteSay} checked={alsoInvite} onchange={(on) => (alsoInvite = on)} /></div>
      {/if}
      <button class="btn primary" disabled={busy} onclick={make}>{w.people.make}</button>
    {/if}

    <h2>{w.people.list}</h2>
    <ul class="rows" aria-label={w.people.list}>
      {#each list.members as member (member.key)}
        <li class="item person">
          <span class="text">
            <b>{member.name}</b>
            <span>{removing === member.key ? fill(w.people.removeAsk, { name: member.name }) : about(member)}</span>
          </span>
          {#if !member.me && !member.owner && (list.me.owner || list.me.canInvite)}
            <span class="actions">
              {#if removing === member.key}
                <button class="linkish remove" disabled={busy} onclick={() => void change('remove', member)}>{w.people.removeYes}</button>
                <button class="linkish" onclick={() => (removing = null)}>{w.people.keep}</button>
              {:else}
                {#if list.me.owner}
                  <button
                    class="linkish"
                    aria-label={fill(member.canInvite ? w.people.disallowLabel : w.people.allowLabel, { name: member.name })}
                    disabled={busy}
                    onclick={() => void change(member.canInvite ? 'disallow' : 'allow', member)}>{member.canInvite ? w.people.disallow : w.people.allow}</button
                  >
                {/if}
                <button class="linkish remove" aria-label={fill(w.people.removeLabel, { name: member.name })} disabled={busy} onclick={() => (removing = member.key)}>{w.people.remove}</button>
              {/if}
            </span>
          {/if}
        </li>
      {/each}
    </ul>

    {#if !list.me.owner}
      {#if leaving}
        <p class="warning" role="status">{w.people.leaveAsk}</p>
        <div class="stack">
          <button class="btn" disabled={busy} onclick={leave}>{w.people.leaveYes}</button>
          <button class="linkish" onclick={() => (leaving = false)}>{w.people.stay}</button>
        </div>
      {:else}
        <button class="btn" disabled={busy} onclick={() => (leaving = true)}>{w.people.leave}</button>
      {/if}
    {/if}
  {:else if !busy}
    <button class="btn" onclick={load}>{w.people.retry}</button>
  {/if}
</div>

<style>
  .picture {
    display: flex;
    justify-content: center;
  }

  /* Sized by the screen's height too, so that what can be done with the code stays above the bar. */
  .picture :global(svg) {
    width: min(100%, 37vh);
  }

  .also {
    display: flex;
    justify-content: center;
    gap: var(--s-7);
  }

  .person {
    flex-wrap: wrap;
  }

  .actions {
    display: flex;
    flex-wrap: wrap;
    gap: var(--s-4);
  }

  .remove {
    color: var(--c-fail);
  }
</style>
