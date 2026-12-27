<script lang="ts">
  import Mark from '../../components/Mark.svelte';
  import type { Phone } from '../phone.svelte';
  import { w } from '../words';

  let { app }: { app: Phone } = $props();

  let copied = $state(false);
  let label = $state('');

  $effect(() => {
    label = app.state.draft?.label ?? '';
  });

  async function copy(text: string) {
    await app.run('copy', { text });
    copied = true;
  }

  async function paste() {
    const text = await app.run<string>('paste');
    if (text?.trim()) await app.invite(text);
    else if (text !== undefined) app.problem = w.add.nothingToPaste;
  }

  let joining = $state(false);
  let deviceName = $state('');

  async function join(event: SubmitEvent) {
    event.preventDefault();
    joining = true;
    const done = await app.run('join_code', { code: app.code.trim(), name: deviceName.trim() || app.state.device });
    joining = false;
    if (done === undefined) return;
    app.code = '';
    app.adding = 'first';
    app.route = ['home'];
  }

  async function add() {
    const name = label.trim();
    await app.run('add_server');
    if (name && app.state.selected) await app.run('rename_server', { id: app.state.selected, label: name });
    app.adding = 'first';
    app.request = null;
    app.route = ['home'];
  }
</script>

<div class="page" class:center={!app.state.draft && app.adding === 'first'}>
  {#if app.state.draft}
    <h1>{w.add.confirmTitle}</h1>
    <label class="field">
      {w.add.serverName}
      <input type="text" bind:value={label} maxlength="48" autocomplete="off" />
    </label>
    <p class="quiet">{w.add.address}: <span class="selectable">{app.state.draft.host}</span></p>
    <p class="say">{w.add.confirmSay}</p>
    <div class="grow"></div>
    {#if app.problem}<p class="problem" role="alert">{app.problem}</p>{/if}
    <div class="stack">
      <button class="btn primary" onclick={add}>{w.add.add}</button>
      <button class="btn" onclick={() => app.back()}>{w.add.notNow}</button>
    </div>
  {:else if app.adding === 'first'}
    <div class="grow"></div>
    <Mark lamp="off" size={120} />
    <h1>{w.add.firstTitle}</h1>
    <p class="say">{w.add.firstSay}</p>
    <div class="grow"></div>
    <div class="stack center">
      <button class="btn primary" onclick={() => { app.problem = ''; app.adding = 'code'; }}>{w.add.haveCode}</button>
      <button class="btn" onclick={() => void app.startRequest()}>{w.add.start}</button>
      <button class="linkish" onclick={() => void app.run('open', { which: 'source' })}>{w.add.how}</button>
      {#if app.empty}<button class="linkish" onclick={() => app.go('settings')}>{w.add.settings}</button>{/if}
    </div>
  {:else if app.adding === 'code'}
    <h1>{w.add.codeTitle}</h1>
    <p class="say">{w.add.codeSay}</p>
    <form class="stack" onsubmit={join}>
      <label class="field">
        {w.add.code}
        <input type="text" class="code" bind:value={app.code} required maxlength="48" autocomplete="off" autocapitalize="characters" spellcheck="false" />
      </label>
      <label class="field">
        {w.add.name}
        <input type="text" value={deviceName || app.state.device} oninput={(e) => (deviceName = e.currentTarget.value)} maxlength="32" autocomplete="off" />
      </label>
      {#if app.problem}<p class="problem" role="alert">{app.problem}</p>{/if}
      {#if joining}<p class="quiet" role="status">{w.add.joining}</p>{/if}
      <button class="btn primary" type="submit" disabled={joining || app.code.trim() === ''}>{w.add.join}</button>
    </form>
    <div class="stack">
      <button class="btn" disabled={joining} onclick={() => void app.run('scan')}>{w.add.scan}</button>
      <button class="linkish" disabled={joining} onclick={() => void app.startRequest()}>{w.add.longer}</button>
    </div>
    {#if app.note}<p class="warning" role="status">{app.note}</p>{/if}
  {:else}
    <h1>{w.add.requestTitle}</h1>
    <p class="say">{w.add.requestSay}</p>
    <label class="field">
      {w.add.name}
      <input
        type="text"
        value={app.request?.name ?? ''}
        maxlength="32"
        autocomplete="off"
        onchange={(e) => void app.makeRequest(e.currentTarget.value)}
      />
    </label>
    {#if app.request}
      <p class="plate code selectable">{app.request.text}</p>
      <div class="stack">
        <button class="btn primary" onclick={() => void app.run('share', { text: app.request?.text })}>{w.add.share}</button>
        <button class="linkish" onclick={() => app.request && void copy(app.request.text)}>{copied ? w.add.copied : w.add.copy}</button>
      </div>
      <h2>{w.add.then}</h2>
      {#if app.note}<p class="warning" role="status">{app.note}</p>{/if}
      {#if app.problem}<p class="problem" role="alert">{app.problem}</p>{/if}
      <div class="stack">
        <button class="btn" onclick={() => void app.run('scan')}>{w.add.scan}</button>
        <button class="btn" onclick={paste}>{w.add.paste}</button>
        <button class="linkish" onclick={() => void app.run('open_file', { for: 'invite' })}>{w.add.file}</button>
      </div>
    {:else if app.problem}
      <p class="problem" role="alert">{app.problem}</p>
    {/if}
  {/if}
</div>

<style>
  input.code {
    font-family: var(--font-num);
    text-transform: uppercase;
  }
</style>
