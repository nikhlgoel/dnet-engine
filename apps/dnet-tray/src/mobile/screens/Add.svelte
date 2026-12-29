<script lang="ts">
  import Mark from '../../components/Mark.svelte';
  import type { Phone } from '../phone.svelte';
  import { w } from '../words';

  let { app }: { app: Phone } = $props();

  let label = $state('');

  $effect(() => {
    label = app.state.draft?.label ?? '';
  });

  async function paste() {
    const text = await app.run<string>('paste');
    if (text?.trim()) await app.invite(text);
    else if (text !== undefined) app.problem = w.add.nothingToPaste;
  }

  async function add() {
    const name = label.trim();
    await app.run('add_server');
    if (name && app.state.selected) await app.run('rename_server', { id: app.state.selected, label: name });
    app.route = ['home'];
  }
</script>

<div class="page" class:center={!app.state.draft}>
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
  {:else}
    <div class="grow"></div>
    <Mark lamp="off" size={120} />
    <h1>{w.add.firstTitle}</h1>
    <p class="say">{w.add.firstSay}</p>
    <div class="grow"></div>
    {#if app.note}<p class="warning" role="status">{app.note}</p>{/if}
    {#if app.problem}<p class="problem" role="alert">{app.problem}</p>{/if}
    <div class="stack center">
      <button class="btn primary" onclick={() => void app.run('scan')}>{w.add.scan}</button>
      <button class="btn" onclick={paste}>{w.add.paste}</button>
      <button class="linkish" onclick={() => void app.run('open', { which: 'source' })}>{w.add.how}</button>
      {#if app.empty}<button class="linkish" onclick={() => app.go('settings')}>{w.add.settings}</button>{/if}
    </div>
  {/if}
</div>
