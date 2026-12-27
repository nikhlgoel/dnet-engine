<script lang="ts">
  import Icon from '../../components/Icon.svelte';
  import type { Phone } from '../phone.svelte';
  import { fill, w } from '../words';

  let { app }: { app: Phone } = $props();

  const c = $derived(app.state.connection);
  const current = $derived(app.state.servers.find((s) => s.id === app.state.selected));
  const others = $derived(app.state.servers.filter((s) => s.id !== app.state.selected));
  const lamp = $derived(c.state === 'connected' ? 'ok' : c.state === 'finding' ? 'probe' : c.state === 'failed' ? 'fail' : 'off');
  const status = $derived(
    c.state === 'connected'
      ? fill(w.servers.connected, { ms: c.delayMs })
      : c.state === 'finding'
        ? w.servers.connecting
        : c.state === 'failed'
          ? w.home.failed
          : c.state === 'paused'
            ? w.home.paused
            : w.servers.idle,
  );
  let renaming = $state(false);
  let name = $state('');

  async function save() {
    if (current) await app.run('rename_server', { id: current.id, label: name });
    renaming = false;
  }

  function add() {
    app.adding = 'code';
    app.go('add');
  }
</script>

<div class="page docked">
  <h1>{w.servers.title}</h1>
  {#if app.problem}<p class="problem" role="alert">{app.problem}</p>{/if}

  {#if current}
    <section class="plate current" data-lamp={lamp} aria-label={w.servers.inUse}>
      <div class="who">
        <span class="tile"><Icon name="servers" size={22} /></span>
        <span class="text">
          <h2>{current.label}</h2>
          <span class="quiet selectable">{current.host}</span>
        </span>
        <button class="btn small" onclick={() => app.go('people')}>{w.servers.people}</button>
      </div>
      <p class="status"><span class="dot {lamp}" aria-hidden="true"></span>{status}</p>
      {#if renaming}
        <label class="field">
          {w.add.serverName}
          <input type="text" bind:value={name} maxlength="48" autocomplete="off" />
        </label>
        <button class="btn small" onclick={save}>{w.servers.save}</button>
      {/if}
      <div class="actions">
        {#if c.state === 'connected' || c.state === 'failed'}
          <button class="linkish" onclick={() => void app.run('test')}>{w.servers.test}</button>
        {/if}
        <button class="linkish" aria-expanded={renaming} onclick={() => { renaming = !renaming; name = current.label; }}>{w.servers.rename}</button>
        <button class="linkish remove" onclick={() => (app.dialog = { removeServer: current.id })}>{w.servers.remove}</button>
      </div>
    </section>

    {#if current.methods.length > 1}
      <fieldset class="levels">
        <legend>{w.servers.how}</legend>
        {#each ['auto', ...current.methods] as method (method)}
          <label class="item">
            <input type="radio" name="method" value={method} checked={app.state.settings.method === method} onchange={() => app.set('method', method)} />
            <span class="text"><b>{w.servers.ways[method] ?? method}</b><span>{w.servers.waySay[method] ?? ''}</span></span>
          </label>
        {/each}
      </fieldset>
    {:else}
      <p class="quiet">{fill(w.servers.only, { way: w.method[current.methods[0] ?? ''] ?? '' })}</p>
    {/if}
  {/if}

  {#if others.length}
    <section class="group">
      <h2>{w.servers.others}</h2>
      <ul>
        {#each others as server (server.id)}
          <li>
            <button class="row" aria-label={fill(w.servers.switch, { server: server.label })} onclick={() => void app.run('select_server', { id: server.id })}>
              <span class="tile"><Icon name="servers" size={20} /></span>
              <span class="text"><b>{server.label}</b><span>{server.host}</span></span>
              <span class="go"><Icon name="next" size={18} /></span>
            </button>
          </li>
        {/each}
      </ul>
    </section>
  {/if}
  <div class="grow"></div>
  <button class="btn" onclick={add}>{w.servers.add}</button>
</div>

<style>
  .current[data-lamp='ok'] {
    border-color: var(--c-ok);
  }

  .who {
    display: flex;
    align-items: center;
    gap: var(--s-3);
  }

  .who .text {
    display: flex;
    flex: 1;
    flex-direction: column;
    min-width: 0;
    overflow-wrap: anywhere;
  }

  .status {
    display: flex;
    align-items: center;
    gap: var(--s-2);
  }

  .actions {
    display: flex;
    flex-wrap: wrap;
    gap: var(--s-4);
    border-top: 1px solid var(--c-line);
    margin-bottom: calc(-1 * var(--s-3));
  }

  .linkish.remove {
    margin-left: auto;
    color: var(--c-fail);
  }
</style>
