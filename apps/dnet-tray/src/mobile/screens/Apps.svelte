<script lang="ts">
  /** Which way each app goes. On Android this is exact: the system itself keeps an app outside, or lets it in. */
  import { onMount } from 'svelte';
  import type { Phone } from '../phone.svelte';
  import { fill, w } from '../words';
  import Back from '../Back.svelte';

  let { app }: { app: Phone } = $props();

  let filter = $state('');
  let choosing = $state('');
  const way = (name: string) => app.state.apps[name] ?? 'server';
  const shown = $derived(
    (app.apps ?? [])
      .filter((a) => a.label.toLowerCase().includes(filter.trim().toLowerCase()))
      .toSorted((a, b) => Number(way(a.package) === 'server') - Number(way(b.package) === 'server')),
  );

  onMount(() => {
    void app.loadApps();
  });

  function choose(name: string, action: string) {
    void app.run('set_app', { package: name, action });
    choosing = '';
  }
</script>

<div class="page docked">
  <Back {app} />
  <h1>{w.apps.title}</h1>
  <ul class="rows">
    <li>
      <button class="item" onclick={() => app.go('second')}>
        <span class="text">{w.apps.second}</span><span class="value">{app.state.second?.host ?? w.second.none}</span>
      </button>
    </li>
    <li>
      <button class="item" onclick={() => app.go('sites')}>
        <span class="text">{w.apps.sites}</span><span class="value num">{app.state.rules.length}</span>
      </button>
    </li>
  </ul>
  <input type="search" placeholder={w.apps.search} aria-label={w.apps.search} bind:value={filter} />
  {#if app.problem}<p class="problem" role="alert">{app.problem}</p>{/if}
  {#if app.apps === null}
    <p class="quiet" role="status">{w.apps.loading}</p>
  {:else if shown.length === 0}
    <p class="quiet">{w.apps.none}</p>
  {:else}
    <ul class="rows">
      {#each shown as item (item.package)}
        {@const current = way(item.package)}
        <li>
          <button class="item" aria-expanded={choosing === item.package} onclick={() => (choosing = choosing === item.package ? '' : item.package)}>
            <img src={item.icon} alt="" width="36" height="36" />
            <span class="text">{item.label}</span>
            <span class="value" class:other={current !== 'server'}>
              {current === 'direct' ? w.apps.direct : current === 'second' ? w.apps.other : w.apps.server}
            </span>
          </button>
          {#if choosing === item.package}
            <fieldset class="plate">
              <legend class="sr-only">{fill(w.apps.choose, { app: item.label })}</legend>
              <label class="item">
                <input type="radio" name="way" checked={current === 'server'} onchange={() => choose(item.package, 'server')} />
                <span class="text"><b>{w.apps.server}</b><span>{w.apps.serverSay}</span></span>
              </label>
              <label class="item">
                <input type="radio" name="way" checked={current === 'direct'} onchange={() => choose(item.package, 'direct')} />
                <span class="text"><b>{w.apps.direct}</b><span>{w.apps.directSay}</span></span>
              </label>
              {#if app.state.second}
                <label class="item">
                  <input type="radio" name="way" checked={current === 'second'} onchange={() => choose(item.package, 'second')} />
                  <span class="text"><b>{w.apps.second}</b><span>{w.apps.secondSay}</span></span>
                </label>
              {/if}
            </fieldset>
          {/if}
        </li>
      {/each}
    </ul>
  {/if}
</div>

<style>
  fieldset {
    margin: 0 0 var(--s-3);
  }
</style>
