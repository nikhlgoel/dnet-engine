<script lang="ts">
  import Icon from '../../components/Icon.svelte';
  import type { Phone } from '../phone.svelte';
  import { fill, w } from '../words';
  import Back from '../Back.svelte';
  import Row from '../Row.svelte';

  let { app }: { app: Phone } = $props();

  const s = $derived(app.state.settings);
  const p = $derived(app.state.permissions);
  const lockdown = $derived(app.state.connection.lockdown);
  const apps = $derived(Object.keys(app.state.apps).length);
  const sites = $derived(app.state.rules.length);
  const level = $derived(w.ads.levels[s.protection]);
  const drop = $derived(lockdown === true ? w.settings.dropBlocked : lockdown === false ? w.settings.dropOpen : w.drop.unknown);
</script>

<div class="page" class:docked={!app.empty}>
  {#if app.empty}<Back {app} />{/if}
  <h1>{w.settings.title}</h1>

  <section class="group">
    <h2>{w.settings.groups.connection}</h2>
    <ul>
      <Row icon="shield" title={w.settings.drop} say={drop} onclick={() => app.go('drop')} />
      <Row icon="grid" title={w.settings.apps} say={apps || sites ? fill(w.settings.appsSet, { apps, sites }) : w.settings.appsNone} onclick={() => app.go('apps')} />
      <Row icon="signal" title={w.settings.network} say={w.settings.networkSay} onclick={() => app.go('network')} />
    </ul>
  </section>

  <section class="group">
    <h2>{w.settings.groups.blocking}</h2>
    <ul>
      <Row icon="ban" title={w.settings.ads} say={s.pageFilter && app.state.pages.installed ? fill(w.settings.pagesToo, { level }) : level} onclick={() => app.go('ads')} />
    </ul>
  </section>

  <section class="group">
    <h2>{w.settings.groups.look}</h2>
    <fieldset class="themes">
      <legend class="sr-only">{w.settings.theme}</legend>
      <span class="tile" aria-hidden="true"><Icon name="contrast" size={20} /></span>
      <span class="title" aria-hidden="true">{w.settings.theme}</span>
      <div class="segmented">
        {#each ['system', 'light', 'dark'] as const as theme (theme)}
          <label>
            <input type="radio" name="theme" value={theme} checked={s.theme === theme} onchange={() => app.set('theme', theme)} />
            {w.settings.themes[theme]}
          </label>
        {/each}
      </div>
    </fieldset>
    <ul>
      <Row icon="motion" title={w.settings.motion} say={s.reduceMotion ? w.settings.still : w.settings.moving} onclick={() => app.go('motion')} />
    </ul>
  </section>

  <section class="group">
    <h2>{w.settings.groups.phone}</h2>
    <ul>
      <Row icon="bell" title={w.settings.notifications} say={p.notifications ? w.settings.allowed : w.settings.off} onclick={() => app.go('notifications')} />
      <Row icon="battery" title={w.settings.battery} say={p.battery ? w.settings.batteryFree : w.settings.batteryLimited} onclick={() => app.go('battery')} />
      <Row icon="download" title={w.settings.updates} say={fill(w.updates.version, { version: app.state.version })} onclick={() => app.go('updates')} />
    </ul>
  </section>

  <section class="group">
    <h2>{w.settings.groups.help}</h2>
    <ul>
      <Row icon="help" title={w.settings.help} say={w.settings.helpSay} onclick={() => app.go('help')} />
      <Row icon="info" title={w.settings.about} say={w.settings.aboutSay} onclick={() => app.go('about')} />
      <Row icon="reset" title={w.settings.reset} say={w.settings.resetSay} danger onclick={() => (app.dialog = 'reset')} />
    </ul>
  </section>
</div>

<style>
  /* One line: the tile, the word, and a choice only as wide as its three words. */
  .themes {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: var(--s-2) var(--s-3);
    border: 0;
    padding: var(--s-2) var(--s-3);
    margin: 0;
  }

  .title {
    flex: 1;
    font-weight: 600;
  }

  .themes .segmented {
    display: flex;
  }

  .themes .segmented label {
    justify-content: center;
    min-height: var(--hit);
    padding-inline: var(--s-3);
    font-size: var(--fs-sm);
  }
</style>
