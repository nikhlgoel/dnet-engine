<script lang="ts">
  import { onMount } from 'svelte';
  import Consent from '../components/Consent.svelte';
  import Engraving from '../components/Engraving.svelte';
  import Icon, { type IconName } from '../components/Icon.svelte';
  import { Phone, TABS } from './phone.svelte';
  import type { Bridge } from './bridge';
  import type { Page } from './types';
  import { fill, w } from './words';
  import Intro from './Intro.svelte';
  import Activity from './screens/Activity.svelte';
  import Add from './screens/Add.svelte';
  import Apps from './screens/Apps.svelte';
  import Home from './screens/Home.svelte';
  import People from './screens/People.svelte';
  import Second from './screens/Second.svelte';
  import Servers from './screens/Servers.svelte';
  import Settings from './screens/Settings.svelte';
  import Sites from './screens/Sites.svelte';
  import Sub from './screens/Sub.svelte';

  let { bridge }: { bridge: Bridge } = $props();
  // The bridge is set once, when the page is made.
  // svelte-ignore state_referenced_locally
  const app = new Phone(bridge);

  const icons: Record<string, IconName> = { servers: 'servers', home: 'home', activity: 'pulse', settings: 'sliders' };

  // The system's own wishes, followed as they change.
  let systemDark = $state(false);
  let systemStill = $state(false);
  const s = $derived(app.state.settings);
  const dark = $derived(s.theme === 'system' ? systemDark : s.theme === 'dark');
  const still = $derived(systemStill || s.reduceMotion);
  const themeKey = $derived(dark ? 'dark' : 'light');
  const lamp = $derived(
    ({ connected: 'ok', finding: 'probe', failed: 'fail', off: 'off', paused: 'off', revoked: 'off' } as const)[app.state.connection.state],
  );
  // Without a server there is one thing to do, and no bar.
  const adding = $derived(app.page === 'add' || app.state.draft !== null || (app.empty && (app.page === 'home' || app.page === 'servers')));
  const nav = $derived(!app.empty && !adding && !app.before);
  const tabAt = $derived(Math.max(0, TABS.indexOf(app.tab)));
  const shownPage = $derived(app.before ? 'before' : adding ? 'add' : app.page);
  let opened = $state(false);
  let scroller = $state<HTMLElement>();

  $effect(() => {
    void shownPage;
    if (scroller) scroller.scrollTop = 0;
  });

  // Told once, when the first screen is in place: the app takes the splash picture away then, and the opening goes on
  // from it. A timer, not an animation frame: nothing is painted while the picture is still up.
  let told = false;
  let drawn = $state(false);
  $effect(() => {
    if (!app.ready || told) return;
    told = true;
    setTimeout(() => void app.run('ready').then(() => (drawn = true)), 30);
  });

  onMount(() => {
    const watch = (query: string, set: (matches: boolean) => void) => {
      const media = window.matchMedia?.(query);
      if (!media) return () => {};
      const change = () => set(media.matches);
      change();
      media.addEventListener('change', change);
      return () => media.removeEventListener('change', change);
    };
    const stops = [
      watch('(prefers-color-scheme: dark)', (m) => (systemDark = m)),
      watch('(prefers-reduced-motion: reduce)', (m) => (systemStill = m)),
      app.start(),
    ];
    return () => stops.forEach((stop) => stop());
  });

  $effect(() => {
    const root = document.documentElement;
    root.setAttribute('data-theme', themeKey);
    root.toggleAttribute('data-solid', s.solid);
    if (still) root.setAttribute('data-motion', 'reduce');
    else root.removeAttribute('data-motion');
    if (app.ready) void app.run('chrome', { dark });
  });

  const removing = $derived(
    typeof app.dialog === 'object' && app.dialog ? app.state.servers.find((x) => x.id === (app.dialog as { removeServer: string }).removeServer) : undefined,
  );

  async function accept(command: string, args: Record<string, unknown> = {}) {
    app.dialog = null;
    await app.run(command, args);
    if (command === 'reset') app.route = ['home'];
  }
</script>

<div class="stage" data-lamp={lamp}>
  {#if !s.solid}<Engraving faint={app.page !== 'home'} view="300 0 600 800" />{/if}
  <main bind:this={scroller}>
    {#key shownPage}
    <div class="turn" data-way={app.way}>
    {#if !app.ready}
      <div class="page"></div>
    {:else if app.before}
      <div class="page center">
        <div class="grow"></div>
        <h1>{w.before.title}</h1>
        <p class="say">{w.before.say}</p>
        <div class="grow"></div>
        <button class="btn primary" onclick={() => { app.before = false; void app.run('connect'); }}>{w.before.go}</button>
        <button class="linkish" onclick={() => app.back()}>{w.add.notNow}</button>
      </div>
    {:else if adding}
      <Add {app} />
    {:else if app.page === 'home'}
      <Home {app} {still} {themeKey} />
    {:else if app.page === 'servers'}
      <Servers {app} />
    {:else if app.page === 'activity'}
      <Activity {app} />
    {:else if app.page === 'settings'}
      <Settings {app} />
    {:else if app.page === 'apps'}
      <Apps {app} />
    {:else if app.page === 'second'}
      <Second {app} />
    {:else if app.page === 'people'}
      <People {app} />
    {:else if app.page === 'sites'}
      <Sites {app} />
    {:else}
      <Sub {app} />
    {/if}
    </div>
    {/key}
  </main>

  {#if nav}
    <nav aria-label="Pages">
      <span class="here" style:transform="translateX(calc({tabAt} * (100% + var(--s-1))))" aria-hidden="true"></span>
      {#each TABS as page (page)}
        <button
          class="tab"
          aria-label={w.nav[page as keyof typeof w.nav]}
          title={w.nav[page as keyof typeof w.nav]}
          aria-current={app.tab === page ? 'page' : undefined}
          onclick={() => app.go(page as Page)}
        >
          <Icon name={icons[page] as IconName} size={24} filled={app.tab === page} />
          {#if page === 'home' && app.tab !== 'home' && lamp !== 'off'}<span class="dot {lamp}"></span>{/if}
        </button>
      {/each}
    </nav>
  {/if}
</div>

{#if !opened && !still}
  <Intro running={drawn} shift={app.state.splashShift} ondone={() => (opened = true)} />
{/if}

<Consent
  open={app.dialog === 'use'}
  title={w.consentUse.title}
  paragraphs={[w.consentUse.body, w.consentUse.note]}
  consequence={w.consentUse.consequence}
  decline={w.consentUse.decline}
  accept={w.consentUse.accept}
  ondecline={() => (app.dialog = null)}
  onaccept={() => void app.acceptUse()}
/>
<Consent
  open={app.dialog === 'dns'}
  title={w.ads.dnsTitle}
  consequence={w.ads.dnsConsequence}
  decline={w.ads.dnsKeep}
  accept={w.ads.dnsAccept}
  ondecline={() => (app.dialog = null)}
  onaccept={() => void accept('set', { key: 'encryptedDnsBlock', value: false })}
/>
<Consent
  open={app.dialog === 'reset'}
  title={w.settings.resetTitle}
  paragraphs={[w.settings.resetBody]}
  consequence={w.settings.resetConsequence}
  decline={w.settings.keep}
  accept={w.settings.resetAccept}
  ondecline={() => (app.dialog = null)}
  onaccept={() => void accept('reset')}
/>
<Consent
  open={app.dialog === 'removeSecond'}
  title={w.second.removeTitle}
  paragraphs={[w.second.removeBody]}
  consequence={w.second.removeConsequence}
  decline={w.second.keep}
  accept={w.second.remove}
  ondecline={() => (app.dialog = null)}
  onaccept={() => void accept('second_remove')}
/>
<Consent
  open={removing !== undefined}
  title={fill(w.servers.removeTitle, { server: removing?.label ?? '' })}
  paragraphs={[w.servers.removeBody]}
  consequence={w.servers.removeConsequence}
  decline={w.servers.keep}
  accept={w.servers.remove}
  ondecline={() => (app.dialog = null)}
  onaccept={() => void accept('remove_server', { id: removing?.id })}
/>

<style>
  .stage {
    position: relative;
    display: flex;
    flex-direction: column;
    height: 100%;
    background: linear-gradient(180deg, var(--c-base), color-mix(in srgb, var(--c-base) 96%, var(--c-text)));
    isolation: isolate;
    --lamp: var(--c-line-strong);
  }

  .stage[data-lamp='ok'] {
    --lamp: var(--c-ok);
  }

  .stage[data-lamp='probe'] {
    --lamp: var(--c-probe);
  }

  .stage[data-lamp='fail'] {
    --lamp: var(--c-fail);
  }

  /* One soft, still wash of the state colour. */
  .stage::before {
    content: '';
    position: absolute;
    inset: 0;
    z-index: -1;
    pointer-events: none;
    background: radial-gradient(70% 40% at 50% 26%, color-mix(in srgb, var(--lamp) var(--ambient-strength), transparent), transparent 75%);
  }

  .stage > :global(.engraving) {
    z-index: -2;
  }

  main {
    flex: 1;
    min-height: 0;
    overflow-y: auto;
    overflow-x: hidden;
    /* A page that is longer than the screen still moves under the finger; it just draws no bar. */
    scrollbar-width: none;
    display: flex;
    flex-direction: column;
  }

  main::-webkit-scrollbar {
    display: none;
  }

  nav {
    position: absolute;
    left: 50%;
    bottom: var(--s-4);
    transform: translateX(-50%);
    display: flex;
    gap: var(--s-1);
    padding: var(--s-1);
    border: 1px solid var(--c-line);
    border-radius: var(--r-pill);
    background: color-mix(in srgb, var(--c-card) 82%, transparent);
    backdrop-filter: blur(18px) saturate(1.4);
    box-shadow: var(--edge-light), var(--shadow-dock);
  }

  :global([data-solid]) nav {
    background: var(--c-card);
    backdrop-filter: none;
  }

  .tab {
    position: relative;
    display: grid;
    place-items: center;
    width: var(--w-tab);
    height: var(--nav-h);
    border: 0;
    border-radius: var(--r-pill);
    background: none;
    color: var(--c-text-2);
  }

  .tab[aria-current] {
    color: var(--c-accent);
  }

  /* The lit arch under the open tab: it slides to wherever you go. */
  .here {
    position: absolute;
    top: var(--s-1);
    left: var(--s-1);
    width: var(--w-tab);
    height: var(--nav-h);
    border-radius: var(--r-arch);
    background: color-mix(in srgb, var(--c-accent) 18%, transparent);
    transition: transform var(--dur-3) var(--ease);
  }

  .tab .dot {
    position: absolute;
    top: var(--s-3);
    right: var(--s-4);
  }
</style>
