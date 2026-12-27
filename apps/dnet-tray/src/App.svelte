<script lang="ts">
  import { onMount, tick } from 'svelte';
  import { AppState } from './lib/app.svelte';
  import type { Bridge } from './lib/bridge';
  import type { WindowChrome } from './lib/chrome';
  import { chips as chipsOf, freshness, liveFrom, strip as cellsOf } from './lib/describe';
  import { en, fill } from './lib/messages';
  import About from './lib/About.svelte';
  import Blocked from './components/Blocked.svelte';
  import Engraving from './components/Engraving.svelte';
  import Caption from './components/Caption.svelte';
  import Consent from './components/Consent.svelte';
  import Dock from './components/Dock.svelte';
  import Icon from './components/Icon.svelte';
  import Intro from './components/Intro.svelte';
  import Mark from './components/Mark.svelte';
  import Drawer from './components/Drawer.svelte';
  import HelpActions from './components/HelpActions.svelte';
  import Scene from './components/Scene.svelte';
  import ServiceDown from './components/ServiceDown.svelte';
  import Strip from './components/Strip.svelte';
  import UpdateBanner from './components/UpdateBanner.svelte';
  import Switcher from './components/Switcher.svelte';
  import TitleBar from './components/TitleBar.svelte';
  import Wordmark from './components/Wordmark.svelte';
  import WhatsNew from './components/WhatsNew.svelte';
  import Activity from './views/Activity.svelte';
  import Notices from './views/Notices.svelte';
  import Endpoints from './views/Endpoints.svelte';
  import FirstRun from './views/FirstRun.svelte';
  import Invite from './views/Invite.svelte';
  import Join from './views/Join.svelte';
  import JoinCode from './views/JoinCode.svelte';
  import People from './views/People.svelte';
  import Rules from './views/Rules.svelte';
  import Settings from './views/Settings.svelte';
  import Wizard from './views/Wizard.svelte';

  /** The window's own frame, when there is a window to draw it for; null in a browser tab. */
  let { bridge, chrome = null }: { bridge: Bridge; chrome?: WindowChrome | null } = $props();

  // The bridge is chosen once, before the window exists; it does not change for the life of the page.
  // svelte-ignore state_referenced_locally
  const app = new AppState(bridge);

  const t = en;
  // Read before the first paint, so the opening is not made for a person who asked for none.
  let osReducesMotion = $state(
    typeof window !== 'undefined' && window.matchMedia?.('(prefers-reduced-motion: reduce)').matches === true,
  );
  let introOver = $state(false);
  let chevron = $state<HTMLButtonElement | null>(null);
  let polite = $state('');
  let assertive = $state('');

  const still = $derived(app.reduceMotion || osReducesMotion);
  const dark = $derived(app.theme === 'system' ? undefined : app.theme);
  const beat = $derived(freshness(app.snapshot, app.now));
  /** The service stops for a moment while an update is installed: that is not trouble (T250). */
  const down = $derived(app.serviceDown && !app.installing);
  const lampKey = $derived(app.look?.lamp ?? 'off');
  /** The reading that may be drawn: none while the service is not answering (T247). */
  const reading = $derived(app.serviceDown ? null : app.snapshot);
  const chipRows = $derived(reading ? chipsOf(reading) : []);
  const cellRows = $derived(reading ? cellsOf(reading) : []);
  const onStatus = $derived(app.view === 'status');
  // Something is wrong: Home then carries that and its way out, without an update note or a line of figures
  // taking the room they need (T247).
  const trouble = $derived(down || app.blocked !== null || app.look?.lamp === 'fail');
  const beatText = $derived(app.installing ? t.update.installingTitle : down ? t.heartbeat.down : beat.text);
  // The pages that belong to Servers keep it lit, so a person always knows where they are.
  const navCurrent = $derived(
    app.view === 'wizard' || app.view === 'join' || app.view === 'invite' || app.view === 'joincode' || app.view === 'people' ? 'endpoints' : app.view,
  );

  // Theme and motion are attributes of the root, where the design tokens look for them.
  $effect(() => {
    const root = document.documentElement;
    if (dark) root.setAttribute('data-theme', dark);
    else root.removeAttribute('data-theme');
    if (still) root.setAttribute('data-motion', 'reduce');
    else root.removeAttribute('data-motion');
    if (app.solid) root.setAttribute('data-solid', '');
    else root.removeAttribute('data-solid');
  });

  // A state change is announced once: a failure interrupts, everything else waits its turn.
  let lastAnnounced = '';
  $effect(() => {
    const look = app.installing
      ? { announcement: t.update.installingTitle, assertive: false }
      : down
        ? { announcement: t.down.title, assertive: true }
        : app.look;
    if (!look || look.announcement === lastAnnounced) return;
    lastAnnounced = look.announcement;
    if (look.assertive) {
      assertive = look.announcement;
      polite = '';
    } else {
      polite = look.announcement;
      assertive = '';
    }
  });

  onMount(() => {
    const query = window.matchMedia('(prefers-reduced-motion: reduce)');
    osReducesMotion = query.matches;
    const onMotion = (event: MediaQueryListEvent): void => {
      osReducesMotion = event.matches;
    };
    query.addEventListener('change', onMotion);

    const onVisibility = (): void => {
      app.setVisible(!document.hidden);
      // The tray opens this window when Connect is pressed before the notice was accepted.
      if (!document.hidden && !app.acknowledged) app.go('firstrun');
    };
    document.addEventListener('visibilitychange', onVisibility);
    app.setVisible(!document.hidden);

    if (!app.acknowledged) app.go('firstrun');

    return () => {
      query.removeEventListener('change', onMotion);
      document.removeEventListener('visibilitychange', onVisibility);
      app.stop();
    };
  });

  function onWindowKey(event: KeyboardEvent): void {
    if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') {
      event.preventDefault();
      app.switcherOpen = true;
    }
  }

  async function toggleDrawer(): Promise<void> {
    const wasOpen = app.drawerOpen;
    app.drawerOpen = !wasOpen;
    if (wasOpen) {
      await tick();
      chevron?.focus();
    }
  }

  // Without the statistics bar the details were opened by a button on the page: focus goes back to it on closing.
  let opener: HTMLElement | null = null;
  $effect.pre(() => {
    if (app.drawerOpen && document.activeElement instanceof HTMLElement) opener = document.activeElement;
    else if (!app.drawerOpen && opener?.isConnected && chevron === null) void tick().then(() => opener?.focus());
  });

  const commands = $derived([
    { id: 'status', label: t.nav.status, run: () => app.go('status') },
    { id: 'endpoints', label: t.nav.endpoints, run: () => app.go('endpoints') },
    { id: 'rules', label: t.nav.rules, run: () => app.go('rules') },
    { id: 'activity', label: t.nav.activity, run: () => app.go('activity') },
    { id: 'notices', label: t.nav.notices, run: () => app.go('notices') },
    { id: 'settings', label: t.nav.settings, run: () => app.go('settings') },
    { id: 'about', label: t.nav.about, run: () => app.go('about') },
    { id: 'toggle', label: app.look?.switch.on ? t.switch.turnOff : t.switch.off, run: () => void app.toggle() },
  ]);
</script>

<svelte:window onkeydown={onWindowKey} />

<div class="frame" class:framed={chrome !== null}>
  {#if chrome}
    <TitleBar {chrome} />
  {/if}
  <div class="app" data-lamp={lampKey}>
    <Engraving faint={!onStatus} />
    <header class="top">
      <button type="button" class="plate" aria-label={t.nav.about} onclick={() => app.go('about')}>
        <Mark lamp={lampKey} size={28} />
        <Wordmark />
        <span class="engine">Engine</span>
      </button>
      <div class="top-right">
        <a
          class="notices"
          href="#notices"
          aria-label={app.unseenSignals > 0 ? `${t.nav.notices}, ${fill(t.views.notices.unseen, { count: app.unseenSignals })}` : t.nav.notices}
          aria-current={app.view === 'notices' ? 'page' : undefined}
          onclick={(event) => {
            event.preventDefault();
            app.go('notices');
          }}
        >
          <Icon name="bell" size={18} />
          <span>{t.nav.notices}</span>
          {#if app.unseenSignals > 0}<b class="badge num" aria-hidden="true">{app.unseenSignals}</b>{/if}
        </a>
        <div class="heartbeat" aria-live="off">
          <i class:stale={app.serviceDown || !beat.live}></i>
          <span class="num">{beatText}</span>
        </div>
      </div>
    </header>

    <main class="stage" data-blocked={onStatus && app.blocked !== null ? '' : undefined}>
      {#if onStatus && !trouble && !app.drawerOpen && app.whatsNew && app.version}
        <WhatsNew
          version={app.version}
          onsee={() => {
            app.dismissWhatsNew();
            app.go('about');
          }}
          ondismiss={() => app.dismissWhatsNew()}
        />
      {/if}
      {#if onStatus && down}
        <ServiceDown {app} />
      {:else if onStatus && app.serviceDown}
        <p class="waiting">{fill(t.update.installing, { version: app.update?.latest ?? '' })}</p>
      {:else if onStatus && app.look && reading}
        <!-- Home fits the window: the figure takes what height is left, and a short wide window puts it beside the words. -->
        <div class="home">
          <div class="layout">
            <!-- First: when nothing gets through, the way out is the most important thing on the page. -->
            <Blocked {app} />
            <Scene
              look={app.look}
              chips={chipRows}
              live={liveFrom(reading)}
              {still}
              visible={app.visible}
              themeKey={`${dark ?? 'system'}`}
              ontoggle={() => void app.toggle()}
            />
            <div class="said">
              <Caption
                look={app.look}
                warnings={reading.warnings}
                notice={app.notice}
                onaction={() => app.look?.action && void app.act(app.look.action.id)}
                ontoggle={() => void app.toggle()}
                yields={app.blocked !== null}
              />
              {#if !trouble}
                <Strip cells={cellRows} expanded={app.drawerOpen} ontoggle={toggleDrawer} bind:chevron />
              {/if}
              {#if app.look.lamp === 'fail' || app.report !== null}
                <HelpActions {app} quiet />
              {/if}
            </div>
          </div>
        </div>
      {:else if onStatus}
        <p class="waiting">{t.heartbeat.none}</p>
      {:else if app.view === 'endpoints'}
        <Endpoints {app} />
      {:else if app.view === 'rules'}
        <Rules {app} />
      {:else if app.view === 'activity'}
        <Activity {app} />
      {:else if app.view === 'notices'}
        <Notices {app} />
      {:else if app.view === 'settings'}
        <Settings {app} />
      {:else if app.view === 'about'}
        <About {app} onclose={() => app.go('status')} version={app.version} />
      {:else if app.view === 'firstrun'}
        <FirstRun {app} />
      {:else if app.view === 'wizard'}
        <Wizard {app} />
      {:else if app.view === 'joincode'}
        <JoinCode {app} />
      {:else if app.view === 'people'}
        <People {app} />
      {:else if app.view === 'join'}
        <Join {app} />
      {:else if app.view === 'invite'}
        <Invite {app} />
      {/if}
    </main>

    {#if onStatus && reading && app.drawerOpen}
      <Drawer snapshot={reading} facts={app.look?.facts ?? null} onclose={toggleDrawer} />
    {/if}

    <div class="banner-row">
      <!-- About has the same words and button in its own place. -->
      {#if !(onStatus && trouble) && app.view !== 'about'}
        <UpdateBanner {app} />
      {/if}
    </div>

    <Dock current={navCurrent} onnavigate={(view) => app.go(view)} />
  </div>
</div>

{#if app.intro && !introOver && !still}
  <Intro running={app.visible} ondone={() => (introOver = true)} />
{/if}

<Consent
  open={app.tier2Prompt}
  title={t.consent.tier2.title}
  paragraphs={[t.consent.tier2.body]}
  consequence={t.consent.tier2.consequence}
  note={t.consent.tier2.note}
  decline={t.consent.tier2.decline}
  accept={t.consent.tier2.accept}
  ondecline={() => void app.answerTier2(false)}
  onaccept={() => void app.answerTier2(true)}
/>

<Switcher open={app.switcherOpen} {commands} onclose={() => (app.switcherOpen = false)} />

<!-- Two live regions so a failure can interrupt without everything else doing so (4.1.3). -->
<div class="sr-only" role="status" aria-live="polite">{polite}</div>
<div class="sr-only" role="alert" aria-live="assertive">{assertive}</div>

<style>
  /* A program's window, not a page: the document itself never scrolls or bounces. */
  :global(html),
  :global(body) {
    overflow: hidden;
    overscroll-behavior: none;
  }

  .frame {
    container-type: inline-size;
    display: flex;
    flex-direction: column;
    height: 100vh;
    min-width: 560px;
  }

  /* With no system frame, the page draws the window's edge: one line, like the system's own. */
  .frame.framed {
    border: 1px solid var(--c-line);
  }

  .app {
    position: relative;
    isolation: isolate;
    display: grid;
    grid-template-rows: auto minmax(0, 1fr);
    grid-template-columns: minmax(0, 1fr);
    flex: 1;
    min-height: 0;
    overflow: hidden;
    --ambient: var(--c-text-3);
    /* The room kept free at the foot for the floating bar, and for an update toast above it. */
    --dock-space: calc(var(--nav-h) + 2 * var(--s-1) + 2 * var(--s-3));
    --toast-space: 0px;
  }

  .app:has(:global(.update)) {
    --toast-space: calc(var(--hit) + var(--s-4));
  }

  .app:has(:global(.update .why)) {
    --toast-space: calc(3 * var(--hit));
  }

  .app[data-lamp='ok'] {
    --ambient: var(--c-ok);
  }

  .app[data-lamp='probe'] {
    --ambient: var(--c-probe);
  }

  .app[data-lamp='warn'] {
    --ambient: var(--c-warn);
  }

  .app[data-lamp='fail'] {
    --ambient: var(--c-fail);
  }

  /* The ambient wash: one soft colour from the state, fading out toward the edges. */
  .app::before {
    content: '';
    position: absolute;
    inset: 0;
    z-index: -1;
    transition: background var(--dur-3) var(--ease);
    background:
      radial-gradient(60% 52% at 50% 36%, color-mix(in srgb, var(--ambient) var(--ambient-strength), transparent), transparent 72%);
  }

  /* The engraving lies on the ground and under everything else. */
  .app > :global(.engraving) {
    z-index: -1;
  }

  /* The ground: the base colour with a vignette over it, and (a separate layer, so its strength is its own) a fine grain. */
  .app::after {
    content: '';
    position: absolute;
    inset: 0;
    z-index: -2;
    background:
      var(--vignette),
      var(--c-base);
  }

  .stage::before {
    content: '';
    position: fixed;
    inset: 0;
    z-index: -1;
    pointer-events: none;
    background: var(--grain);
    opacity: var(--grain-opacity);
  }

  :global([data-solid]) .stage::before,
  :global([data-motion='reduce']) .stage::before {
    display: none;
  }

  .top {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: var(--s-2) var(--s-4) 0;
    user-select: none;
  }

  .plate {
    display: inline-flex;
    align-items: center;
    gap: var(--s-3);
    background: none;
    border: 0;
    padding: 4px;
    cursor: pointer;
    border-radius: var(--r-ctl);
    color: var(--c-text);
  }

  .engine {
    font: 500 var(--fs-md) / 1 var(--font-display);
    color: var(--c-text-2);
  }

  .top-right {
    display: inline-flex;
    align-items: center;
    gap: var(--s-4);
  }

  .notices {
    display: inline-flex;
    align-items: center;
    gap: var(--s-2);
    height: var(--hit);
    padding: 0 var(--s-3);
    border-radius: var(--r-pill);
    color: var(--c-text-2);
    text-decoration: none;
    font-size: var(--fs-sm);
    transition:
      background var(--dur-1) var(--ease),
      color var(--dur-1) var(--ease);
  }

  .notices .badge {
    min-width: 1.4em;
    padding: 0 var(--s-2);
    border-radius: var(--r-pill);
    background: var(--c-warn);
    color: var(--c-on-paper);
    font-size: var(--fs-xs);
    line-height: 1.4;
    text-align: center;
  }

  .notices:hover,
  .notices[aria-current='page'] {
    background: var(--c-card);
    color: var(--c-text);
  }

  .notices[aria-current='page'] {
    box-shadow: inset 0 -2px 0 var(--c-accent);
  }

  .notices:focus-visible {
    outline: 2px solid var(--c-focus);
    outline-offset: 2px;
  }

  .heartbeat {
    display: inline-flex;
    align-items: center;
    gap: var(--s-2);
    color: var(--c-text-3);
    font-size: var(--fs-sm);
  }

  /* A steady dot: it says the service is answering. It does not pulse, because nothing is being tried; it goes hollow
     when updates stop, which is the only time it has news. */
  .heartbeat i {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: var(--c-ok);
  }

  .heartbeat i.stale {
    background: none;
    border: 1px solid var(--c-warn);
  }

  .heartbeat:has(i.stale) {
    color: var(--c-warn);
  }

  @media (forced-colors: active) {
    .heartbeat i {
      forced-color-adjust: none;
    }
  }

  .banner-row {
    position: absolute;
    right: 0;
    bottom: var(--dock-space);
    left: 0;
    z-index: 4;
    display: flex;
    justify-content: center;
    padding: 0 var(--s-4);
    pointer-events: none;
  }

  /* In a small or scaled window a long failure message must not push the buttons out of reach (T247). */
  .stage {
    grid-row: 2;
    grid-column: 1;
    display: flex;
    flex-direction: column;
    min-height: 0;
    padding-bottom: calc(var(--dock-space) + var(--toast-space));
    /* Nothing is ever cut off: a page that cannot fit its own words scrolls. Home is made to fit (below). */
    overflow: hidden auto;
  }

  /* A page scrolls inside the window and fades out at its edges, under the title bar and above the floating bar. */
  .stage > :global(.view) {
    flex: 1;
    overscroll-behavior: contain;
    mask-image: linear-gradient(to bottom, transparent, black var(--s-3), black calc(100% - var(--s-5)), transparent);
  }

  /* Home takes exactly the room there is. It scrolls only when the words alone are taller than that (a long failure
     in the smallest window): a way out must never be out of reach (T247). */
  .home {
    flex: 1;
    min-height: 0;
    overflow: hidden auto;
    container: home / size;
  }

  .layout {
    display: flex;
    flex-direction: column;
    height: 100%;
  }

  .said {
    display: flex;
    flex-direction: column;
    flex: none;
  }

  /* A short wide window: the figure on the left, the words on the right. */
  @container home (min-aspect-ratio: 2 / 1) and (min-width: 760px) and (max-height: 420px) {
    .layout {
      display: grid;
      grid-template-columns: minmax(0, 1fr) minmax(0, 1fr);
      grid-template-rows: auto minmax(0, 1fr);
    }

    .layout > :global(*) {
      grid-column: 1 / -1;
    }

    .layout > :global(.scene) {
      grid-row: 2;
      grid-column: 1;
    }

    .said {
      grid-row: 2;
      grid-column: 2;
      align-self: center;
      max-height: 100%;
      overflow: auto;
    }
  }

  /* A page is entered with a short rise and fade. It plays when its elements are made, that is,
     when the view changes, and never for a state update, which only changes text in place. */
  .stage > :global(*) {
    animation: enter var(--dur-2) var(--ease) backwards;
  }

  @keyframes enter {
    from {
      opacity: 0;
      transform: translateY(var(--s-2));
    }
  }

  :global([data-motion='reduce']) .stage > :global(*) {
    animation: none;
  }

  .waiting {
    margin: auto;
    padding: 0 var(--s-5);
    max-width: 52ch;
    text-align: center;
    color: var(--c-text-2);
  }

  /* A short window: the way out of a block and the words about it come before the figure. */
  @media (max-height: 520px) {
    .app {
      --dock-space: calc(var(--hit) + 2 * var(--s-1) + 2 * var(--s-2));
    }

    .top {
      padding-top: var(--s-1);
    }

    .stage[data-blocked] .layout > :global(.scene) {
      display: none;
    }
  }
</style>
