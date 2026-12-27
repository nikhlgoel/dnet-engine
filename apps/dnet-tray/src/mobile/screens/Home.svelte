<script lang="ts">
  import { onMount } from 'svelte';
  import { amount, clock, dayKey, type Phone } from '../phone.svelte';
  import { fill, w } from '../words';
  import Figure from '../Figure.svelte';
  import Icon from '../../components/Icon.svelte';
  import Mark from '../../components/Mark.svelte';
  import PowerSwitch from '../PowerSwitch.svelte';

  let { app, still, themeKey }: { app: Phone; still: boolean; themeKey: string } = $props();

  const c = $derived(app.state.connection);
  const server = $derived(c.server || app.state.servers.find((s) => s.id === app.state.selected)?.label || '');
  const on = $derived(c.state === 'connected' || c.state === 'finding' || c.state === 'failed');
  const at = (time: number) => new Date(time).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  const press = () => void (on ? app.run('disconnect') : app.turnOn());
  const action = $derived(c.state === 'paused' ? w.home.resume : !on ? w.home.on : c.state === 'finding' ? w.home.cancel : w.home.turnOff);
  const live = $derived(c.state === 'connected');
  let now = $state(Date.now());
  // What is saved for today, plus what has passed since it was last saved.
  const today = $derived.by(() => {
    const saved = app.state.usage.find((d) => d.day === dayKey(now));
    const down = (saved?.down ?? 0) + c.unsavedDown;
    const up = (saved?.up ?? 0) + c.unsavedUp;
    return down || up ? { down, up } : null;
  });
  const look = $derived(
    c.state === 'connected'
      ? { lamp: 'ok' as const, shape: 'sphere' as const, title: w.home.connected, say: fill(w.home.connectedSay, { server }) }
      : c.state === 'finding'
        ? { lamp: 'probe' as const, shape: 'ring' as const, title: w.home.finding, say: c.reason || fill(w.home.findingSay, { server }) }
        : c.state === 'failed'
          ? { lamp: 'fail' as const, shape: 'cube' as const, title: w.home.failed, say: c.reason }
          : c.state === 'paused'
            ? { lamp: 'off' as const, shape: 'ring' as const, title: w.home.paused, say: fill(w.home.pausedSay, { time: at(c.pausedUntil) }) }
          : c.state === 'revoked'
            ? { lamp: 'off' as const, shape: 'ring' as const, title: w.home.revoked, say: w.home.revokedSay }
            : { lamp: 'off' as const, shape: 'ring' as const, title: w.home.off, say: w.home.offSay },
  );

  onMount(() => {
    const tick = setInterval(() => (now = Date.now()), 1000);
    return () => clearInterval(tick);
  });
</script>

<div class="page center docked home" class:live>
  <header class="brand">
    <Mark lamp={look.lamp} size={32} />
    <span>{w.home.brand}</span>
  </header>
  {#if app.state.update?.phase === 'ready'}
    <button class="linkish" onclick={() => app.go('updates')}>{fill(w.home.updateReady, { version: app.state.update.version ?? '' })}</button>
  {/if}
  <Figure lamp={look.lamp} shape={look.shape} {still} {themeKey} />
  <h1 class="state" data-lamp={look.lamp}>{look.title}</h1>
  <p class="say" role={c.state === 'failed' ? 'alert' : 'status'}>{look.say}</p>
  {#if c.state === 'failed'}<p class="quiet">{w.home.failedSay}</p>{/if}

  {#if live}
    <section class="plate session" aria-label={w.home.session}>
      <div class="now" role="group" aria-label={w.home.speed}>
        <p class="rate">
          <span class="arrow down"><Icon name="down" size={18} /></span>
          <b class="num">{amount(c.down)}{w.home.perSecond}</b>
          <span class="name">{w.home.download}</span>
        </p>
        <p class="rate">
          <span class="arrow up"><Icon name="up" size={18} /></span>
          <b class="num">{amount(c.up)}{w.home.perSecond}</b>
          <span class="name">{w.home.upload}</span>
        </p>
      </div>
      <dl>
        <div><dt>{w.home.time}</dt><dd class="num">{clock(c.sessionSince ? now - c.sessionSince : 0)}</dd></div>
        <div><dt>{w.home.used}</dt><dd class="num">{amount(c.sessionDown + c.sessionUp)}</dd></div>
        {#if today}<div><dt>{w.home.today}</dt><dd class="num">{amount(today.down + today.up)}</dd></div>{/if}
        <div><dt>{w.home.response}</dt><dd class="num">{c.delayMs} ms</dd></div>
        {#if c.refused > 0}<div><dt>{w.home.stopped}</dt><dd class="num">{c.refused.toLocaleString()}</dd></div>{/if}
      </dl>
    </section>
  {:else if c.state === 'off' || c.state === 'paused' || c.state === 'revoked'}
    <ul class="plate setup" aria-label={w.home.setup}>
      {#each [{ page: 'servers', name: w.home.server, value: server }, { page: 'ads', name: w.home.blocking, value: w.ads.levels[app.state.settings.protection] }, { page: 'activity', name: w.home.today, value: amount(today ? today.down + today.up : 0) }] as const as row (row.page)}
        <li>
          <button onclick={() => app.go(row.page)}>
            <span class="what">{row.name}</span>
            <span class="num">{row.value}</span>
            <Icon name="next" size={16} />
          </button>
        </li>
      {/each}
    </ul>
  {:else if today}
    <p class="quiet">{w.home.today}: {amount(today.down + today.up)}</p>
  {/if}

  <div class="grow"></div>
  <div class="stack center">
    {#if app.problem}<p class="problem" role="alert">{app.problem}</p>{/if}
    {#if c.state === 'failed'}<button class="btn primary" onclick={() => void app.run('test')}>{w.home.tryAgain}</button>{/if}
    <PowerSwitch {on} busy={c.state === 'finding'} label={action} onpress={press} />
    {#if c.state === 'paused'}
      <button class="linkish" onclick={() => void app.run('disconnect')}>{w.home.turnOff}</button>
    {/if}
    {#if live}
      {#if c.privateDns && app.state.settings.protection !== 'off'}
        <button class="linkish" onclick={() => app.go('ads')}>{w.home.privateDns}</button>
      {/if}
      {#if c.lockdown === false}
        <button class="linkish" onclick={() => app.go('drop')}>{w.home.dropsDirect}</button>
      {/if}
    {/if}
  </div>
</div>

<style>
  /* The app's name, with the mark whose doorway shows the same state as the word below. */
  .brand {
    display: flex;
    align-items: center;
    align-self: flex-start;
    gap: var(--s-2);
    font: 600 var(--fs-xl) / var(--lh-tight) var(--font-display);
  }

  /* Home is one screen, whatever the screen's height: the figure is what gives way, never the words. */
  .home {
    flex: 1 1 0;
    min-height: min-content;
  }

  .setup {
    flex: none;
    width: 100%;
    gap: 0;
    padding-block: var(--s-1);
    text-align: left;
    list-style: none;
  }

  .setup li + li {
    border-top: 1px solid var(--c-line);
  }

  .setup button {
    display: flex;
    align-items: center;
    gap: var(--s-2);
    width: 100%;
    min-height: var(--hit);
    padding: 0;
    border: 0;
    background: none;
    color: inherit;
    font: inherit;
    text-align: left;
  }

  .setup .what {
    flex: 1;
    color: var(--c-text-2);
  }

  .setup .num {
    min-width: 0;
    overflow: hidden;
    font-weight: 600;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .state {
    font: 600 var(--fs-state) / var(--lh-tight) var(--font-display);
    text-wrap: balance;
  }

  /* Connected, there is more to show and it must still fit one screen. */
  .live {
    --figure-h: var(--figure-h-live);
    gap: var(--s-3);
  }

  .live .state {
    font-size: var(--fs-2xl);
  }

  /* A short phone: smaller words and tighter rows, so that Home still needs no scrolling. */
  @media (max-height: 700px) {
    .state {
      font-size: var(--fs-2xl);
    }

    .page,
    .live {
      gap: var(--s-2);
    }

    .brand {
      font-size: var(--fs-lg);
    }

    .brand :global(svg) {
      width: var(--s-5);
      height: var(--s-5);
    }

    .page.docked {
      padding-top: var(--s-2);
      padding-bottom: calc(var(--nav-h) + var(--s-6));
    }

    .live .say {
      font-size: var(--fs-sm);
    }

    .session,
    .now,
    dl {
      gap: var(--s-1);
    }

    .session {
      padding-block: var(--s-1);
    }

    .stack {
      gap: var(--s-2);
    }

    .now {
      gap: var(--s-4);
      padding-bottom: var(--s-2);
    }
  }

  .session {
    width: 100%;
    gap: var(--s-3);
    text-align: left;
  }

  .now {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: var(--s-4);
    padding-bottom: var(--s-3);
    border-bottom: 1px solid var(--c-line);
  }

  .rate {
    display: grid;
    grid-template-columns: auto 1fr;
    align-items: center;
    column-gap: var(--s-2);
  }

  .rate b {
    font: 600 var(--fs-xl) / var(--lh-tight) var(--font-display);
    white-space: nowrap;
  }

  .rate .name {
    grid-column: 2;
    font-size: var(--fs-sm);
    color: var(--c-text-3);
  }

  .arrow {
    display: flex;
    color: var(--c-accent);
  }

  .arrow.up {
    color: var(--c-text-3);
  }

  /* The session's figures in pairs: each takes a small space, not a whole line. */
  dl {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: var(--s-3) var(--s-4);
  }

  dl div {
    display: flex;
    flex-direction: column;
  }

  dt {
    font-size: var(--fs-sm);
    color: var(--c-text-3);
  }

  dd {
    margin: 0;
    font-weight: 600;
  }
</style>
