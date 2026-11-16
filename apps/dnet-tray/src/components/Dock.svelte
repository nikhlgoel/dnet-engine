<script lang="ts">
  import { en } from '../lib/messages';
  import type { ViewId } from '../lib/app.svelte';
  import Icon, { type IconName } from './Icon.svelte';

  let { current, onnavigate }: { current: ViewId; onnavigate: (view: ViewId) => void } = $props();

  /**
   * The bar has three stations and nothing else: Activity on the left, Status in the middle (an icon, larger, the home),
   * Settings on the right. The grid is `1fr auto 1fr`, so Status is exactly in the middle of the bar whatever the
   * sides hold, and the bar is exactly in the middle of the window. Servers and Rules are not here: they are
   * destinations you go to now and then, and live in the top bar (App.svelte).
   */
  const stations: { view: ViewId; label: string; icon: IconName; slot: 'l' | 'c' | 'r' }[] = [
    { view: 'activity', label: en.nav.activity, icon: 'activity', slot: 'l' },
    { view: 'status', label: en.nav.status, icon: 'status', slot: 'c' },
    { view: 'settings', label: en.nav.settings, icon: 'settings', slot: 'r' },
  ];
</script>

<div class="dock">
  <nav aria-label={en.nav.sections}>
    {#each stations as s (s.view)}
      <a
        href={`#${s.view}`}
        class="slot-{s.slot}"
        aria-label={s.label}
        title={s.label}
        aria-current={current === s.view ? 'page' : undefined}
        onclick={(event) => {
          event.preventDefault();
          onnavigate(s.view);
        }}
      >
        <Icon name={s.icon} size={s.slot === 'c' ? 30 : 22} />
      </a>
    {/each}
  </nav>
</div>

<style>
  .dock {
    display: flex;
    justify-content: center;
    padding: var(--s-5) var(--s-5) var(--s-4);
  }

  /* A short, rounded bar. Status is lifted out of the middle of its top edge, ringed in the colour of the state;
     the ring in the ground colour is what makes it look cut out of the bar rather than laid on it. */
  nav {
    display: grid;
    grid-template-columns: 1fr auto 1fr;
    align-items: center;
    justify-items: center;
    width: min(280px, 100%);
    height: 52px;
    padding: 0 var(--s-3);
    border: 1px solid var(--c-line);
    border-radius: var(--r-pill);
    background: var(--c-raised);
    box-shadow: var(--shadow-dock);
  }

  a {
    position: relative;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 48px;
    height: 40px;
    border-radius: var(--r-pill);
    color: var(--c-text-2);
    transition:
      background var(--dur-1) var(--ease),
      color var(--dur-1) var(--ease);
  }

  a:hover {
    background: var(--c-card);
    color: var(--c-text);
  }

  a[aria-current='page'] {
    color: var(--c-text);
  }

  /* The current side station has a dot under it: shape, not only colour. */
  a[aria-current='page']::after {
    content: '';
    position: absolute;
    bottom: 3px;
    left: 50%;
    width: 4px;
    height: 4px;
    margin-left: -2px;
    border-radius: 50%;
    background: var(--c-accent);
  }

  .slot-c {
    width: 68px;
    height: 68px;
    margin-top: -22px;
    border-radius: 50%;
    color: var(--c-text);
    background: var(--c-card);
    box-shadow:
      0 0 0 5px var(--c-base),
      0 0 0 6.5px var(--ambient, var(--c-line-strong));
  }

  .slot-c:hover {
    background: var(--c-raised);
  }

  .slot-c[aria-current='page']::after {
    bottom: 11px;
  }

  a:focus-visible {
    outline: 2px solid var(--c-focus);
    outline-offset: 3px;
  }

  :global([data-motion='reduce']) a {
    transition: none;
  }
</style>
