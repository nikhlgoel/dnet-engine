<script lang="ts">
  /**
   * T254, T257 — the one navigation: a bar floating above the window's foot, five places as icons, Home in the middle.
   * Only the place you are on opens into a pill with its name; the others give theirs on hover and to a screen reader.
   * The page leaves room for the bar, so it covers nothing.
   */
  import { en } from '../lib/messages';
  import type { ViewId } from '../lib/app.svelte';
  import Icon, { type IconName } from './Icon.svelte';

  let { current, onnavigate }: { current: ViewId; onnavigate: (view: ViewId) => void } = $props();

  const stations: { view: ViewId; label: string; icon: IconName; home?: boolean }[] = [
    { view: 'endpoints', label: en.nav.endpoints, icon: 'servers' },
    { view: 'rules', label: en.nav.rules, icon: 'route' },
    { view: 'status', label: en.nav.status, icon: 'home', home: true },
    { view: 'activity', label: en.nav.activity, icon: 'pulse' },
    { view: 'settings', label: en.nav.settings, icon: 'sliders' },
  ];
</script>

<div class="dock">
  <nav aria-label={en.nav.sections}>
    {#each stations as s (s.view)}
      {@const open = current === s.view}
      <a
        href={`#${s.view}`}
        class:home={s.home}
        aria-current={open ? 'page' : undefined}
        title={open ? undefined : s.label}
        onclick={(event) => {
          event.preventDefault();
          onnavigate(s.view);
        }}
      >
        <span class="glyph" aria-hidden="true"><Icon name={s.icon} size={22} filled={open} /></span>
        <span class="word" class:shown={open}>{s.label}</span>
      </a>
    {/each}
  </nav>
</div>

<style>
  .dock {
    position: absolute;
    right: 0;
    bottom: var(--s-3);
    left: 0;
    z-index: 5;
    display: flex;
    justify-content: center;
    padding: 0 var(--s-4);
    pointer-events: none;
  }

  nav {
    display: flex;
    gap: var(--s-1);
    max-width: 100%;
    padding: var(--s-1);
    border: 1px solid var(--c-line);
    border-radius: var(--r-pill);
    background: color-mix(in srgb, var(--c-card) 74%, transparent);
    -webkit-backdrop-filter: blur(var(--blur-float)) saturate(1.4);
    backdrop-filter: blur(var(--blur-float)) saturate(1.4);
    box-shadow:
      var(--edge-light),
      var(--shadow-dialog);
    pointer-events: auto;
    user-select: none;
  }

  a {
    display: flex;
    align-items: center;
    justify-content: center;
    height: var(--nav-h);
    min-width: var(--nav-w);
    padding: 0 var(--s-3);
    border-radius: var(--r-pill);
    color: var(--c-text-2);
    text-decoration: none;
    transition:
      background var(--dur-3) var(--ease),
      color var(--dur-1) var(--ease),
      padding var(--dur-3) var(--ease);
  }

  a:hover {
    background: color-mix(in srgb, var(--c-text) 7%, transparent);
    color: var(--c-text);
  }

  a[aria-current='page'] {
    padding: 0 var(--s-4);
    background: color-mix(in srgb, var(--c-accent) 18%, transparent);
    box-shadow: inset 0 0 0 1px color-mix(in srgb, var(--c-accent) 45%, transparent);
    color: var(--c-text);
  }

  a:active .glyph {
    transform: scale(0.92);
  }

  .glyph {
    position: relative;
    display: grid;
    place-items: center;
    transition: transform var(--dur-1) var(--ease);
  }

  a[aria-current='page'] .glyph {
    color: var(--c-accent);
  }

  /* From another page, a dot on the house says how the connection is, in the colour Home would show. */
  .home:not([aria-current]) .glyph::after {
    content: '';
    position: absolute;
    top: -2px;
    right: -3px;
    width: var(--s-2);
    height: var(--s-2);
    border-radius: 50%;
    background: var(--ambient, transparent);
  }

  /* The name opens out beside the icon of the open page. Closed, it is still there for a screen reader. */
  .word {
    max-width: 0;
    overflow: hidden;
    opacity: 0;
    white-space: nowrap;
    font-family: var(--font-display);
    font-size: var(--fs-md);
    font-weight: 600;
    font-stretch: semi-condensed;
    letter-spacing: 0.04em;
    transition:
      max-width var(--dur-3) var(--ease),
      margin var(--dur-3) var(--ease),
      opacity var(--dur-3) var(--ease);
  }

  .word.shown {
    max-width: 10em;
    margin-left: var(--s-2);
    opacity: 1;
  }

  a:focus-visible {
    outline: 2px solid var(--c-focus);
    outline-offset: -2px;
  }

  /* A short window: the bar sits lower. */
  @media (max-height: 520px) {
    .dock {
      bottom: var(--s-2);
    }

    a {
      height: var(--hit);
    }
  }

  /* The narrowest the window goes: less air between the icons, so the name of the open one still fits. */
  @media (max-width: 420px) {
    .dock {
      padding: 0 var(--s-2);
    }

    a {
      min-width: var(--hit);
      padding: 0 var(--s-2);
    }
  }

  @media (forced-colors: active) {
    a[aria-current='page'] {
      border: 2px solid Highlight;
    }
  }

  :global([data-motion='reduce']) :is(a, .glyph, .word) {
    transition: none;
  }
</style>
