<script lang="ts">
  /**
   * The opening: it starts as the splash picture (the icon's arches, same size, same place) and walks into the tunnel.
   * The outer arch passes the eye first, then the inner one, then the light at the end grows until it becomes Home.
   * It is the logo, not a status. A touch ends it; under reduced motion it is not made at all.
   */
  import { onMount } from 'svelte';

  let { running, shift, ondone }: { running: boolean; shift: number; ondone: () => void } = $props();

  onMount(() => {
    const skip = () => ondone();
    window.addEventListener('pointerdown', skip, { once: true });
    window.addEventListener('keydown', skip, { once: true });
    return () => {
      window.removeEventListener('pointerdown', skip);
      window.removeEventListener('keydown', skip);
    };
  });
</script>

<div class="intro" class:go={running} aria-hidden="true" onanimationend={(e) => e.target === e.currentTarget && ondone()}>
  <svg viewBox="0 0 512 512" style:transform="translateY({shift}px)" focusable="false">
    <g class="ground">
      <path class="bar" d="M75 417H437" />
      <path class="threshold" d="M183 417H329" />
    </g>
    <path class="outer" d="M92 404V248A164 164 0 0 1 420 248V404" />
    <path class="inner" d="M140 404V274A116 116 0 0 1 372 274V404" />
    <g class="light">
      <path class="core" d="M188 404V300A68 68 0 0 1 324 300V404Z" />
      <circle class="far" cx="256" cy="342" r="17" />
    </g>
  </svg>
</div>

<style>
  .intro {
    position: fixed;
    inset: 0;
    z-index: 50;
    display: grid;
    place-items: center;
    overflow: hidden;
    background: var(--c-base);
  }

  svg {
    width: var(--mark-splash);
    height: var(--mark-splash);
    overflow: visible;
  }

  path {
    fill: none;
    stroke-linecap: round;
    stroke-linejoin: round;
  }

  .bar {
    stroke: var(--c-line-strong);
    stroke-width: 18;
  }

  .threshold,
  .outer,
  .inner,
  .light,
  .ground {
    transform-origin: 256px 342px;
  }

  .threshold {
    stroke: var(--c-ok);
    stroke-width: 18;
  }

  .outer {
    stroke: var(--c-paper);
    stroke-width: 30;
  }

  .inner {
    stroke: var(--c-text-3);
    stroke-width: 26;
  }

  .core {
    fill: var(--c-ok);
    stroke: none;
  }

  .far {
    fill: var(--c-base);
  }

  .go {
    animation: veil var(--dur-3) var(--ease) calc(var(--dur-walk) - var(--dur-2)) forwards;
  }

  .go .ground {
    animation: pass var(--dur-4) var(--ease) forwards;
  }

  .go .outer {
    animation: pass var(--dur-4) var(--ease) var(--dur-1) forwards;
  }

  .go .inner {
    animation: pass var(--dur-4) var(--ease) var(--dur-2) forwards;
  }

  .go .light {
    animation: arrive var(--dur-walk) var(--ease) forwards;
  }

  @keyframes pass {
    to {
      transform: scale(6);
      opacity: 0;
    }
  }

  @keyframes arrive {
    35% {
      transform: scale(1);
    }
    to {
      transform: scale(16);
      opacity: 0;
    }
  }

  @keyframes veil {
    to {
      opacity: 0;
    }
  }
</style>
