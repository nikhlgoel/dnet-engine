<script lang="ts">
  /**
   * T249 — the product's dot figure (src/lib/scene), with no networks round it: a ring before DNet Engine is on the
   * computer, a sphere once it is, the sweeping arc while working. Decoration only: every meaning is in the words
   * beside it. Nothing moves under reduced motion or while the window is hidden.
   */
  import { onMount } from 'svelte';
  import type { Shape } from '../lib/describe';
  import type { Lamp } from '../lib/model';
  import { Scene, type SceneColors } from '../lib/scene';

  let { shape, lamp }: { shape: Shape; lamp: Lamp } = $props();

  let box: HTMLDivElement;
  let canvas: HTMLCanvasElement;
  let scene: Scene | undefined;
  let raf = 0;
  let last = 0;
  let still = false;

  /**
   * Green means connected and nothing else, so setup never draws with it: a finished install is drawn in the action
   * colour and work in progress in the accent. Only a failure takes a lamp colour.
   */
  function colors(): SceneColors {
    const css = getComputedStyle(document.documentElement);
    const read = (name: string): string => css.getPropertyValue(name).trim();
    return {
      text2: read('--c-text-2'),
      text3: read('--c-text-3'),
      accent: read('--c-accent'),
      ok: read('--c-paper'),
      probe: read('--c-accent'),
      warn: read('--c-warn'),
      fail: read('--c-fail'),
    };
  }

  function frame(ts: number): void {
    raf = requestAnimationFrame(frame);
    if (!scene || ts - last < scene.frameIntervalMs) return;
    const dt = Math.min(0.1, (ts - last) / 1000);
    last = ts;
    scene.draw(ts / 1000, dt, false);
  }

  function kick(): void {
    cancelAnimationFrame(raf);
    if (!scene) return;
    if (still || document.hidden) {
      if (!document.hidden) scene.draw(0, 0, true);
      return;
    }
    last = 0;
    raf = requestAnimationFrame(frame);
  }

  onMount(() => {
    scene = new Scene(canvas, colors());
    const motion = window.matchMedia('(prefers-reduced-motion: reduce)');
    const light = window.matchMedia('(prefers-color-scheme: light)');
    const changed = (): void => {
      still = motion.matches;
      scene?.setColors(colors());
      scene?.setState(lamp, shape, still);
      kick();
    };
    const observer = new ResizeObserver(() => {
      const r = box.getBoundingClientRect();
      scene?.resize(r.width, r.height, window.devicePixelRatio);
      kick();
    });
    observer.observe(box);
    motion.addEventListener('change', changed);
    light.addEventListener('change', changed);
    document.addEventListener('visibilitychange', kick);
    changed();
    return () => {
      observer.disconnect();
      motion.removeEventListener('change', changed);
      light.removeEventListener('change', changed);
      document.removeEventListener('visibilitychange', kick);
      cancelAnimationFrame(raf);
    };
  });

  $effect(() => {
    scene?.setState(lamp, shape, still);
    kick();
  });
</script>

<div class="figure" bind:this={box}>
  <canvas bind:this={canvas} aria-hidden="true"></canvas>
</div>

<style>
  .figure {
    position: relative;
    width: 100%;
    height: calc(var(--s-7) * 5);
  }

  canvas {
    position: absolute;
    inset: 0;
    width: 100%;
    height: 100%;
  }
</style>
