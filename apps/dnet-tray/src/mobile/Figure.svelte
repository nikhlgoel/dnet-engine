<script lang="ts">
  /** The dot figure of the window (lib/scene.ts), alone: a ring when off, turning when looking, a sphere when connected. */
  import { onMount } from 'svelte';
  import type { Lamp } from '../lib/model';
  import type { Shape } from '../lib/describe';
  import { Scene, type SceneColors } from '../lib/scene';

  let { lamp, shape, still, themeKey }: { lamp: Lamp; shape: Shape; still: boolean; themeKey: string } = $props();

  let box: HTMLDivElement;
  let canvas: HTMLCanvasElement;
  let scene: Scene | undefined;
  let visible = $state(true);
  // Squeezed this flat it is only a smear: better not drawn at all.
  const SMALLEST = 48;
  let cramped = $state(false);
  let raf = 0;
  let last = 0;

  function colors(): SceneColors {
    const css = getComputedStyle(document.documentElement);
    const read = (name: string): string => css.getPropertyValue(name).trim();
    return { text2: read('--c-text-2'), text3: read('--c-text-3'), accent: read('--c-accent'), ok: read('--c-ok'), probe: read('--c-probe'), warn: read('--c-warn'), fail: read('--c-fail') };
  }

  function frame(ts: number): void {
    raf = requestAnimationFrame(frame);
    if (!scene || ts - last < scene.frameIntervalMs) return;
    const dt = Math.min(0.1, (ts - last) / 1000);
    last = ts;
    scene.draw(ts / 1000, dt, false);
  }

  /** Nothing is drawn while the screen is away: a phone's battery is not for decoration. */
  function kick(): void {
    cancelAnimationFrame(raf);
    if (!scene) return;
    if (still || !visible) {
      if (visible) scene.draw(0, 0, true);
      return;
    }
    last = 0;
    raf = requestAnimationFrame(frame);
  }

  onMount(() => {
    // Without a canvas (the tests' page) the words carry the state, as they always do.
    if (!canvas.getContext('2d')) return;
    scene = new Scene(canvas, colors());
    const observer = new ResizeObserver(() => {
      const r = box.getBoundingClientRect();
      cramped = r.height < SMALLEST;
      scene?.resize(r.width, r.height, window.devicePixelRatio);
      kick();
    });
    observer.observe(box);
    const seen = () => {
      visible = document.visibilityState === 'visible';
    };
    document.addEventListener('visibilitychange', seen);
    return () => {
      observer.disconnect();
      document.removeEventListener('visibilitychange', seen);
      cancelAnimationFrame(raf);
    };
  });

  $effect(() => {
    scene?.setState(lamp, shape, still);
    kick();
  });

  $effect(() => {
    void themeKey;
    queueMicrotask(() => {
      scene?.setColors(colors());
      kick();
    });
  });

  $effect(() => {
    void visible;
    void still;
    kick();
  });
</script>

<div class="figure" class:cramped bind:this={box} aria-hidden="true"><canvas bind:this={canvas}></canvas></div>

<style>
  .figure {
    position: relative;
    width: 100%;
    /* Takes the room nothing else needs, up to its size: starting from nothing, it can never push the page longer. */
    flex: 100 1 0;
    min-height: 0;
    max-height: var(--figure-h);
  }

  .cramped canvas {
    visibility: hidden;
  }

  canvas {
    position: absolute;
    inset: 0;
    width: 100%;
    height: 100%;
  }
</style>
