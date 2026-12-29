<script lang="ts">
  /**
   * T263 - the one control on Home: a very small switch, with what pressing it does written under it. The track is a
   * groove pressed into the page and the knob sits on top of it; the knob's side and the track's colour show which way
   * it is now. It stays a button named by that action, and the whole of it (switch and words) takes the touch.
   */
  import Icon from '../components/Icon.svelte';

  let { on, busy = false, label, onpress }: { on: boolean; busy?: boolean; label: string; onpress: () => void } = $props();
</script>

<button type="button" class="power" class:on class:busy onclick={onpress}>
  <span class="track" aria-hidden="true">
    <span class="knob"><Icon name="power" size={13} /></span>
  </span>
  <span class="label">{label}</span>
</button>

<style>
  .power {
    display: flex;
    flex: none;
    flex-direction: column;
    align-items: center;
    align-self: center;
    justify-content: center;
    gap: var(--s-2);
    min-width: var(--s-7);
    min-height: var(--hit);
    padding: var(--s-1) var(--s-4);
    border: 0;
    background: none;
    color: var(--c-text-3);
    font: 600 var(--fs-sm) / var(--lh-tight) var(--font-display);
    cursor: pointer;
  }

  .track {
    --knob: var(--s-5);
    --inset: calc(var(--s-1) / 2);
    position: relative;
    display: block;
    width: calc(var(--s-7) + var(--s-1));
    height: calc(var(--knob) + var(--s-1));
    border-radius: var(--r-pill);
    background: color-mix(in srgb, var(--c-line-strong) 52%, var(--c-card));
    box-shadow: var(--switch-groove);
    transition: background var(--dur-3) var(--ease);
  }

  .knob {
    position: absolute;
    top: var(--inset);
    left: var(--inset);
    display: grid;
    place-items: center;
    width: var(--knob);
    height: var(--knob);
    border-radius: var(--r-pill);
    background: var(--switch-knob);
    box-shadow: var(--switch-lift);
    color: var(--switch-glyph);
    transition:
      left var(--dur-3) var(--ease),
      color var(--dur-3) var(--ease);
  }

  .on .track {
    background: color-mix(in srgb, var(--c-ok) 68%, var(--c-base));
  }

  .on .knob {
    left: calc(100% - var(--knob) - var(--inset));
    color: var(--switch-glyph-on);
  }

  .busy .track {
    background: color-mix(in srgb, var(--c-probe) 62%, var(--c-base));
  }

  .busy .knob {
    color: var(--switch-glyph-busy);
  }

  .power:active .knob {
    width: calc(var(--knob) + var(--s-1));
  }

  .power.on:active .knob {
    left: calc(100% - var(--knob) - var(--s-1) - var(--inset));
  }
</style>
