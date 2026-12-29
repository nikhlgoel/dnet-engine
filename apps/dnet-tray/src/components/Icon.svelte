<script lang="ts" module>
  /**
   * The icons the window uses, as SVG elements (never as markup built from a string: no `{@html}`). Each says what the page or
   * thing does: a house for Home, stacked discs for Servers, a signpost for Rules (which traffic goes which way), a pulse line
   * for Activity, sliders for Settings, a bell for Notices. The five of the bar (T257) stand without words, so each is a shape
   * that is not read as something else.
   */
  export type IconName = 'wifi' | 'signal' | 'ethernet' | 'chevron' | 'shield' | 'home' | 'servers' | 'route' | 'pulse' | 'sliders' | 'info' | 'bell' | 'grid' | 'ban' | 'battery' | 'contrast' | 'motion' | 'download' | 'help' | 'reset' | 'next' | 'power' | 'alert' | 'down' | 'up';
</script>

<script lang="ts">
  /** `filled` washes the inside of the shape in its own colour: the place that is open. */
  let { name, size = 18, filled = false }: { name: IconName; size?: number; filled?: boolean } = $props();
</script>

<svg width={size} height={size} viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round">
  {#if name === 'home'}
    {#if filled}<path class="tint" d="M4 10.8a2 2 0 0 1 .75-1.56l6-4.8a2 2 0 0 1 2.5 0l6 4.8A2 2 0 0 1 20 10.8V18a2.5 2.5 0 0 1-2.5 2.5h-11A2.5 2.5 0 0 1 4 18z" />{/if}
    <path d="M4 10.8a2 2 0 0 1 .75-1.56l6-4.8a2 2 0 0 1 2.5 0l6 4.8A2 2 0 0 1 20 10.8V18a2.5 2.5 0 0 1-2.5 2.5h-11A2.5 2.5 0 0 1 4 18z" />
    <path d="M9.5 16.5h5" />
  {:else if name === 'wifi'}
    <path d="M2.5 9a14 14 0 0 1 19 0M5.5 12.5a9.5 9.5 0 0 1 13 0M8.6 16a5 5 0 0 1 6.8 0" />
    <circle cx="12" cy="19.2" r="1.4" fill="currentColor" stroke="none" />
  {:else if name === 'signal'}
    <!-- Mobile data: the bars of a signal. -->
    <path d="M5 20v-3M10 20v-6M15 20V9M20 20V4" stroke-width="2.4" />
  {:else if name === 'ethernet'}
    <!-- A cable: the plug of a network jack. -->
    <path d="M6.5 4h11v9.2a1.8 1.8 0 0 1-1.8 1.8H15v3.5H9V15h-.7a1.8 1.8 0 0 1-1.8-1.8V4z" />
    <path d="M9.5 4v3.2M12 4v3.2M14.5 4v3.2" />
  {:else if name === 'chevron'}
    <path d="M6 15l6-6 6 6" stroke-width="2.2" />
  {:else if name === 'shield'}
    <!-- Status: is the connection protecting you. -->
    <path d="M12 2.8l7.6 3v5.5c0 4.8-3.2 8.5-7.6 10-4.4-1.5-7.6-5.2-7.6-10V5.8l7.6-3z" />
    <path d="M8.6 12.1l2.4 2.4 4.5-4.8" />
  {:else if name === 'servers'}
    {#if filled}<path class="tint" d="M4.5 6v12c0 1.55 3.36 2.8 7.5 2.8s7.5-1.25 7.5-2.8V6c0-1.55-3.36-2.8-7.5-2.8S4.5 4.45 4.5 6z" />{/if}
    <ellipse cx="12" cy="6" rx="7.5" ry="2.8" />
    <path d="M4.5 6v12c0 1.55 3.36 2.8 7.5 2.8s7.5-1.25 7.5-2.8V6" />
    <path d="M4.5 12c0 1.55 3.36 2.8 7.5 2.8s7.5-1.25 7.5-2.8" />
  {:else if name === 'route'}
    {#if filled}<path class="tint" d="M12 5h6l2.2 2.5L18 10h-6zM12 12H6l-2.2 2.5L6 17h6z" />{/if}
    <path d="M12 3v18M8.5 21h7" />
    <path d="M12 5h6l2.2 2.5L18 10h-6" />
    <path d="M12 12H6l-2.2 2.5L6 17h6" />
  {:else if name === 'pulse'}
    <path d="M2.5 12.5h4l2.4-7 5 13 2.6-6h5" />
  {:else if name === 'info'}
    <circle cx="12" cy="12" r="9" />
    <path d="M12 11v6" />
    <circle cx="12" cy="7.6" r="1.1" fill="currentColor" stroke="none" />
  {:else if name === 'bell'}
    <path d="M6 17h12l-1.6-2.4V10a4.4 4.4 0 0 0-8.8 0v4.6L6 17z" />
    <path d="M10 20a2 2 0 0 0 4 0" />
  {:else if name === 'grid'}
    <path d="M4.5 4.5h6v6h-6zM13.5 4.5h6v6h-6zM4.5 13.5h6v6h-6zM13.5 13.5h6v6h-6z" />
  {:else if name === 'ban'}
    <circle cx="12" cy="12" r="8.5" />
    <path d="M6 6l12 12" />
  {:else if name === 'battery'}
    <path d="M4 8.5h13.5v7H4zM20.5 10.8v2.4M7 11v2M10 11v2" />
  {:else if name === 'contrast'}
    <circle cx="12" cy="12" r="8.5" />
    <path d="M12 3.5a8.5 8.5 0 0 1 0 17z" fill="currentColor" />
  {:else if name === 'motion'}
    <path d="M9 7h11M4 12h13M8 17h9" />
  {:else if name === 'download'}
    <path d="M12 3.5v11M7.5 10.5 12 15l4.5-4.5M5 20h14" />
  {:else if name === 'help'}
    <circle cx="12" cy="12" r="9" />
    <path d="M9.6 9.3a2.5 2.5 0 1 1 3.6 2.6c-.8.4-1.2.9-1.2 1.8" />
    <circle cx="12" cy="17" r="1" fill="currentColor" stroke="none" />
  {:else if name === 'reset'}
    <path d="M5 11a7 7 0 1 1 1.6 5.6M5 5v6h6" />
  {:else if name === 'next'}
    <path d="M9.5 6l6 6-6 6" />
  {:else if name === 'down'}
    <path d="M12 4.5v15M6 13.5l6 6 6-6" />
  {:else if name === 'up'}
    <path d="M12 19.5v-15M6 10.5l6-6 6 6" />
  {:else if name === 'power'}
    <path d="M12 3.5v8M7.2 6.8a7.5 7.5 0 1 0 9.6 0" />
  {:else if name === 'alert'}
    <path d="M12 4 21 19.5H3zM12 10v4.5" />
    <circle cx="12" cy="17" r="1" fill="currentColor" stroke="none" />
  {:else if name === 'sliders'}
    {#if filled}<path class="tint" d="M17.6 7a2.6 2.6 0 1 1-5.2 0 2.6 2.6 0 0 1 5.2 0zM11.6 17a2.6 2.6 0 1 1-5.2 0 2.6 2.6 0 0 1 5.2 0z" />{/if}
    <path d="M4 7h8.4M17.6 7H20M4 17h2.4M11.6 17H20" />
    <circle cx="15" cy="7" r="2.6" />
    <circle cx="9" cy="17" r="2.6" />
  {/if}
</svg>

<style>
  .tint {
    fill: currentColor;
    stroke: none;
    opacity: 0.22;
  }
</style>
