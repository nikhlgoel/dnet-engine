<script lang="ts" module>
  /**
   * The icons the window uses, as SVG elements (never as markup built from a string: no `{@html}`). Each says what the page or
   * thing does: a gear for Settings, a clock for the history of what happened, a shield for whether you are protected, a rack
   * for Servers, a fork for Rules (which traffic goes which way), a bell for Notices.
   */
  export type IconName = 'wifi' | 'signal' | 'ethernet' | 'chevron' | 'shield' | 'server' | 'split' | 'history' | 'gear' | 'info' | 'bell';
</script>

<script lang="ts">
  let { name, size = 18 }: { name: IconName; size?: number } = $props();
</script>

<svg width={size} height={size} viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
  {#if name === 'wifi'}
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
  {:else if name === 'server'}
    <rect x="3.5" y="4" width="17" height="6.5" rx="2" />
    <rect x="3.5" y="13.5" width="17" height="6.5" rx="2" />
    <path d="M7.5 7.25h.01M7.5 16.75h.01" stroke-width="2.6" />
    <path d="M12 7.25h5M12 16.75h5" />
  {:else if name === 'split'}
    <!-- Rules: one way in, two ways out. -->
    <path d="M16 3h5v5M8 3H3v5" />
    <path d="M12 21v-7.3a4 4 0 0 0-1.17-2.83L3 3M15 9l6-6" />
  {:else if name === 'history'}
    <!-- Activity: what happened, in order. -->
    <path d="M3.2 12a8.8 8.8 0 1 0 2.6-6.2" />
    <path d="M3.2 3.8v4.6h4.6" />
    <path d="M12 7.6V12l3 1.9" />
  {:else if name === 'info'}
    <circle cx="12" cy="12" r="9" />
    <path d="M12 11v6" />
    <circle cx="12" cy="7.6" r="1.1" fill="currentColor" stroke="none" />
  {:else if name === 'bell'}
    <path d="M6 17h12l-1.6-2.4V10a4.4 4.4 0 0 0-8.8 0v4.6L6 17z" />
    <path d="M10 20a2 2 0 0 0 4 0" />
  {:else if name === 'gear'}
    <!-- Settings: a cog, with the hub. -->
    <path d="M9.80 4.41 L10.40 1.93 L13.60 1.93 L14.20 4.41 L15.81 5.08 L18.00 3.75 L20.25 6.00 L18.92 8.19 L19.59 9.80 L22.07 10.40 L22.07 13.60 L19.59 14.20 L18.92 15.81 L20.25 18.00 L18.00 20.25 L15.81 18.92 L14.20 19.59 L13.60 22.07 L10.40 22.07 L9.80 19.59 L8.19 18.92 L6.00 20.25 L3.75 18.00 L5.08 15.81 L4.41 14.20 L1.93 13.60 L1.93 10.40 L4.41 9.80 L5.08 8.19 L3.75 6.00 L6.00 3.75 L8.19 5.08Z" stroke-width="1.8" />
    <circle cx="12" cy="12" r="3.2" />
  {/if}
</svg>
