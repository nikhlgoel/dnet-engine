<script lang="ts" module>
  let counter = 0;
</script>

<script lang="ts">
  /** The engraved tunnel mouth behind a window (T250, `lib/engraving.ts`). Decoration only. */
  import { HEIGHT, WIDTH, engraving } from '../lib/engraving';

  let {
    faint = false,
    view = `0 0 ${WIDTH} ${HEIGHT}`,
    fit = 'xMidYMid slice',
  }: {
    /** Behind a page of words, the lines step back. */
    faint?: boolean;
    view?: string;
    fit?: string;
  } = $props();

  const id = `engraving-${(counter += 1)}`;
  const layers = engraving();

  // The wall stops at the ring of stones: a box with the arch cut out of it.
  const hole = 'M-100 -300H1300V900H-100ZM144 740V400A456 456 0 0 1 1056 400V740Z';
</script>

<svg class="engraving" class:faint viewBox={view} preserveAspectRatio={fit} aria-hidden="true" focusable="false">
  <defs>
    <clipPath {id}><path d={hole} clip-rule="evenodd" /></clipPath>
  </defs>
  <path class="wall" d={layers.wall} clip-path="url(#{id})" />
  <path class="vault" d={layers.vault} />
  <path class="ring" d={layers.ring} />
  <path class="hatch" d={layers.hatch} />
  <path class="ground" d={layers.ground} />
</svg>

<style>
  .engraving {
    position: absolute;
    inset: 0;
    width: 100%;
    height: 100%;
    pointer-events: none;
    /* The middle is the far end of the tunnel, where the light is: the lines thin out towards it, and most below
     * it, where the words are. */
    mask-image: radial-gradient(46% 62% at 50% 66%, transparent 48%, var(--c-text) 100%);
    transition: opacity var(--dur-3) var(--ease);
  }

  path {
    fill: none;
    stroke: var(--c-engrave);
    stroke-width: 1px;
    stroke-linecap: round;
    vector-effect: non-scaling-stroke;
  }

  .wall,
  .vault,
  .hatch {
    stroke: var(--c-engrave-faint);
  }

  .ring {
    stroke-width: 1.3px;
  }

  .faint {
    opacity: 0.55;
  }

  @media (forced-colors: active) {
    .engraving {
      display: none;
    }
  }
</style>
