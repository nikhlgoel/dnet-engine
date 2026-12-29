<script lang="ts">
  import type { Phone } from './phone.svelte';
  import { w } from './words';

  let { app }: { app: Phone } = $props();
</script>

<div>
  <button class="linkish" onclick={() => app.back()}><span aria-hidden="true">‹</span> {w.back}</button>
</div>
