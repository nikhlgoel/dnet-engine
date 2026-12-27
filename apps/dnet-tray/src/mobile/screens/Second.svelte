<script lang="ts">
  import type { Phone } from '../phone.svelte';
  import { fill, w } from '../words';
  import Back from '../Back.svelte';

  let { app }: { app: Phone } = $props();
  const second = $derived(app.state.second);

  async function paste() {
    const text = await app.run<string>('paste');
    if (text) await app.run('second_import', { text });
  }
</script>

<div class="page docked">
  <Back {app} />
  <h1>{w.second.title}</h1>
  <p class="say">{w.second.say}</p>
  {#if app.problem}<p class="problem" role="alert">{app.problem}</p>{/if}
  {#if second}
    <section class="plate">
      <h2 class="selectable">{fill(w.second.using, { host: second.host })}</h2>
      {#if second.ignored.length}<p class="quiet">{fill(w.second.ignored, { lines: second.ignored.join(', ') })}</p>{/if}
      <button class="btn small" onclick={() => (app.dialog = 'removeSecond')}>{w.second.remove}</button>
    </section>
  {:else}
    <button class="btn primary" onclick={() => void app.run('open_file', { for: 'second' })}>{w.second.file}</button>
    <button class="btn" onclick={paste}>{w.second.paste}</button>
  {/if}
</div>
