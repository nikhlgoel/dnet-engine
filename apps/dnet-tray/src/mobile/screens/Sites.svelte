<script lang="ts">
  import { plain } from '../../lib/sanitize';
  import type { Phone } from '../phone.svelte';
  import { w } from '../words';
  import type { Rule, Way } from '../types';
  import Back from '../Back.svelte';

  let { app }: { app: Phone } = $props();

  let kind = $state<Rule['kind']>('domain_suffix');
  let value = $state('');
  let way = $state<Way>('bypass');

  async function add(event: SubmitEvent) {
    event.preventDefault();
    if (!value.trim()) return;
    await app.run('add_rule', { kind, value: value.trim(), action: way });
    if (!app.problem) value = '';
  }
</script>

<div class="page docked">
  <Back {app} />
  <h1>{w.sites.title}</h1>
  <p class="say">{w.sites.say}</p>
  <form class="stack" onsubmit={add}>
    <label class="field">
      {w.sites.kind}
      <select bind:value={kind}>
        <option value="domain_suffix">{w.sites.kinds.domain_suffix}</option>
        <option value="domain">{w.sites.kinds.domain}</option>
        <option value="ip_cidr">{w.sites.kinds.ip_cidr}</option>
      </select>
    </label>
    <label class="field">
      {w.sites.value}
      <input type="text" bind:value autocomplete="off" autocapitalize="off" spellcheck="false" maxlength="253" />
    </label>
    <label class="field">
      {w.sites.way}
      <select bind:value={way}>
        <option value="bypass">{w.sites.ways.bypass}</option>
        <option value="tunnel">{w.sites.ways.tunnel}</option>
        {#if app.state.second}<option value="second">{w.sites.ways.second}</option>{/if}
      </select>
    </label>
    {#if app.problem}<p class="problem" role="alert">{app.problem}</p>{/if}
    <button class="btn" type="submit">{w.sites.add}</button>
  </form>
  {#if app.state.rules.length === 0}
    <p class="quiet">{w.sites.none}</p>
  {:else}
    <ul class="rows">
      {#each app.state.rules as rule (rule.value)}
        <li class="item">
          <span class="text"><b>{plain(rule.value, 253)}</b><span>{w.sites.kinds[rule.kind]}, {w.sites.ways[rule.action].toLowerCase()}</span></span>
          <button class="linkish" aria-label="{w.sites.remove} {plain(rule.value, 253)}" onclick={() => void app.run('remove_rule', { value: rule.value })}>{w.sites.remove}</button>
        </li>
      {/each}
    </ul>
  {/if}
</div>
