<script lang="ts">
  /** The settings pages that are mostly words and a button to one of Android's own pages. */
  import { plain } from '../../lib/sanitize';
  import { when, type Phone } from '../phone.svelte';
  import { fill, w } from '../words';
  import Back from '../Back.svelte';
  import Toggle from '../Toggle.svelte';

  let { app }: { app: Phone } = $props();

  const s = $derived(app.state.settings);
  const c = $derived(app.state.connection);
  const p = $derived(app.state.permissions);
  const u = $derived(app.state.update);
  let updating = $state(false);
  let copied = $state(false);
  let saved = $state('');
  let site = $state('');
  const pages = $derived(app.state.pages);

  const known = (value: boolean | null) => (value === null ? w.drop.unknown : value ? w.drop.on : w.drop.off);
  const open = (which: string) => void app.run('open', { which });

  async function lists() {
    updating = true;
    await app.run('lists_update');
    updating = false;
  }

  async function certificate() {
    const file = await app.run<string>('save_certificate');
    saved = file ?? '';
  }

  async function leave(event: SubmitEvent) {
    event.preventDefault();
    if (!site.trim()) return;
    await app.run('add_unfiltered', { value: site.trim() });
    if (!app.problem) site = '';
  }

  async function report(copy: boolean) {
    const text = await app.run<string>('report');
    if (!text) return;
    await app.run(copy ? 'copy' : 'share', { text });
    copied = copy;
  }
</script>

<div class="page docked">
  <Back {app} />
  {#if app.page === 'drop'}
    <h1>{w.drop.title}</h1>
    <p class="say">{w.drop.say}</p>
    <ul class="rows">
      <li class="item"><span class="text"><b>{w.drop.always}</b><span>{w.drop.alwaysSay}</span></span><span class="value">{known(c.alwaysOn)}</span></li>
      <li class="item"><span class="text"><b>{w.drop.lockdown}</b><span>{w.drop.lockdownSay}</span></span><span class="value">{known(c.lockdown)}</span></li>
    </ul>
    <button class="btn primary" onclick={() => open('vpn')}>{w.drop.open}</button>
    <p class="quiet">{w.drop.how}</p>
  {:else if app.page === 'ads'}
    <h1>{w.ads.title}</h1>
    {#if c.privateDns}
      <p class="warning">{fill(w.ads.privateDns, { name: c.privateDns })}</p>
      <button class="btn" onclick={() => open('network')}>{w.ads.network}</button>
    {/if}
    <fieldset class="levels">
      <legend>{w.ads.level}</legend>
      <div class="rows">
        {#each ['off', 'basic', 'strong', 'max'] as const as level (level)}
          <label class="item">
            <input type="radio" name="protection" value={level} checked={s.protection === level} onchange={() => app.set('protection', level)} />
            <span class="text"><b>{w.ads.levels[level]}</b><span>{w.ads.levelSay[level]}</span></span>
          </label>
        {/each}
      </div>
    </fieldset>
    <div class="rows">
      <Toggle
        title={w.ads.dns}
        help={s.encryptedDnsBlock ? w.ads.dnsOn : w.ads.dnsOff}
        checked={s.encryptedDnsBlock}
        onchange={(on) => (on ? app.set('encryptedDnsBlock', true) : (app.dialog = 'dns'))}
      />
    </div>
    {#if s.protection !== 'off'}
      <p class="quiet" role="status">
        {updating ? w.ads.updating : app.state.lists ? fill(w.ads.lists, { names: app.state.lists.names.toLocaleString(), when: when(app.state.lists.at) }) : w.ads.noLists}
      </p>
      {#if app.problem}<p class="problem" role="alert">{app.problem}</p>{/if}
      <button class="btn" disabled={updating} onclick={lists}>{w.ads.update}</button>
      <p class="quiet">{w.ads.limits}</p>
    {/if}

    <h2>{w.pages.title}</h2>
    <div class="rows">
      <Toggle title={w.pages.turn} help={w.pages.turnSay} checked={s.pageFilter} onchange={(on) => app.set('pageFilter', on)} />
    </div>
    {#if s.pageFilter}
      {#if !pages.installed}
        <p class="warning">{w.pages.why}</p>
        <ol class="steps">
          {#each w.pages.steps as step (step)}<li>{step}</li>{/each}
        </ol>
        <button class="btn primary" onclick={certificate}>{w.pages.save}</button>
        {#if saved}<p class="quiet" role="status">{fill(w.pages.saved, { file: plain(saved, 80) })}</p>{/if}
        <button class="btn" onclick={() => open('security')}>{w.pages.openSecurity}</button>
      {:else}
        <p class="say" role="status">
          {pages.browsers.length ? fill(w.pages.working, { browsers: pages.browsers.map((b) => plain(b, 40)).join(', ') }) : w.pages.noBrowser}
        </p>
        <form class="stack" onsubmit={leave}>
          <label class="field">
            {w.pages.except}
            <input type="text" bind:value={site} autocomplete="off" autocapitalize="off" spellcheck="false" maxlength="253" />
          </label>
          <button class="btn" type="submit">{w.pages.add}</button>
        </form>
        {#if pages.unfiltered.length}
          <ul class="rows">
            {#each pages.unfiltered as name (name)}
              <li class="item">
                <span class="text"><b>{plain(name, 253)}</b></span>
                <button class="linkish" aria-label={fill(w.pages.remove, { site: plain(name, 253) })} onclick={() => void app.run('remove_unfiltered', { value: name })}>{w.sites.remove}</button>
              </li>
            {/each}
          </ul>
        {/if}
      {/if}
      <p class="quiet">{w.pages.limits}</p>
      <p class="quiet">{w.pages.removal}</p>
    {/if}
  {:else if app.page === 'network'}
    <h1>{w.network.title}</h1>
    {#each w.network.lines as line (line)}<p class="say">{line}</p>{/each}
  {:else if app.page === 'battery'}
    <h1>{w.battery.title}</h1>
    <p class={p.battery ? 'say' : 'warning'}>{p.battery ? w.battery.free : w.battery.limited}</p>
    <button class="btn" onclick={() => open('battery')}>{w.battery.open}</button>
    <p class="quiet">{w.battery.how}</p>
  {:else if app.page === 'notifications'}
    <h1>{w.notifications.title}</h1>
    <p class={p.notifications ? 'say' : 'warning'}>{p.notifications ? w.notifications.allowed : w.notifications.blocked}</p>
    {#if !p.notifications}<button class="btn primary" onclick={() => void app.run('notifications')}>{w.notifications.allow}</button>{/if}
    <div class="rows"><Toggle title={w.notifications.lost} checked={s.alertLost} onchange={(on) => app.set('alertLost', on)} /></div>
    <button class="btn" onclick={() => open('notifications')}>{w.notifications.open}</button>
    <button class="btn" onclick={() => open('app')}>{w.notifications.app}</button>
  {:else if app.page === 'motion'}
    <h1>{w.motion.title}</h1>
    <div class="rows">
      <Toggle title={w.motion.reduce} help={w.motion.reduceSay} checked={s.reduceMotion} onchange={(on) => app.set('reduceMotion', on)} />
      <Toggle title={w.motion.solid} help={w.motion.soliSay} checked={s.solid} onchange={(on) => app.set('solid', on)} />
    </div>
  {:else if app.page === 'updates'}
    <h1>{w.updates.title}</h1>
    <p class="say">{fill(w.updates.version, { version: app.state.version })}</p>
    <p role="status">
      {#if u?.phase === 'checking'}{w.updates.checking}
      {:else if u?.phase === 'current'}{w.updates.current}
      {:else if u?.phase === 'downloading'}{fill(w.updates.downloading, { version: u.version ?? '', percent: u.percent })}
      {:else if u?.phase === 'ready'}{fill(w.updates.ready, { version: u.version ?? '' })}
      {/if}
    </p>
    {#if u?.phase === 'downloading'}<progress max="100" value={u.percent}></progress>{/if}
    {#if u?.phase === 'failed'}<p class="problem" role="alert">{u.reason}</p>{/if}
    {#if u?.phase === 'ready'}
      <button class="btn primary" onclick={() => void app.run('update_install')}>{w.updates.install}</button>
      {#if !p.install}<p class="quiet">{w.updates.permission}</p>{/if}
    {:else}
      <button class="btn primary" disabled={u?.phase === 'checking' || u?.phase === 'downloading'} onclick={() => void app.run('update_check')}>{w.updates.check}</button>
    {/if}
    <div class="rows"><Toggle title={w.updates.auto} help={w.updates.autoSay} checked={s.autoUpdate} onchange={(on) => app.set('autoUpdate', on)} /></div>
    <button class="linkish" onclick={() => open('releases')}>{w.updates.releases}</button>
  {:else if app.page === 'help'}
    <h1>{w.help.title}</h1>
    {#each w.help.steps as step (step)}<p class="say">{step}</p>{/each}
    <button class="btn" onclick={() => void report(false)}>{w.help.report}</button>
    <button class="btn" onclick={() => void report(true)}>{w.help.copy}</button>
    {#if copied}<p class="quiet" role="status">{w.people.copied}</p>{/if}
    <p class="quiet">{w.help.reportSay}</p>
    <button class="linkish" onclick={() => open('source')}>{w.help.guide}</button>
  {:else if app.page === 'about'}
    <h1>{w.about.title}</h1>
    <p class="say">DNet. {fill(w.about.version, { version: app.state.version })}</p>
    <p>{w.about.licence}</p>
    <p class="quiet">{w.about.third}</p>
    <button class="btn" onclick={() => open('source')}>{w.about.source}</button>
  {/if}
</div>
