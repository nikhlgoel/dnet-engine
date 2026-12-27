<script lang="ts">
  import DisconnectNote from '../components/DisconnectNote.svelte';
  import { onMount } from 'svelte';
  import type { AppState } from '../lib/app.svelte';
  import Consent from '../components/Consent.svelte';
  import Icon from '../components/Icon.svelte';
  import { brutalWarning, disclosure, en, words } from '../lib/messages';
  import { tip } from '../lib/tip';
  import { NOTICE_LEVELS, type AdBlockingSetting, type GuardView, type NoticeLevel, type ProfileView } from '../lib/model';

  let { app }: { app: AppState } = $props();

  const t = en.views.settings;
  const dns = en.consent.dns;
  let block = $state(true);
  let ads = $state<AdBlockingSetting | null>(null);
  let adsError = $state<string | null>(null);
  let known = $state(false);
  let askOptOut = $state(false);
  let consequence = $state<string | null>(null);
  let error = $state<string | null>(null);
  let checking = $state(false);
  let result = $state<string | null>(null);

  let guard = $state<GuardView | null>(null);
  let guardNote = $state<string | null>(null);
  let guardError = $state<string | null>(null);
  let releasing = $state(false);

  const brutal = en.consent.brutal;
  let hy2 = $state<ProfileView | null>(null);
  let up = $state('');
  let down = $state('');
  let askBrutal = $state(false);
  let brutalError = $state<string | null>(null);

  let noticeLevel = $state<NoticeLevel | null>(null);
  let noticeError = $state<string | null>(null);

  const quit = en.consent.quit;
  /** Whether the tray program starts at sign-in; null until read, and then nothing is shown as set. */
  let autostart = $state<boolean | null>(null);
  let startError = $state<string | null>(null);
  let askQuit = $state(false);

  /** The switch stays where it was until the change has been made. */
  async function onAutostart(event: Event): Promise<void> {
    const box = event.currentTarget as HTMLInputElement;
    const wants = box.checked;
    box.checked = !wants;
    const outcome = await app.bridge.setAutostart(wants);
    startError = outcome.ok ? null : outcome.reason;
    if (outcome.ok) autostart = wants;
  }

  /** The switch stays where it was until the service has taken the change. */
  async function onAutomatic(event: Event): Promise<void> {
    const box = event.currentTarget as HTMLInputElement;
    const wants = box.checked;
    box.checked = !wants;
    await app.setAutomaticUpdates(wants);
  }

  async function quitAll(): Promise<void> {
    askQuit = false;
    const outcome = await app.bridge.quitCompletely();
    startError = outcome.ok ? null : outcome.reason;
  }

  async function chooseNotice(level: NoticeLevel): Promise<void> {
    const before = noticeLevel;
    noticeLevel = level;
    const outcome = await app.bridge.setNoticeLevel(level);
    if (!outcome.ok) {
      noticeLevel = before;
      noticeError = outcome.reason;
    } else {
      noticeError = null;
    }
  }

  const connected = $derived(app.tunnelUp);
  const locked = $derived(connected || !known);

  onMount(async () => {
    void app.bridge.getAutostart().then(
      (on) => (autostart = on),
      (e: unknown) => (startError = app.reason(e)),
    );
    try {
      const rules = await app.bridge.rules();
      block = rules.encryptedDns.block;
      ads = rules.adBlocking;
      known = true;
    } catch (e) {
      // Not knowing the setting is not the same as it being on: say so, and do not offer to change it.
      error = app.reason(e);
    }
    try {
      noticeLevel = await app.bridge.noticeLevel();
    } catch (e) {
      // Not knowing is not the same as it being on: the choice is not shown, and not offered.
      noticeError = app.reason(e);
    }
    try {
      guard = await app.bridge.guard();
    } catch (e) {
      // Not knowing is not the same as it being off: nothing about the kill switch is shown or offered.
      guardError = app.reason(e);
    }
    try {
      hy2 = (await app.bridge.profiles()).find((p) => p.kind === 'Hysteria2') ?? null;
    } catch (e) {
      brutalError = app.reason(e);
    }
  });

  /** A whole number of Mbit/s the service accepts, or null. */
  function speed(text: string): number | null {
    const n = Number(text.trim());
    return /^\d+$/.test(text.trim()) && n >= 1 && n <= 1_000_000 ? n : null;
  }

  /** The switch stays where it was until the service has taken the change. */
  async function onAds(event: Event): Promise<void> {
    const box = event.currentTarget as HTMLInputElement;
    const wants = box.checked;
    box.checked = !wants;
    const outcome = await app.bridge.setAdBlocking(wants);
    adsError = outcome.ok ? null : outcome.reason;
    if (!outcome.ok) return;
    try {
      ads = (await app.bridge.rules()).adBlocking;
    } catch (e) {
      adsError = app.reason(e);
    }
  }

  /** How many names are blocked and since when, or that there is no list yet. */
  const adsDetail = $derived(
    !ads?.block
      ? null
      : ads.names > 0 && ads.updatedUnix !== null
        ? t.adBlockNames
            .replace('{names}', ads.names.toLocaleString('en'))
            .replace('{when}', new Date(ads.updatedUnix * 1000).toLocaleDateString('en', { day: 'numeric', month: 'short' }))
        : t.adBlockWaiting,
  );

  /** Turning the mode on asks first, with the service's warning; turning it off needs no consent (§13). */
  async function onBrutalChange(event: Event): Promise<void> {
    const box = event.currentTarget as HTMLInputElement;
    const wants = box.checked;
    // Stay where it was until the change is made.
    box.checked = !wants;
    if (!hy2) return;
    if (wants) {
      if (speed(up) === null || speed(down) === null) {
        brutalError = t.speedsNeeded;
        return;
      }
      brutalError = null;
      askBrutal = true;
      return;
    }
    await setBrutal(null);
  }

  async function setBrutal(bandwidth: { up: number; down: number } | null): Promise<void> {
    if (!hy2) return;
    const outcome = await app.bridge.setBrutal(hy2.id, bandwidth);
    brutalError = outcome.ok ? null : outcome.reason;
    if (outcome.ok) hy2 = { ...hy2, brutal: bandwidth !== null };
  }

  async function acceptBrutal(): Promise<void> {
    askBrutal = false;
    const u = speed(up);
    const d = speed(down);
    if (u === null || d === null) return;
    await setBrutal({ up: u, down: d });
  }

  /** Turning the block off asks first and states the consequence; turning it on needs no consent (§13). */
  async function onchange(event: Event): Promise<void> {
    const box = event.currentTarget as HTMLInputElement;
    const wants = box.checked;
    // Keep the switch where it was until the change is made (turning off asks first).
    box.checked = !wants;
    if (!wants) {
      askOptOut = true;
      return;
    }
    const outcome = await app.bridge.setEncryptedDns(true);
    error = outcome.ok ? null : outcome.reason;
    if (outcome.ok) {
      block = true;
      consequence = null;
    }
  }

  async function optOut(): Promise<void> {
    askOptOut = false;
    const outcome = await app.bridge.setEncryptedDns(false);
    error = outcome.ok ? null : outcome.reason;
    if (outcome.ok) {
      block = false;
      // The service's own words, shown after the fact as well as before it.
      consequence = outcome.consequence ?? disclosure.consequenceOfOptingOut;
    }
  }

  /** The switch stays where it was until the service has answered, and then shows what the service says it is. */
  async function onKillSwitch(event: Event): Promise<void> {
    const box = event.currentTarget as HTMLInputElement;
    const wants = box.checked;
    box.checked = !wants;
    const outcome = await app.bridge.setKillSwitch(wants);
    guardError = outcome.ok ? null : outcome.reason;
    if (!outcome.ok) return;
    guardNote = outcome.effect ?? null;
    await refreshGuard();
  }

  async function releaseGuard(): Promise<void> {
    releasing = true;
    const outcome = await app.bridge.releaseGuard();
    releasing = false;
    guardError = outcome.ok ? null : outcome.reason;
    if (!outcome.ok) return;
    guardNote = outcome.effect ?? null;
    await refreshGuard();
  }

  async function refreshGuard(): Promise<void> {
    try {
      guard = await app.bridge.guard();
    } catch (e) {
      guardError = app.reason(e);
    }
  }

  async function checkNow(): Promise<void> {
    checking = true;
    result = null;
    const outcome = await app.bridge.checkUpdates();
    checking = false;
    result = outcome.ok ? (outcome.route === 'physical' ? 'physical' : 'tunnel') : outcome.reason;
  }
</script>

<section class="view" aria-labelledby="settings-title">
  <div class="head-row">
    <h1 id="settings-title">{t.title}</h1>
    <!-- About is a page, not a setting: an icon beside the title, named for a screen reader and by its tooltip. -->
    <button type="button" class="icon-btn" aria-label={t.about} use:tip={t.about} onclick={() => app.go('about')}>
      <Icon name="info" size={20} />
    </button>
  </div>

  <!-- Said once, at the top, instead of inside every group that cannot be changed while connected. -->
  {#if connected}
    <DisconnectNote {app} />
  {/if}

  {#if guard?.supported}
    <h2 class="cat">{t.catGuard}</h2>
    <div class="panel">
      <div class="row">
        <div class="text">
          <label class="title" for="kill-switch">{t.killSwitch}</label>
          <p class="desc" id="kill-help">{guard.killSwitch ? t.killSwitchOnHelp : t.killSwitchOffHelp}</p>
        </div>
        <input id="kill-switch" type="checkbox" role="switch" aria-describedby="kill-help" checked={guard.killSwitch} onchange={onKillSwitch} />
      </div>
      <!-- The way out is offered whenever a guard is in or cannot be ruled out: not knowing is no reason to hide it. -->
      {#if guard.guardIn !== false}
        <div class="row">
          <div class="text"><p class="desc">{guard.guardIn === true ? t.guardIn : t.guardUnknown}</p></div>
          <button type="button" class="btn control" disabled={releasing} onclick={releaseGuard}>{t.releaseGuard}</button>
        </div>
      {/if}
      {#if guardNote}
        <p class="desc result" role="status">{guardNote}</p>
      {/if}
      {#if guardError}
        <p class="notice" role="alert">{guardError}</p>
      {/if}
    </div>
  {/if}

  {#if ads}
    <h2 class="cat">{t.catAds}</h2>
    <div class="panel">
      <div class="row">
        <div class="text">
          <label class="title" for="ad-block">{t.adBlock}</label>
          <p class="desc" id="ad-help">{ads.block ? t.adBlockOnHelp : t.adBlockOffHelp}</p>
        </div>
        <input id="ad-block" type="checkbox" role="switch" aria-describedby="ad-help" checked={ads.block} onchange={onAds} />
      </div>
      {#if adsDetail}
        <p class="desc result">{adsDetail}</p>
      {/if}
      {#if adsError}
        <p class="notice" role="alert">{adsError}</p>
      {/if}
    </div>
  {/if}

  <h2 class="cat">{t.catPrivacy}</h2>
  <div class="panel">
    <div class="row">
      <div class="text">
        <label class="title" for="dns-block">{dns.on}</label>
        <p class="desc" id="dns-help">{block ? dns.onHelp : dns.offHelp}</p>
      </div>
      <input id="dns-block" type="checkbox" role="switch" aria-describedby="dns-help" checked={block} disabled={locked} {onchange} />
    </div>
    {#if consequence}
      <p class="notice">{consequence}</p>
    {/if}
    {#if error}
      <p class="notice" role="alert">{error}</p>
    {/if}
  </div>

  {#if hy2 || brutalError}
    <h2 class="cat">{t.catSpeed}</h2>
    <div class="panel">
      {#if hy2}
        <div class="row">
          <div class="text">
            <label class="title" for="speed-mode">{t.speedMode}</label>
            <p class="desc" id="speed-help">{hy2.brutal ? t.speedModeOnHelp : t.speedModeHelp}</p>
          </div>
          <input
            id="speed-mode"
            type="checkbox"
            role="switch"
            aria-describedby="speed-help"
            checked={hy2.brutal}
            disabled={connected}
            onchange={onBrutalChange}
          />
        </div>
        {#if !hy2.brutal}
          <div class="row">
            <label class="title" for="speed-up">{t.up}</label>
            <input id="speed-up" class="input short" type="text" inputmode="numeric" autocomplete="off" bind:value={up} disabled={connected} />
          </div>
          <div class="row">
            <label class="title" for="speed-down">{t.down}</label>
            <input id="speed-down" class="input short" type="text" inputmode="numeric" autocomplete="off" bind:value={down} disabled={connected} />
          </div>
        {/if}
      {/if}
      {#if brutalError}
        <p class="notice" role="alert">{brutalError}</p>
      {/if}
    </div>
  {/if}

  <h2 class="cat">{t.catNotices}</h2>
  <div class="panel">
    <div class="row">
      <div class="text">
        <label class="title" for="pop-up">{t.popUp}</label>
        <p class="desc" id="pop-up-help">{t.popUpHelp}</p>
      </div>
      {#if noticeLevel !== null}
        <select id="pop-up" class="control" aria-describedby="pop-up-help" value={noticeLevel} onchange={(e) => void chooseNotice(e.currentTarget.value as NoticeLevel)}>
          {#each NOTICE_LEVELS as level (level)}
            <option value={level}>{t.popUpOptions[level]}</option>
          {/each}
        </select>
      {/if}
    </div>
    {#if noticeError}
      <p class="notice" role="alert">{noticeError || t.popUpCould}</p>
    {/if}
  </div>

  <h2 class="cat">{t.catStart}</h2>
  <div class="panel">
    {#if autostart !== null}
      <div class="row">
        <div class="text">
          <label class="title" for="autostart">{t.autostart}</label>
          <p class="desc" id="autostart-help">{t.autostartHelp}</p>
        </div>
        <input id="autostart" type="checkbox" role="switch" aria-describedby="autostart-help" checked={autostart} onchange={onAutostart} />
      </div>
    {/if}
    <div class="row">
      <div class="text"><p class="desc">{t.quitHelp}</p></div>
      <button type="button" class="btn control" onclick={() => (askQuit = true)}>{words.quitAll}</button>
    </div>
    {#if startError}
      <p class="notice" role="alert">{startError}</p>
    {/if}
  </div>

  <!-- T250 (ADR-0014): shown only when the service says where updates stand; About carries its words when not. -->
  {#if app.update}
    <h2 class="cat">{t.catUpdates}</h2>
    <div class="panel">
      <div class="row">
        <div class="text">
          <label class="title" for="automatic">{t.automatic}</label>
          <p class="desc" id="automatic-help">{t.automaticHelp}</p>
        </div>
        <input id="automatic" type="checkbox" role="switch" aria-describedby="automatic-help" checked={app.update.automatic} onchange={onAutomatic} />
      </div>
      {#if app.updateError}
        <p class="notice" role="alert">{app.updateError}</p>
      {/if}
    </div>
  {/if}

  {#if app.bridge.capabilities.updates}
    <h2 class="cat">{t.updates}</h2>
    <div class="panel">
      <div class="row">
        <div class="text"><p class="desc">{t.updatesHelp}</p></div>
        <button type="button" class="btn control" disabled={checking} onclick={checkNow}>{checking ? t.checking : t.checkNow}</button>
      </div>
      {#if result === 'tunnel' || result === 'physical'}
        <p class="desc result" role="status">
          {result === 'physical' ? t.checkedPhysical : t.checkedTunnel}
        </p>
      {:else if result}
        <p class="notice" role="alert">{result}</p>
      {/if}
    </div>
  {/if}

  <h2 class="cat">{t.catLook}</h2>
  <div class="panel">
    <div class="row" role="radiogroup" aria-labelledby="theme-title">
      <div class="text"><span class="title" id="theme-title">{t.theme}</span></div>
      <div class="segmented control">
        <label><input type="radio" name="theme" checked={app.theme === 'system'} onchange={() => app.setTheme('system')} /> {t.themeSystem}</label>
        <label><input type="radio" name="theme" checked={app.theme === 'dark'} onchange={() => app.setTheme('dark')} /> {t.themeDark}</label>
        <label><input type="radio" name="theme" checked={app.theme === 'light'} onchange={() => app.setTheme('light')} /> {t.themeLight}</label>
      </div>
    </div>
    <div class="row">
      <div class="text">
        <label class="title" for="motion">{t.motion}</label>
        <p class="desc" id="motion-help">{t.motionHelp}</p>
      </div>
      <input
        id="motion"
        class="toggle"
        type="checkbox"
        aria-describedby="motion-help"
        checked={app.reduceMotion}
        onchange={(e) => app.setReduceMotion(e.currentTarget.checked)}
      />
    </div>
    <div class="row">
      <div class="text">
        <label class="title" for="intro">{t.intro}</label>
        <p class="desc" id="intro-help">{t.introHelp}</p>
      </div>
      <input id="intro" type="checkbox" role="switch" aria-describedby="intro-help" checked={app.intro} onchange={(e) => app.setIntro(e.currentTarget.checked)} />
    </div>
    <div class="row">
      <div class="text">
        <label class="title" for="solid">{t.solid}</label>
        <p class="desc" id="solid-help">{t.solidHelp}</p>
      </div>
      <input id="solid" type="checkbox" role="switch" aria-describedby="solid-help" checked={app.solid} onchange={(e) => app.setSolid(e.currentTarget.checked)} />
    </div>
  </div>

</section>

<Consent
  open={askQuit}
  title={quit.title}
  paragraphs={[quit.body]}
  consequence={quit.consequence}
  decline={quit.decline}
  accept={quit.accept}
  ondecline={() => (askQuit = false)}
  onaccept={quitAll}
/>

<Consent
  open={askOptOut}
  title={dns.title}
  paragraphs={[disclosure.what, disclosure.why]}
  consequence={disclosure.consequenceOfOptingOut}
  decline={dns.decline}
  accept={dns.accept}
  ondecline={() => (askOptOut = false)}
  onaccept={optOut}
/>

<Consent
  open={askBrutal}
  title={brutalWarning.title}
  paragraphs={[brutalWarning.body, brutalWarning.note]}
  consequence={brutalWarning.consequence}
  decline={brutal.decline}
  accept={brutal.accept}
  ondecline={() => (askBrutal = false)}
  onaccept={acceptBrutal}
/>

<style>
  .head-row {
    align-items: center;
  }

  .icon-btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 40px;
    height: 40px;
    padding: 0;
    border: 1px solid var(--c-line);
    border-radius: 50%;
    background: transparent;
    color: var(--c-text-2);
    cursor: pointer;
    transition:
      background var(--dur-1) var(--ease),
      color var(--dur-1) var(--ease);
  }

  .icon-btn:hover {
    background: var(--c-card);
    color: var(--c-text);
  }

  .icon-btn:focus-visible {
    outline: 2px solid var(--c-focus);
    outline-offset: 2px;
  }

  .result {
    padding: var(--s-3) var(--s-4);
  }
</style>
