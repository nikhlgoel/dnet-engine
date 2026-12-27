<script lang="ts">
  /**
   * T249 (ADR-0015) — the setup window: install, update and remove. One screen at a time, one primary button on
   * each. What it shows is decided in `model.ts`; what happens is done by the program behind `SetupBridge`.
   */
  import { onMount, tick } from 'svelte';
  import Mark from '../components/Mark.svelte';
  import Wordmark from '../components/Wordmark.svelte';
  import Figure from './Figure.svelte';
  import Engraving from '../components/Engraving.svelte';
  import type { InstallOptions, SetupBridge } from './bridge';
  import { jobName, words as t } from './messages';
  import { figureFor, stagesFor, type Job, type SetupState, type Stage, type View } from './model';
  import { tip } from '../lib/tip';

  let { bridge, licence }: { bridge: SetupBridge; licence: string } = $props();

  let info = $state<SetupState | null>(null);
  let loaded = $state(false);
  let view = $state<View>({ at: 'choose', screen: 'nothing' });
  let options = $state<InstallOptions>({ autostart: true, desktopShortcut: true, openWhenDone: true });
  let deleteData = $state(false);
  let reading = $state(false);
  let logFailed = $state(false);

  const busy = $derived(view.at === 'working');
  const figure = $derived(figureFor(view));
  /** Only a newer version is an update. The same version put on again is an install, and its words say so. */
  const over = $derived(info?.screen === 'update');

  onMount(() => {
    let stop: (() => void) | null = null;
    let gone = false;
    void (async () => {
      const off = await bridge.onStage(staged);
      if (gone) off();
      else stop = off;
      info = await bridge.state();
      if (info) view = { at: 'choose', screen: info.screen };
      loaded = true;
      await tick();
      void bridge.ready();
      focusFirst();
    })();
    return () => {
      gone = true;
      stop?.();
    };
  });

  function staged(stage: Stage): void {
    if (view.at === 'working') view = { ...view, stage };
  }

  /** The keyboard goes to the safe choice of the screen: `[data-first]` marks it. */
  function focusFirst(): void {
    document.querySelector<HTMLElement>('[data-first]')?.focus();
  }

  async function show(next: View): Promise<void> {
    view = next;
    await tick();
    focusFirst();
  }

  async function run(job: Job): Promise<void> {
    // Set before anything is awaited, so a second press finds the job already running.
    if (view.at === 'working') return;
    logFailed = false;
    const first = stagesFor(job)[0] as Stage;
    view = { at: 'working', job, stage: first };
    const asked = $state.snapshot(options);
    const outcome = job === 'install' ? bridge.install(asked) : bridge.remove(deleteData);
    await tick();
    focusFirst();
    const result = await outcome;
    if (result.ok) await show({ at: 'done', job, opened: result.opened, notes: result.notes });
    else await show({ at: 'failed', job, code: result.code, exit: result.exit, detail: result.detail, hasLog: result.hasLog });
  }

  async function openApp(): Promise<void> {
    if (await bridge.openApp()) await bridge.close();
    else if (view.at === 'done') view = { ...view, notes: [...view.notes, 'not-opened'] };
  }

  async function openLog(): Promise<void> {
    logFailed = !(await bridge.openLog());
  }

  async function read(on: boolean): Promise<void> {
    reading = on;
    await tick();
    focusFirst();
  }

  function press(event: MouseEvent): void {
    if (event.button === 0) void bridge.startDrag();
  }

  function keys(event: KeyboardEvent): void {
    if (event.key === 'Escape' && reading) void read(false);
  }
</script>

<svelte:window onkeydown={keys} />

<div class="setup" data-lamp={figure.lamp} data-at={view.at}>
  <section class="bar" aria-label={t.window.label}>
    <!-- svelte-ignore a11y_no_static_element_interactions -->
    <div class="drag" onmousedown={press}>
      <Mark lamp={figure.lamp === 'fail' ? 'fail' : 'off'} size={16} />
      <span>{t.window.title}</span>
    </div>
    <div class="controls">
      <button type="button" class="ctl" aria-label={t.window.minimize} onclick={() => void bridge.minimize()}>
        <svg width="10" height="10" viewBox="0 0 10 10" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="1.2">
          <path d="M1 5.5h8" />
        </svg>
      </button>
      <button
        type="button"
        class="ctl close"
        aria-label={t.window.close}
        use:tip={busy ? t.window.closeBusy : undefined}
        disabled={busy}
        onclick={() => void bridge.close()}
      >
        <svg width="10" height="10" viewBox="0 0 10 10" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="1.2">
          <path d="M1.5 1.5l7 7M8.5 1.5l-7 7" />
        </svg>
      </button>
    </div>
  </section>

  {#if reading}
    <main class="licence">
      <h1>{t.licence.title}</h1>
      <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
      <pre tabindex="0" aria-label={t.welcome.licence}>{licence}</pre>
      <div class="actions">
        <button type="button" class="btn primary main" data-first onclick={() => void read(false)}>{t.licence.back}</button>
      </div>
    </main>
  {:else if loaded}
    <main class="stage">
      <div class="art">
        <!-- The arch of the tunnel, round the figure. -->
        <Engraving view="188 -211 824 1383" />
        <Figure shape={figure.shape} lamp={figure.lamp} />
        <div class="name" role="img" aria-label={t.figure}><Wordmark /></div>
        {#if info}
          <p class="version num">{t.version(info.screen === 'newer' || info.screen === 'remove' ? (info.installed ?? info.version) : info.version)}</p>
        {/if}
      </div>

      <div class="content">
        {#if !info}
          <div class="text">
            <h1>{t.broken.title}</h1>
            <p class="lede">{t.broken.lede}</p>
          </div>
          <div class="actions">
            <button type="button" class="btn primary main" data-first onclick={() => void bridge.close()}>{t.done.close}</button>
          </div>
        {:else if view.at === 'choose' && view.screen === 'welcome'}
          <div class="text">
            <h1>{t.welcome.title}</h1>
            <p class="lede">{t.welcome.lede}</p>
            <p class="more">{t.welcome.adds}</p>
            <div class="choices">
              <label><input type="checkbox" bind:checked={options.autostart} />{t.welcome.autostart}</label>
              <label><input type="checkbox" bind:checked={options.desktopShortcut} />{t.welcome.shortcut}</label>
              <label><input type="checkbox" bind:checked={options.openWhenDone} />{t.welcome.open}</label>
            </div>
          </div>
          <div class="actions">
            <button type="button" class="btn primary main" data-first onclick={() => void run('install')}>{t.welcome.action}</button>
            <button type="button" class="btn quiet" onclick={() => void read(true)}>{t.welcome.licence}</button>
          </div>
        {:else if view.at === 'choose' && (view.screen === 'update' || view.screen === 'reinstall')}
          {@const words = view.screen === 'update' ? t.update : t.reinstall}
          <div class="text">
            <h1>{words.title}</h1>
            <p class="lede">
              {view.screen === 'update' ? t.update.lede(info.installed ?? '', info.version) : t.reinstall.lede(info.version)}
            </p>
            <p class="more">{words.keeps}</p>
            <div class="choices">
              <label><input type="checkbox" bind:checked={options.openWhenDone} />{t.welcome.open}</label>
            </div>
          </div>
          <div class="actions">
            <button type="button" class="btn primary main" data-first onclick={() => void run('install')}>{words.action}</button>
            <button type="button" class="btn quiet" onclick={() => void read(true)}>{t.welcome.licence}</button>
          </div>
        {:else if view.at === 'choose' && view.screen === 'remove'}
          <div class="text">
            <h1>{t.remove.title}</h1>
            <p class="lede">{t.remove.lede}</p>
            <div class="choices">
              <label><input type="checkbox" bind:checked={deleteData} />{t.remove.delete}</label>
            </div>
            <p class="more" class:warning={deleteData} aria-live="polite">{deleteData ? t.remove.warning : t.remove.kept}</p>
          </div>
          <div class="actions">
            <button type="button" class="btn primary main" onclick={() => void run('remove')}>
              {deleteData ? t.remove.actionDelete : t.remove.action}
            </button>
            <button type="button" class="btn quiet" data-first onclick={() => void bridge.close()}>{t.remove.cancel}</button>
          </div>
        {:else if view.at === 'choose'}
          {@const newer = view.screen === 'newer'}
          <div class="text">
            <h1>{newer ? t.newer.title : t.nothing.title}</h1>
            <p class="lede">{newer ? t.newer.lede(info.installed ?? '', info.version) : t.nothing.lede}</p>
            {#if newer}<p class="more">{t.newer.how}</p>{/if}
          </div>
          <div class="actions">
            <button type="button" class="btn primary main" data-first onclick={() => void bridge.close()}>{t.done.close}</button>
          </div>
        {:else if view.at === 'working'}
          {@const name = jobName(view.job, over)}
          {@const current = stagesFor(view.job).indexOf(view.stage)}
          <div class="text">
            <h1 tabindex="-1" data-first>{t.working[name]}</h1>
            <p class="lede">{t.working.stay}</p>
            <ol class="stages" aria-label={t.working.steps} aria-live="polite">
              {#each stagesFor(view.job) as stage, i (stage)}
                {@const mark = i < current ? 'done' : i === current ? 'now' : 'waiting'}
                <li data-state={mark}>
                  <span class="tick" aria-hidden="true"></span>
                  <span>{t.stages[name][stage]}</span>
                  <span class="sr-only">{t.working[mark]}</span>
                </li>
              {/each}
            </ol>
          </div>
        {:else if view.at === 'done'}
          {@const removed = view.job === 'remove'}
          {@const offerOpen = !removed && !view.opened && !view.notes.includes('not-opened')}
          <div class="text">
            <h1>{removed ? t.done.removed : over ? t.done.updated : t.done.installed}</h1>
            <p class="lede">
              {#if removed}
                {deleteData ? t.done.deleted : t.done.kept}
              {:else}
                {view.opened ? t.done.opening : t.done.findIt}
              {/if}
            </p>
            {#each view.notes as note (note)}
              <p class="more">{t.notes[note]}</p>
            {/each}
          </div>
          <div class="actions">
            {#if offerOpen}
              <button type="button" class="btn primary main" data-first onclick={() => void openApp()}>{t.done.open}</button>
              <button type="button" class="btn quiet" onclick={() => void bridge.close()}>{t.done.close}</button>
            {:else}
              <button type="button" class="btn primary main" data-first onclick={() => void bridge.close()}>{t.done.close}</button>
            {/if}
          </div>
        {:else}
          {@const problem = t.problems[view.code]}
          <div class="text">
            <h1>{t.failed.title[jobName(view.job, over)]}</h1>
            <dl class="problem">
              <dt>{t.failed.happened}</dt>
              <dd>{problem.what(view.exit)}</dd>
              {#if view.detail}<dd class="detail">{view.detail}</dd>{/if}
              <dt>{t.failed.todo}</dt>
              <dd>{problem.todo}</dd>
            </dl>
            {#if logFailed}<p class="more warning" role="alert">{t.failed.logFailed}</p>{/if}
          </div>
          <div class="actions">
            <button type="button" class="btn primary main" data-first onclick={() => void run(view.at === 'failed' ? view.job : 'install')}>
              {t.failed.again}
            </button>
            {#if view.hasLog}
              <button type="button" class="btn quiet" onclick={() => void openLog()}>{t.failed.log}</button>
            {/if}
            <button type="button" class="btn quiet" onclick={() => void bridge.close()}>{t.done.close}</button>
          </div>
        {/if}
      </div>
    </main>
  {/if}
</div>

<style>
  .setup {
    display: flex;
    flex-direction: column;
    height: 100vh;
    overflow: hidden;
    border: 1px solid var(--c-line);
    background: var(--vignette), var(--c-base);
    --ambient: var(--c-paper);
  }

  .setup[data-lamp='probe'] {
    --ambient: var(--c-accent);
  }

  .setup[data-lamp='fail'] {
    --ambient: var(--c-fail);
  }

  .bar {
    display: flex;
    flex: none;
    height: var(--hit);
    user-select: none;
  }

  .drag {
    display: flex;
    flex: 1;
    align-items: center;
    gap: var(--s-2);
    padding: 0 var(--s-3);
    color: var(--c-text-2);
    font-size: var(--fs-xs);
    cursor: default;
  }

  .controls {
    display: flex;
  }

  .ctl {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: calc(var(--hit) * 1.3);
    height: 100%;
    padding: 0;
    border: 0;
    background: transparent;
    color: var(--c-text-2);
    cursor: default;
    transition: background var(--dur-1) var(--ease);
  }

  .ctl:hover:not(:disabled) {
    background: var(--c-raised);
    color: var(--c-text);
  }

  .close:hover:not(:disabled) {
    background: var(--c-fail);
    color: var(--c-base);
  }

  .ctl:disabled {
    color: var(--c-line-strong);
    opacity: 0.45;
  }

  .ctl:focus-visible {
    outline: 2px solid var(--c-focus);
    outline-offset: -2px;
  }

  .stage {
    display: grid;
    grid-template-columns: calc(var(--s-7) * 6) 1fr;
    flex: 1;
    min-height: 0;
  }

  /* The figure's side: the same engraving and wash of colour as the app's home. */
  .art {
    display: grid;
    align-content: center;
    justify-items: center;
    gap: var(--s-2);
    padding-bottom: var(--s-5);
    background: radial-gradient(60% 40% at 50% 40%, color-mix(in srgb, var(--ambient) var(--ambient-strength), transparent), transparent 80%);
    position: relative;
    isolation: isolate;
  }

  .art > :global(.engraving) {
    z-index: -1;
    /* Fades at the column's edges; the figure hangs in the mouth of the arch. */
    mask-image: radial-gradient(72% 58% at 50% 46%, var(--c-text) 55%, transparent 100%);
  }

  .name {
    color: var(--c-text);
  }

  .version {
    color: var(--c-text-3);
    font-size: var(--fs-xs);
  }

  .content {
    display: flex;
    flex-direction: column;
    min-height: 0;
    padding: var(--s-6) var(--s-7) var(--s-6) var(--s-4);
  }

  .text {
    display: grid;
    align-content: center;
    gap: var(--s-3);
    flex: 1;
    min-height: 0;
    overflow: auto;
  }

  h1 {
    font: 600 var(--fs-2xl) / var(--lh-tight) var(--font-display);
    letter-spacing: -0.01em;
  }

  h1:focus {
    outline: none;
  }

  .lede {
    color: var(--c-text);
    font-size: var(--fs-lg);
    max-width: 40ch;
  }

  .more {
    color: var(--c-text-2);
    max-width: 48ch;
  }

  .warning {
    color: var(--c-fail);
    font-weight: 600;
  }

  .choices {
    display: grid;
    gap: var(--s-1);
    margin-top: var(--s-2);
  }

  .choices label {
    display: flex;
    align-items: center;
    gap: var(--s-3);
    min-height: var(--hit);
    cursor: pointer;
  }

  .actions {
    display: flex;
    flex: none;
    align-items: center;
    gap: var(--s-3);
    padding-top: var(--s-4);
  }

  .actions .primary {
    min-width: 10em;
  }

  /* The steps are a real sequence, so they are a list: a filled dot is done, the ringed one is being done. */
  .stages {
    display: grid;
    gap: var(--s-3);
    margin-top: var(--s-3);
  }

  .stages li {
    display: flex;
    align-items: center;
    gap: var(--s-3);
    color: var(--c-text-3);
  }

  .stages li[data-state='now'] {
    color: var(--c-text);
    font-weight: 600;
  }

  .stages li[data-state='done'] {
    color: var(--c-text-2);
  }

  .tick {
    width: var(--dot);
    height: var(--dot);
    border: 2px solid var(--c-line-strong);
    border-radius: var(--r-pill);
  }

  li[data-state='done'] .tick {
    border-color: var(--c-text-2);
    background: var(--c-text-2);
  }

  li[data-state='now'] .tick {
    border-color: var(--c-accent);
    animation: breathe var(--probe-period) ease-in-out infinite;
  }

  @keyframes breathe {
    50% {
      background: var(--c-accent);
    }
  }

  @media (prefers-reduced-motion: reduce) {
    li[data-state='now'] .tick {
      animation: none;
      background: var(--c-accent);
    }
  }

  .problem {
    display: grid;
    gap: var(--s-1);
    margin: 0;
    color: var(--c-text-2);
  }

  .problem dt {
    margin-top: var(--s-2);
    color: var(--c-text);
    font-weight: 600;
  }

  .problem dd {
    margin: 0;
    max-width: 48ch;
  }

  .detail {
    font: var(--fs-xs) / var(--lh-body) var(--font-mono);
    overflow-wrap: anywhere;
    user-select: text;
  }

  .licence {
    display: flex;
    flex-direction: column;
    flex: 1;
    min-height: 0;
    gap: var(--s-3);
    padding: var(--s-4) var(--s-7) var(--s-6);
  }

  .licence pre {
    flex: 1;
    min-height: 0;
    margin: 0;
    padding: var(--s-3) var(--s-4);
    overflow: auto;
    border: 1px solid var(--c-line);
    border-radius: var(--r-card);
    background: var(--c-card);
    color: var(--c-text-2);
    font: var(--fs-xs) / var(--lh-body) var(--font-mono);
    white-space: pre-wrap;
    user-select: text;
  }

  .licence .actions {
    padding-top: 0;
  }
</style>
