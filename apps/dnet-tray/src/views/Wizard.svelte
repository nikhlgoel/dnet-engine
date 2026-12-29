<script lang="ts">
  import { onMount } from 'svelte';
  import DisconnectNote from '../components/DisconnectNote.svelte';
  import type { AppState } from '../lib/app.svelte';
  import type { PreparedServer, ServerKind } from '../lib/bridge';
  import PendingChanges from '../components/PendingChanges.svelte';
  import { copyText } from '../lib/clipboard';
  import { WizardFlow } from '../lib/flows.svelte';
  import {
    GUIDES,
    OPTIONS,
    checkedOn,
    isIpv4AddressText,
    isPlausibleAddress,
    keyPermissionFix,
    portRows,
    sshCommand,
    wrapForPaste,
    type GuideId,
    type Step,
  } from '../lib/guide';
  import { en, fill } from '../lib/messages';

  let { app }: { app: AppState } = $props();

  const t = en.wizard;

  /** How often a held server is looked for while the guide waits: it can be approved elsewhere too (`dnetctl`). */
  const HELD_CHECK_MS = 2000;

  /** The place in the guide is the app's, so looking at another page does not start it again (T247). */
  const flow = $derived(app.wizard);
  let copied = $state<string | null>(null);
  let copyFailed = $state(false);

  const guide = $derived(flow.guideId ? GUIDES[flow.guideId] : null);
  const step = $derived<Step | null>(guide ? (guide.steps[flow.index] ?? null) : null);
  const connected = $derived(app.tunnelUp);
  const block = $derived(flow.prepared ? wrapForPaste(flow.prepared.script) : '');
  const connectCommand = $derived(sshCommand(flow.address.trim(), flow.user.trim(), flow.keyFile.trim()));
  const permissionFix = $derived(keyPermissionFix(flow.keyFile.trim()));
  const addressOk = $derived(isIpv4AddressText(flow.address.trim()));

  $effect(() => flow.save());

  onMount(() => {
    const f = app.wizard;
    // The window was closed part way through: the service gives the same setup back for the same kind of server.
    const ranOut = f.preparedUntil > 0 && Date.now() > f.preparedUntil;
    if (ranOut) f.prepared = null;
    if (f.phase === 'steps' && f.kind !== null && f.prepared === null && !f.preparing) {
      f.expired = ranOut;
      void prepare(f.kind);
    }
    return () => {
      // Finished: the next visit starts at the beginning.
      const last = app.wizard.guideId ? GUIDES[app.wizard.guideId].steps[app.wizard.index] : undefined;
      if (app.wizard.phase === 'steps' && last?.action === 'done') startOver();
    };
  });

  function startOver(): void {
    app.wizard = new WizardFlow();
    app.wizard.save();
  }

  /** The two kinds of processor, worded for the provider the person chose. */
  const kindChoices = $derived<{ value: ServerKind; name: string }[]>(
    flow.guideId === 'oracle'
      ? [
          { value: 'arm64', name: t.kindArm },
          { value: 'amd64', name: t.kindAmd },
        ]
      : [
          { value: 'arm64', name: t.kindArmOther },
          { value: 'amd64', name: t.kindIntelOther },
        ],
  );

  /** Next is allowed once the thing the step needs exists. */
  const canGoOn = $derived(step?.action === 'kind' ? flow.prepared !== null : true);

  function choose(id: GuideId): void {
    flow.guideId = id;
  }

  function start(): void {
    flow.index = 0;
    flow.phase = 'steps';
  }

  function back(): void {
    if (flow.index === 0) flow.phase = 'provider';
    else flow.index -= 1;
  }

  function forward(): void {
    if (guide && flow.index < guide.steps.length - 1) flow.index += 1;
  }

  async function prepare(chosen: ServerKind): Promise<void> {
    const f = flow;
    f.prepareError = null;
    f.preparing = true;
    const outcome = await app.bridge.prepareServer(chosen);
    f.preparing = false;
    if (outcome.ok && outcome.prepared) {
      f.prepared = outcome.prepared;
      f.preparedUntil = Date.now() + outcome.prepared.validForMinutes * 60_000;
    } else {
      f.prepareError = outcome.ok ? t.preparing : outcome.reason;
    }
    f.save();
  }

  async function pickKind(chosen: ServerKind): Promise<void> {
    flow.kind = chosen;
    flow.prepared = null;
    flow.expired = false;
    await prepare(chosen);
  }

  async function copy(what: string, text: string): Promise<void> {
    const ok = await copyText(text);
    copyFailed = !ok;
    copied = ok ? what : null;
  }

  async function submit(event: Event): Promise<void> {
    event.preventDefault();
    const f = flow;
    f.busy = true;
    f.error = null;
    f.heldDropped = false;
    const name = f.label.trim();
    const outcome = await app.bridge.finishServer({ label: name, host: f.address.trim(), report: f.report });
    f.busy = false;
    if (outcome.ok) {
      // The pasted text holds keys: it is dropped as soon as the service has it.
      f.report = '';
      afterAdding(f);
    } else if (outcome.code === 'ApprovalRequired') {
      // Not refused: the service holds the server, and the text with it, until the person approves it. The
      // window's copy is dropped all the same. The service's own words name a command; the guide says it plainly.
      f.report = '';
      f.held = name;
    } else {
      f.error = outcome.reason;
    }
    f.save();
  }

  /** How a held change names this server: in quotes, as the service writes it (`shown` in `dnetd`). */
  function named(name: string): string {
    return `"${name.replace(/\p{Cc}/gu, '')}"`;
  }

  /** To the step after the one that adds the server, wherever the person is in the guide now. */
  function afterAdding(f: WizardFlow): void {
    const steps = f.guideId ? GUIDES[f.guideId].steps : [];
    const at = steps.findIndex((s) => s.action === 'paste');
    if (at >= 0 && at < steps.length - 1) {
      f.phase = 'steps';
      f.index = at + 1;
    }
  }

  /**
   * Where the held server is now. The waiting list is read first: the service adds an approved server before it
   * takes the change off the list, so a server found in neither place was not added.
   */
  async function settle(): Promise<void> {
    const f = flow;
    const name = f.held;
    if (name === null) return;
    try {
      const waiting = await app.bridge.pending();
      if (f.held !== name || waiting.some((c) => c.what.includes(named(name)))) return;
      const servers = await app.bridge.endpoints();
      if (f.held !== name) return;
      f.held = null;
      if (servers.some((e) => e.label === name)) afterAdding(f);
      else f.heldDropped = true;
      f.save();
    } catch {
      // No answer now: asked again at the next check.
    }
  }

  // While a server waits, look for it now and then; nothing is sent while the window is hidden (ADR-0007 R2).
  $effect(() => {
    if (flow.held === null) return;
    const timer = setInterval(() => {
      if (app.visible) void settle();
    }, HELD_CHECK_MS);
    return () => clearInterval(timer);
  });
</script>

<section class="view" aria-labelledby="wizard-title">
  <h1 id="wizard-title">{t.title}</h1>

  {#if flow.phase === 'choose'}
    <p class="lede">{t.lede}</p>
    <h2>{t.chooseTitle}</h2>
    <div class="options">
      {#each OPTIONS as option (option.id)}
        <section class="card option" role="group" aria-labelledby={`opt-${option.id}`}>
          <div class="head">
            <h3 id={`opt-${option.id}`}>{option.title}</h3>
            {#if option.recommended}<span class="badge">{t.recommended}</span>{/if}
          </div>
          <p>{option.summary}</p>
          <!-- The way to start comes before the long comparison, so nobody has to scroll to find it. -->
          {#if option.available}
            <button type="button" class="btn primary" onclick={() => (flow.phase = 'provider')}>{t.useServer}</button>
          {:else}
            <button type="button" class="btn" disabled>{t.useWithout}</button>
            <p class="help">{t.notYet}</p>
          {/if}
          <h4>{t.whatYouGet}</h4>
          <ul class="features">
            {#each option.features as feature (feature.text)}
              <li class="feat" class:off={!feature.included}>
                <span class="mark" aria-hidden="true">{feature.included ? '✓' : '–'}</span>
                <span class="sr-only">{feature.included ? t.included : t.notIncluded}</span>
                <span>{feature.text}</span>
              </li>
            {/each}
          </ul>
          <h4>{t.goodSides}</h4>
          <ul>{#each option.pros as line (line)}<li>{line}</li>{/each}</ul>
          <h4>{t.otherSides}</h4>
          <ul>{#each option.cons as line (line)}<li>{line}</li>{/each}</ul>
        </section>
      {/each}
    </div>
  {:else if flow.phase === 'provider'}
    <h2>{t.providerTitle}</h2>
    <p class="lede">{t.providerLede}</p>
    <div class="options">
      {#each Object.values(GUIDES) as g (g.id)}
        <button
          type="button"
          class="card pick"
          aria-pressed={flow.guideId === g.id}
          onclick={() => choose(g.id)}
        >
          <span class="head">
            <strong class="disp">{g.name}</strong>
            {#if flow.guideId === g.id}<span class="badge">{t.chosen}</span>{/if}
          </span>
          <span>{g.summary}</span>
        </button>
      {/each}
    </div>
    {#if guide && guide.facts.length > 0}
      <div class="card">
        <ul>{#each guide.facts as fact (fact.text)}<li>{fact.text}</li>{/each}</ul>
        <p class="help">{fill(t.checkedOn, { date: checkedOn(guide) ?? '' })}</p>
      </div>
    {/if}
    <div class="actions">
      <button type="button" class="btn" onclick={() => (flow.phase = 'choose')}>{t.back}</button>
      <button type="button" class="btn primary" disabled={guide === null} onclick={start}>{t.continue}</button>
    </div>
  {:else if guide && step}
    <p class="steps-of num">{fill(t.stepOf, { n: flow.index + 1, total: guide.steps.length })}</p>
    <h2>{step.title}</h2>

    {#if flow.expired}<p class="notice" role="status">{t.expired}</p>{/if}
    {#if flow.prepareError && step.action !== 'kind'}<p class="notice" role="alert">{flow.prepareError}</p>{/if}

    {#if step.action !== 'done'}
      <h3>{t.whatToDo}</h3>
      <ol class="todo">{#each step.do as line (line)}<li>{line}</li>{/each}</ol>
    {:else}
      <p>{t.doneBody}</p>
    {/if}

    {#if step.action === 'kind'}
      <fieldset class="kinds">
        <legend>{t.kindLabel}</legend>
        {#each kindChoices as choice (choice.value)}
          <label class="radio">
            <input type="radio" name="kind" value={choice.value} checked={flow.kind === choice.value} onchange={() => pickKind(choice.value)} />
            {choice.name}
          </label>
        {/each}
      </fieldset>
      {#if flow.preparing}<p class="help" role="status">{t.preparing}</p>{/if}
      {#if flow.prepareError}<p class="notice" role="alert">{flow.prepareError}</p>{/if}
      {#if flow.prepared}<p class="help" role="status">{fill(t.ready, { minutes: flow.prepared.validForMinutes })}</p>{/if}
    {:else if step.action === 'ports' && flow.prepared}
      <p>{t.portsLede}</p>
      <table class="ports">
        <thead><tr>{#each t.portsHead as head (head)}<th scope="col">{head}</th>{/each}</tr></thead>
        <tbody>
          {#each portRows(flow.prepared.ports) as row (row.protocol + row.port)}
            <tr><td>{row.protocol}</td><td class="num">{row.port}</td><td class="num">{row.source}</td></tr>
          {/each}
        </tbody>
      </table>
    {:else if step.action === 'run'}
      <div class="field">
        <label for="w-address">{t.addressLabel}</label>
        <input id="w-address" bind:value={flow.address} autocomplete="off" spellcheck="false" />
        <span class="help">{t.addressHelp}</span>
      </div>
      <div class="field">
        <label for="w-user">{t.userLabel}</label>
        <input id="w-user" bind:value={flow.user} autocomplete="off" spellcheck="false" />
        <span class="help">{t.userHelp}</span>
      </div>
      <div class="field">
        <label for="w-key">{t.keyLabel}</label>
        <input id="w-key" bind:value={flow.keyFile} autocomplete="off" spellcheck="false" />
        <span class="help">{t.keyHelp}</span>
      </div>
      <p class="label">{t.connectLabel}</p>
      <pre class="code" data-testid="ssh-command">{connectCommand}</pre>
      <button type="button" class="btn" aria-label={`${t.copy}: ${t.connectLabel}`} onclick={() => copy('ssh', connectCommand)}>{t.copy}</button>
      <details>
        <summary>{t.permissionFix}</summary>
        <pre class="code">{permissionFix}</pre>
        <button type="button" class="btn" aria-label={`${t.copy}: ${t.permissionFix}`} onclick={() => copy('fix', permissionFix)}>{t.copy}</button>
      </details>
      <div class="field">
        <label for="w-block">{t.pasteBlock}</label>
        <textarea id="w-block" readonly rows="8" value={block}></textarea>
      </div>
      <button type="button" class="btn primary" aria-label={`${t.copy}: ${t.pasteBlock}`} onclick={() => copy('block', block)}>{t.copy}</button>
      {#if copied}<span class="help" role="status">{t.copied}</span>{/if}
      {#if copyFailed}<p class="notice" role="status">{t.copyFailed}</p>{/if}
    {:else if step.action === 'paste' && flow.held !== null}
      <p class="notice" role="status">{t.held}</p>
      <PendingChanges {app} onsettled={() => void settle()} />
    {:else if step.action === 'paste'}
      {#if connected}<DisconnectNote {app} text={t.disconnectFirst} />{/if}
      {#if flow.heldDropped}<p class="notice" role="status">{t.heldDropped}</p>{/if}
      <form class="form" onsubmit={submit}>
        <div class="field">
          <label for="w-label">{t.nameLabel}</label>
          <input id="w-label" bind:value={flow.label} required maxlength="64" autocomplete="off" />
          <span class="help">{t.nameHelp}</span>
        </div>
        <div class="field">
          <label for="w-host">{t.addressLabel}</label>
          <input id="w-host" bind:value={flow.address} required autocomplete="off" spellcheck="false" />
          <span class="help">{t.addressHelp}</span>
        </div>
        <div class="field">
          <label for="w-report">{t.reportLabel}</label>
          <textarea id="w-report" bind:value={flow.report} rows="6" spellcheck="false" required></textarea>
          <span class="help">{t.reportHelp}</span>
        </div>
        {#if flow.error}<p class="notice" role="alert">{flow.error}</p>{/if}
        <button type="submit" class="btn primary" disabled={flow.busy || connected || flow.report.trim() === '' || !addressOk}>
          {flow.busy ? t.adding : t.submit}
        </button>
      </form>
    {:else if step.action === 'done'}
      <div class="actions">
        <button type="button" class="btn primary" onclick={() => app.go('status')}>{t.goStatus}</button>
        <button type="button" class="btn" onclick={() => app.go('endpoints')}>{t.goServers}</button>
      </div>
    {/if}

    {#if step.see}
      <h3>{t.youShouldSee}</h3>
      <p>{step.see}</p>
    {/if}
    {#if step.stuck && step.stuck.length > 0}
      <details>
        <summary>{t.ifDifferent}</summary>
        <ul>{#each step.stuck as line (line)}<li>{line}</li>{/each}</ul>
      </details>
    {/if}

    {#if step.action !== 'done'}
      <div class="actions">
        <button type="button" class="btn" onclick={back}>{t.back}</button>
        {#if step.action !== 'paste'}
          <button type="button" class="btn primary" disabled={!canGoOn} onclick={forward}>{t.next}</button>
        {/if}
      </div>
    {/if}
  {/if}

  <!-- Leaving the guide is set apart from moving through it. -->
  <div class="actions leave">
    <button type="button" class="btn" onclick={() => app.go('endpoints')}>{t.close}</button>
    {#if flow.phase !== 'choose'}
      <button type="button" class="btn" onclick={startOver}>{t.startOver}</button>
    {/if}
  </div>
</section>

<style>
  .options {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
    gap: var(--s-3);
  }

  .option,
  .pick {
    display: grid;
    gap: var(--s-2);
    align-content: start;
    text-align: left;
  }

  .pick {
    cursor: pointer;
    font: inherit;
    color: inherit;
    /* A button brings the browser's own white border; the card's edge is the design's. */
    border: 1px solid var(--c-line-strong);
  }

  .pick[aria-pressed='true'] {
    border-color: var(--c-paper);
    outline: 2px solid var(--c-focus);
  }

  .head {
    display: flex;
    justify-content: space-between;
    align-items: baseline;
    gap: var(--s-3);
  }

  .badge {
    font-size: var(--fs-sm);
    border: 1px solid var(--c-text-2);
    border-radius: var(--r-ctl);
    padding: 0 var(--s-2);
  }

  h2,
  h3 {
    font-weight: 600;
  }

  h4 {
    font-size: var(--fs-sm);
    color: var(--c-text-2);
  }

  .feat {
    display: flex;
    gap: var(--s-2);
    font-size: var(--fs-sm);
  }

  .feat .mark {
    flex: none;
    width: 1.2em;
    text-align: center;
    color: var(--c-ok);
  }

  .feat.off,
  .feat.off .mark,
  .help,
  .steps-of {
    color: var(--c-text-2);
  }

  .todo {
    list-style: decimal;
    padding-left: 1.6em;
    display: grid;
    gap: var(--s-2);
  }

  .option ul,
  details ul {
    list-style: disc;
    padding-left: 1.2em;
    display: grid;
    gap: var(--s-1, 4px);
  }

  .option .features {
    list-style: none;
    padding-left: 0;
  }

  .kinds {
    display: grid;
    gap: var(--s-2);
    border: 0;
    padding: 0;
  }

  .radio {
    display: flex;
    gap: var(--s-2);
    align-items: center;
  }

  .code {
    font-family: var(--font-num);
    white-space: pre-wrap;
    word-break: break-all;
    background: var(--c-surface-2, transparent);
    border: 1px solid var(--c-text-3);
    border-radius: var(--r-ctl);
    padding: var(--s-2) var(--s-3);
    margin: var(--s-2) 0;
  }

  .ports {
    border-collapse: collapse;
  }

  .ports th,
  .ports td {
    text-align: left;
    padding: var(--s-1, 4px) var(--s-4);
    border-bottom: 1px solid var(--c-text-3);
  }

  .form {
    display: grid;
    gap: var(--s-4);
    max-width: 560px;
  }

  .actions {
    display: flex;
    gap: var(--s-3);
    flex-wrap: wrap;
  }

  .leave {
    margin-top: var(--s-4);
    padding-top: var(--s-4);
    border-top: 1px solid var(--c-line);
  }
</style>
