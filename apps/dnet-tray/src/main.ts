// The one stylesheet that defines a colour, a size or a duration lives with the design (ADR-0007 R7).
import '../../../docs/design/tokens.css';
import './app.css';
import { mount } from 'svelte';
import App from './App.svelte';
import { isTauri } from './lib/bridge';
import { createTauriChrome } from './lib/chrome';
import { desktop } from './lib/desktop';
import { createMockBridge } from './lib/mock';

async function bridge() {
  if (isTauri()) {
    const { createTauriBridge } = await import('./lib/tauri');
    return createTauriBridge();
  }
  // A browser tab with no service behind it: the design's own scenarios, so the window can be developed and
  // looked at. Never reached inside the real app, which has `__TAURI_INTERNALS__`. New servers and rules that send
  // traffic around the tunnel wait for approval, as the installed service makes them (T160).
  const mock = createMockBridge({ initial: { state: 'ok', networks: 'two' }, disclosed: true, holdChanges: true, heartbeatMs: 1000 });
  // In development only (the condition is false in a production build, so this is removed from it): the mock
  // can be driven from the console, e.g. `__dnetMock.set({ state: 'fail', cause: 'NoUsablePath' })`, or
  // `__dnetMock.setService(false)` for a service that stops answering.
  if (import.meta.env.DEV) (window as unknown as { __dnetMock: unknown }).__dnetMock = mock;
  return mock;
}

// In a browser tab (development) the browser's own tools are wanted.
if (isTauri()) desktop(window);
const target = document.getElementById('app');
if (target === null) throw new Error('the page has no #app element');
// Inside the real app the system frame is off, so the page draws the window's own; a browser tab keeps the browser's.
mount(App, { target, props: { bridge: await bridge(), chrome: isTauri() ? createTauriChrome() : null } });
