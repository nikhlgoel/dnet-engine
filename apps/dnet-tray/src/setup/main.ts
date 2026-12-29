// The same tokens and base styles as the app (ADR-0007 R7, ADR-0015): one product, one look.
import '../../../../docs/design/tokens.css';
import '../app.css';
import { mount } from 'svelte';
import licence from '../../../../LICENSE?raw';
import Setup from './Setup.svelte';
import type { SetupBridge } from './bridge';
import { guard } from './guard';

async function bridge(): Promise<SetupBridge> {
  if ('__TAURI_INTERNALS__' in window) {
    const { createSetupBridge } = await import('./tauri');
    return createSetupBridge();
  }
  const { createMockSetup } = await import('./mock');
  return createMockSetup(new URLSearchParams(window.location.search));
}

guard(window);
const target = document.getElementById('app');
if (target === null) throw new Error('the page has no #app element');
mount(Setup, { target, props: { bridge: await bridge(), licence } });
