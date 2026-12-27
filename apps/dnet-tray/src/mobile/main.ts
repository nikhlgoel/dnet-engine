// The phone's page (T260, ADR-0016). Shown by the app's own web view; in a browser it runs against a stand-in.
import '../../../../docs/design/tokens.css';
import '../app.css';
import './mobile.css';
import { mount } from 'svelte';
import App from './App.svelte';
import { mockBridge, nativeBridge, type Port } from './bridge';

const port = (window as unknown as { dnetNative?: Port }).dnetNative;
const bridge = port ? nativeBridge(port) : mockBridge();
// In a browser while developing, the stand-in can be driven from the console: `mock.set({ ... })`.
if (import.meta.env.DEV && !port) Object.assign(window, { mock: bridge });
const target = document.getElementById('app');
if (target === null) throw new Error('the page has no #app element');
mount(App, { target, props: { bridge } });
