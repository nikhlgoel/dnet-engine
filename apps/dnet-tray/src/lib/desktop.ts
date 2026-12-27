/**
 * T250 — the app is a program, not a web page. The web view brings a browser's right-click menu (reload, save,
 * print) and shortcuts with it; here they are off. Typing, copying, pasting and zoom stay: people paste invites,
 * copy error messages and enlarge text. The setup window has its own, stricter rule (`setup/guard.ts`): it runs as
 * administrator.
 */

/** With Ctrl held, the browser shortcuts that would reload, print, save or search the page. */
const BROWSER_KEYS = new Set(['f', 'g', 'h', 'j', 'o', 'p', 'r', 's', 'u']);

/** The kinds of input that are not text: there is nothing to paste into them. */
const NOT_TEXT = new Set(['button', 'checkbox', 'file', 'radio', 'range', 'reset', 'submit']);

function takesText(target: EventTarget | null): boolean {
  if (target instanceof HTMLTextAreaElement) return true;
  return target instanceof HTMLInputElement && !NOT_TEXT.has(target.type);
}

function isBrowserShortcut(event: KeyboardEvent): boolean {
  // F11 (full screen) is harmless; the others reload, search, or turn the page into a browser.
  if (/^(F[1357]|Browser\w+)$/.test(event.key)) return true;
  if (event.altKey && (event.key === 'ArrowLeft' || event.key === 'ArrowRight')) return true;
  return (event.ctrlKey || event.metaKey) && BROWSER_KEYS.has(event.key.toLowerCase());
}

export function desktop(page: Window): void {
  page.addEventListener(
    'contextmenu',
    (event) => {
      const selected = (page.getSelection()?.toString() ?? '') !== '';
      if (!selected && !takesText(event.target)) event.preventDefault();
    },
    { capture: true },
  );
  page.addEventListener(
    'keydown',
    (event) => {
      if (isBrowserShortcut(event)) event.preventDefault();
    },
    { capture: true },
  );
  for (const name of ['dragover', 'drop']) page.addEventListener(name, (event) => event.preventDefault(), { capture: true });
}
