/**
 * T249 — the setup window runs as administrator, and the person at the keyboard may not be the one who gave the
 * password. The web view's context menu and shortcuts (print, save, open, help) lead to file dialogs and other
 * windows that would run as administrator too, so the page has none of them.
 */

/** With Ctrl or Alt held, only these keep their meaning: copy and select all. */
const KEPT = new Set(['c', 'a', 'tab', 'control', 'alt', 'shift']);

function isShortcut(event: KeyboardEvent): boolean {
  if (/^(F\d{1,2}|Browser\w+)$/.test(event.key)) return true;
  // Alt+F4 is handled by Windows before the page sees it.
  return (event.ctrlKey || event.altKey || event.metaKey) && !KEPT.has(event.key.toLowerCase());
}

export function guard(page: EventTarget): void {
  const stop = (event: Event): void => event.preventDefault();
  for (const name of ['contextmenu', 'dragover', 'drop']) page.addEventListener(name, stop, { capture: true });
  page.addEventListener(
    'keydown',
    (event) => {
      if (isShortcut(event as KeyboardEvent)) event.preventDefault();
    },
    { capture: true },
  );
}
