/**
 * T250 — the app's own tooltip, used as `use:tip={words}`, in place of the system's `title` bubble. The words are set
 * as text, never as markup: some come from the service.
 */

/** Room between the control and its bubble, and between the bubble and the window's edge. */
const GAP = 8;

export function tip(node: HTMLElement, words: string | undefined) {
  let text = words;
  let bubble: HTMLElement | null = null;

  const describe = (): void => {
    if (text) node.setAttribute('aria-description', text);
    else node.removeAttribute('aria-description');
  };

  /** Above the control, centred, kept inside the window; below it where there is no room above. */
  const place = (): void => {
    if (!bubble) return;
    const at = node.getBoundingClientRect();
    const own = bubble.getBoundingClientRect();
    const room = node.ownerDocument.documentElement.clientWidth;
    const left = Math.max(GAP, Math.min(at.left + at.width / 2 - own.width / 2, room - own.width - GAP));
    const above = at.top - own.height - GAP;
    bubble.style.left = `${left}px`;
    bubble.style.top = `${above >= GAP ? above : at.bottom + GAP}px`;
  };

  const hide = (): void => {
    bubble?.remove();
    bubble = null;
  };

  const show = (): void => {
    if (!text || bubble) return;
    bubble = node.ownerDocument.createElement('div');
    bubble.className = 'tip';
    bubble.setAttribute('aria-hidden', 'true');
    bubble.textContent = text;
    node.ownerDocument.body.appendChild(bubble);
    place();
  };

  const onKey = (event: KeyboardEvent): void => {
    if (event.key === 'Escape') hide();
  };

  const listeners: Array<[string, (event: never) => void]> = [
    ['pointerenter', show],
    ['focus', show],
    ['pointerleave', hide],
    ['pointerdown', hide],
    ['blur', hide],
    ['keydown', onKey],
  ];
  for (const [name, listener] of listeners) node.addEventListener(name, listener as EventListener);
  describe();

  return {
    update(next: string | undefined): void {
      text = next;
      describe();
      if (!bubble) return;
      if (text) {
        bubble.textContent = text;
        place();
      } else hide();
    },
    destroy(): void {
      hide();
      for (const [name, listener] of listeners) node.removeEventListener(name, listener as EventListener);
    },
  };
}
