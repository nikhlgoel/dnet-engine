<script lang="ts">
  /**
   * A QR code of a short text, drawn here (no picture file, no service): the phone's camera reads an invite from the
   * screen. Always dark on light, in both themes, because cameras expect it (T260).
   */
  import qrcode from 'qrcode-generator';

  let { text, label }: { text: string; label: string } = $props();

  /** The quiet zone a reader needs around the code, in modules. */
  const QUIET = 4;

  const code = $derived.by(() => {
    try {
      const qr = qrcode(0, 'L');
      qr.addData(text, 'Byte');
      qr.make();
      const n = qr.getModuleCount();
      let path = '';
      for (let row = 0; row < n; row += 1) {
        for (let col = 0; col < n; col += 1) if (qr.isDark(row, col)) path += `M${col + QUIET} ${row + QUIET}h1v1h-1z`;
      }
      return { size: n + QUIET * 2, path };
    } catch {
      // Too long for any QR code: the text is still there to copy.
      return null;
    }
  });
</script>

{#if code}
  <svg viewBox="0 0 {code.size} {code.size}" role="img" aria-label={label} shape-rendering="crispEdges">
    <rect width={code.size} height={code.size} />
    <path d={code.path} />
  </svg>
{/if}

<style>
  svg {
    /* The whole picture has to be on screen for a camera: never taller than what a short window has free. */
    width: min(440px, 100%, 48vh);
    height: auto;
    border-radius: var(--r-card);
  }

  rect {
    fill: var(--c-qr-light);
  }

  path {
    fill: var(--c-qr-dark);
  }
</style>
