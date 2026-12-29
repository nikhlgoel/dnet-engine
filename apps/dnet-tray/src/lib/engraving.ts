/**
 * T250 — a tunnel mouth cut in line, after the logo: a ring of wedge stones, a coursed wall round it, the vault
 * receding behind and a paved floor. Drawn from numbers so it stays sharp at any size, takes its ink from the theme,
 * and costs no picture file. Tone is made as an engraver makes it: more lines where the stone is in shade, with the
 * light from the upper left.
 */

export const WIDTH = 1200;
export const HEIGHT = 800;

const CX = 600;
/** Where the arch springs from the walls, and where the walls meet the ground. */
const SPRING = 400;
const FLOOR = 740;
/** The opening's radius and the outer edge of its ring of stones. */
const INNER = 370;
const OUTER = 456;
/** Where the lines of the vault and floor meet. */
const EYE: [number, number] = [CX, 430];
const STONES = 17;

export interface Layers {
  wall: string;
  ring: string;
  hatch: string;
  vault: string;
  ground: string;
}

/** A small seeded generator: the hand is unsteady the same way each time. */
function random(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const n = (v: number): string => String(Math.round(v * 10) / 10);
const line = (x0: number, y0: number, x1: number, y1: number): string => `M${n(x0)} ${n(y0)}L${n(x1)} ${n(y1)}`;
const polar = (r: number, a: number, cx = CX, cy = SPRING): [number, number] => [cx + r * Math.cos(a), cy + r * Math.sin(a)];

/** Part of a circle, from angle `a0` to `a1` (radians, clockwise on screen). */
function arc(r: number, a0: number, a1: number, cx = CX, cy = SPRING): string {
  const [x0, y0] = polar(r, a0, cx, cy);
  const [x1, y1] = polar(r, a1, cx, cy);
  return `M${n(x0)} ${n(y0)}A${n(r)} ${n(r)} 0 0 1 ${n(x1)} ${n(y1)}`;
}

/** 0 where the light falls square on, 1 in full shade: the light comes from the upper left. */
function shade(x: number, y: number): number {
  const dx = x - CX;
  const dy = y - SPRING;
  const length = Math.hypot(dx, dy) || 1;
  const facing = (-dx - dy) / (length * Math.SQRT2);
  return (1 - facing) / 2;
}

/** The wedge stones of the arch, and their shading in curves that follow the arch. */
function ringStones(rand: () => number): { ring: string[]; hatch: string[] } {
  const ring: string[] = [];
  const hatch: string[] = [];
  const step = Math.PI / STONES;
  for (let i = 0; i < STONES; i += 1) {
    const a0 = Math.PI + i * step;
    const a1 = a0 + step;
    const keystone = i === (STONES - 1) / 2;
    const outer = OUTER + (keystone ? 30 : (rand() - 0.5) * 10);
    const gap = 0.006;
    ring.push(arc(outer, a0 + gap, a1 - gap), arc(INNER, a0 + gap, a1 - gap));
    for (const a of [a0 + gap, a1 - gap]) ring.push(line(...polar(INNER, a), ...polar(outer, a)));
    const [mx, my] = polar((INNER + outer) / 2, (a0 + a1) / 2);
    const spacing = 13 - 8 * shade(mx, my);
    for (let r = INNER + spacing; r < outer - 4; r += spacing) {
      const from = a0 + gap + step * (0.05 + rand() * 0.25);
      const to = a1 - gap - step * (0.02 + rand() * 0.12);
      hatch.push(arc(r + (rand() - 0.5) * 1.6, from, to));
    }
  }
  // The moulding under the ring, and the two stones the arch stands on.
  ring.push(arc(INNER - 9, Math.PI, 2 * Math.PI), arc(INNER - 15, Math.PI, 2 * Math.PI));
  for (const side of [-1, 1]) {
    const near = CX + side * (INNER - 18);
    const far = CX + side * (OUTER + 16);
    ring.push(line(near, SPRING, far, SPRING), line(near, SPRING + 18, far, SPRING + 18));
    ring.push(line(near, SPRING, near, SPRING + 18), line(far, SPRING, far, SPRING + 18));
    ring.push(line(CX + side * INNER, SPRING + 18, CX + side * INNER, FLOOR));
    for (let y = SPRING + 4; y < SPRING + 17; y += 4) hatch.push(line(near, y, far, y));
  }
  return { ring, hatch };
}

/** Coursed blocks over the whole picture; the opening and its ring are clipped out where they are drawn. */
function wallStones(rand: () => number): { wall: string[]; hatch: string[] } {
  const wall: string[] = [];
  const hatch: string[] = [];
  const course = 52;
  // From well above the picture: a tall, narrow window (setup) shows more wall over the arch.
  for (let y = -12 - 4 * course, row = 0; y < FLOOR; y += course, row += 1) {
    const bottom = Math.min(y + course, FLOOR);
    let x = row % 2 === 0 ? -40 : -96;
    while (x < WIDTH) {
      const width = 96 + rand() * 72;
      const right = x + width;
      const j = (): number => (rand() - 0.5) * 2.4;
      wall.push(`M${n(x + 2 + j())} ${n(y + 2 + j())}L${n(right - 2 + j())} ${n(y + 2 + j())}L${n(right - 2 + j())} ${n(bottom - 2 + j())}L${n(x + 2 + j())} ${n(bottom - 2 + j())}Z`);
      // Shade along the foot of the block, more of it on the shaded side.
      const rows = 1 + Math.round(shade(x + width / 2, y + course / 2) * 3);
      for (let k = 1; k <= rows; k += 1) {
        const from = x + 6 + rand() * width * 0.4;
        hatch.push(line(from, bottom - 3 - k * 4, Math.min(right - 6, from + width * (0.2 + rand() * 0.5)), bottom - 3 - k * 4));
      }
      x = right;
    }
  }
  return { wall, hatch };
}

/** The vault seen from its mouth: smaller arches towards the eye, with the joints between them. */
function vaultLines(rand: () => number): string[] {
  const lines: string[] = [];
  const at = (s: number) => ({
    r: (INNER - 15) * s,
    cx: CX,
    cy: EYE[1] + (SPRING - EYE[1]) * s,
    floor: EYE[1] + (FLOOR - EYE[1]) * s,
  });
  let s = 1;
  for (let ring = 0; ring < 9; ring += 1) {
    const near = at(s);
    const far = at((s *= 0.82));
    lines.push(arc(far.r, Math.PI, 2 * Math.PI, far.cx, far.cy));
    lines.push(line(far.cx - far.r, far.cy, far.cx - far.r, far.floor), line(far.cx + far.r, far.cy, far.cx + far.r, far.floor));
    // Brick joints, broken from one ring to the next as courses are.
    const joints = 14;
    for (let k = 0; k <= joints; k += 1) {
      const a = Math.PI + ((k + (ring % 2) * 0.5) / joints) * Math.PI;
      if (a > 2 * Math.PI) continue;
      const start = polar(near.r, a, near.cx, near.cy);
      const end = polar(far.r, a, far.cx, far.cy);
      lines.push(line(...start, ...end));
    }
    // Shade low on the right-hand side of each ring.
    for (let k = 0; k < 5; k += 1) {
      const t = (k + 1) / 6;
      const r = near.r + (far.r - near.r) * t;
      const cy = near.cy + (far.cy - near.cy) * t;
      lines.push(arc(r, 2 * Math.PI - 0.7 - rand() * 0.3, 2 * Math.PI - 0.02, CX, cy));
    }
  }
  return lines;
}

/** The floor: the two edges of a road, paving joints closing up with distance, and the shade by the walls. */
function groundLines(rand: () => number): string[] {
  const lines: string[] = [line(-40, FLOOR, CX - INNER, FLOOR), line(CX + INNER, FLOOR, WIDTH + 40, FLOOR)];
  const deep = HEIGHT - EYE[1];
  for (const x of [-60, 180, 420, 780, 1020, 1260]) lines.push(line(x, HEIGHT, EYE[0] + (x - EYE[0]) * 0.14, EYE[1] + deep * 0.14));
  for (let s = 1; s > 0.16; s *= 0.86) {
    const y = EYE[1] + deep * s;
    const half = (INNER + 40) * s * 1.2;
    lines.push(line(CX - half, y, CX + half, y));
    for (const side of [-1, 1]) {
      for (let k = 0; k < 7; k += 1) {
        const from = CX + side * (half - rand() * 90 * s);
        lines.push(line(from, y - 2 - k * 3 * s, from - side * (10 + rand() * 46) * s, y - 2 - k * 3 * s));
      }
    }
  }
  return lines;
}

let drawn: Layers | undefined;

export function engraving(): Layers {
  if (drawn) return { ...drawn };
  const rand = random(0x0d4e7);
  const ring = ringStones(rand);
  const wall = wallStones(rand);
  drawn = {
    wall: wall.wall.join('') + wall.hatch.join(''),
    ring: ring.ring.join(''),
    hatch: ring.hatch.join(''),
    vault: vaultLines(rand).join(''),
    ground: groundLines(rand).join(''),
  };
  return { ...drawn };
}
