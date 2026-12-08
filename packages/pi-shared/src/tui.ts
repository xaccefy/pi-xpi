/**
 * Minimal host-agnostic TUI rows objects.
 *
 * omp no longer provides `@earendil-works/pi-tui` (extensions importing it fail
 * to load), but both omp and upstream Pi accept any `{ render(width): string[] }`
 * object. These keep the pi-tui call shapes (`new Text(s, padX, padY)`,
 * `Container`, `truncateToWidth`) so call sites stay unchanged.
 */

// biome-ignore lint/suspicious/noControlCharactersInRegex: matching ANSI escapes
const ESC = /\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/y;
const RESET = "\x1b[0m";

// ponytail: coarse East-Asian-wide/emoji table; swap for string-width if misaligned glyphs show up.
function charWidth(cp: number): number {
  if (cp < 0x20 || (cp >= 0x7f && cp < 0xa0) || (cp >= 0x300 && cp < 0x370) || cp === 0x200d)
    return 0;
  if (
    (cp >= 0x1100 && cp <= 0x115f) ||
    (cp >= 0x2e80 && cp <= 0xa4cf) ||
    (cp >= 0xac00 && cp <= 0xd7a3) ||
    (cp >= 0xf900 && cp <= 0xfaff) ||
    (cp >= 0xfe30 && cp <= 0xfe4f) ||
    (cp >= 0xff00 && cp <= 0xff60) ||
    (cp >= 0xffe0 && cp <= 0xffe6) ||
    (cp >= 0x1f300 && cp <= 0x1faff) ||
    (cp >= 0x20000 && cp <= 0x3fffd)
  )
    return 2;
  return 1;
}

/** Split one line into rows of at most `width` columns, keeping SGR state across breaks. */
function splitLine(line: string, width: number, truncate: boolean): string[] {
  const rows: string[] = [];
  let row = "";
  let col = 0;
  let style = "";
  let i = 0;
  while (i < line.length) {
    ESC.lastIndex = i;
    const m = ESC.exec(line);
    if (m) {
      row += m[0];
      if (m[0].endsWith("m")) style = m[0] === RESET || m[0] === "\x1b[m" ? "" : style + m[0];
      i += m[0].length;
      continue;
    }
    const cp = line.codePointAt(i) as number;
    const ch = String.fromCodePoint(cp);
    const w = charWidth(cp);
    if (col + w > width) {
      if (truncate) return [row + (style ? RESET : "")];
      rows.push(row + (style ? RESET : ""));
      row = style;
      col = 0;
    }
    row += ch;
    col += w;
    i += ch.length;
  }
  rows.push(row);
  return rows;
}

export function truncateToWidth(s: string, width: number): string {
  return splitLine(s, Math.max(0, width), true)[0] ?? "";
}

export interface Rows {
  render(width: number): string[];
  invalidate(): void;
}

/** Word-agnostic wrapped text with horizontal/vertical padding (pi-tui `Text` signature). */
export class Text implements Rows {
  constructor(
    private text: string,
    private padX = 1,
    private padY = 1,
  ) {}

  render(width: number): string[] {
    const inner = Math.max(1, width - this.padX * 2);
    const pad = " ".repeat(this.padX);
    const blank = Array.from({ length: this.padY }, () => "");
    const body = this.text
      .replace(/\t/g, "   ")
      .split("\n")
      .flatMap((l) => splitLine(l, inner, false))
      .map((l) => pad + l);
    return [...blank, ...body, ...blank];
  }

  invalidate(): void {}
}

export class Container implements Rows {
  private children: Rows[] = [];

  addChild(child: Rows): void {
    this.children.push(child);
  }

  render(width: number): string[] {
    return this.children.flatMap((c) => c.render(width));
  }

  invalidate(): void {
    for (const c of this.children) c.invalidate();
  }
}

/** Full-width horizontal rule (replaces pi-coding-agent's DynamicBorder). */
export class Border implements Rows {
  constructor(private color: (s: string) => string = (s) => s) {}

  render(width: number): string[] {
    return [this.color("─".repeat(Math.max(1, width)))];
  }

  invalidate(): void {}
}
