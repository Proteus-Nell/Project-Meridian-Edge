// DOM chrome around the two terminals: the footer status strip
// (transient event + persistent chat context), the keyboard-navigable
// autosuggest dropdown, the right-edge "sent" tick marks, the copy button
// beside a copyable value (/whoami's UID), and the toggleable
// atmosphere layers (/settings theme). This is the only DOM-building module in
// the client. It never renders untrusted content - message and peer text stay
// in the xterm transcript via the sanitizing renderer - and it only ever
// assigns through textContent / createElement / classList, never a
// markup-parsing sink, so the strict CSP and the CI audit (scripts/audit.py)
// remain satisfied. No new dependency: markers/decorations are xterm's own API.

import type { IDecoration, IMarker, Terminal } from "@xterm/xterm";

import {
  COPY_CELLS,
  COPY_TEXT,
  firstRowOf,
  locateValue,
  needsOwnRow,
  placeCopyButton,
  writeClipboard,
} from "./copy";
import { COMMAND_USAGE, isCommandWord } from "./parser";
import { sanitizeText } from "./renderer";
import type { CopySink, DayMarker, EventLevel } from "./renderer";
import type { SuggestionNav } from "./shell";
import type { EmblemState } from "./executor";
import {
  applyAccessibilityClasses,
  applyEmblemClass,
  applySchemeVars,
  applyTextVars,
  applyThemeClasses,
} from "./paint";
import { FONT_STACKS, clampFontSize, clampLetterSpacing, clampLineHeight, terminalTheme } from "./theme";
import type { AccessibilityPrefs, EmblemName, ResolvedScheme, TextStyle } from "./theme";
import type { ThemePrefs } from "../crypto/store";

const DIM = "\x1b[2m";
const RESET = "\x1b[0m";

/** DOM-side mirror of the renderer's ANSI event prefixes. Failures carry
 * their E-code inside the text itself (Renderer.error), so they get no
 * glyph here. */
const GLYPH: Record<EventLevel, string> = {
  success: "[✓]",
  warning: "[!]",
  failure: "",
  info: "[*]",
  security: "[SECURITY]",
};

/** How long the transient status stays at full brightness before dimming. */
const STATUS_STALE_MS = 6000;

/** Rows kept in the discarded-notice panel. Oldest are evicted past this so a
 * flood of undecryptable envelopes cannot grow the DOM without bound. */
const MAX_DISCARDED_ROWS = 50;

/** How a submitted line is echoed: commands stay dim log-furniture, message
 * text renders at full brightness so conversations stand out. */
export type EchoKind = "command" | "message";

/** A right-edge delivery tick: the marker pinning it to its message row, the
 * glyph/classes to paint, and the live decoration (null until pinned, replaced
 * on each reflow). Retained so ticks can be re-pinned to the edge on resize. */
interface TickSpec {
  readonly marker: IMarker;
  readonly glyph: string;
  readonly className: string;
  decoration: IDecoration | null;
}

/** A copy button beside a value in the transcript: what it copies and what to
 * call it, the row its line starts on, the row reserved beneath when the line
 * was printed too wide for the button to sit beside it, and the live placement.
 * The placement is a marker and decoration of its own, replaced on every
 * reflow, because a resize rewraps the line and moves where it ends. */
interface CopySpec {
  readonly value: string;
  readonly label: string;
  readonly start: IMarker;
  readonly spare: IMarker | null;
  placement: IMarker | null;
  decoration: IDecoration | null;
}

/**
 * Owns everything on the page that is not one of the two terminals.
 * Constructed with the transcript terminal (so it can pin tick decorations to
 * message rows) and looks up its static hosts from the shell skeleton in
 * index.html. Also implements the shell's SuggestionNav seam so arrow keys can
 * drive the dropdown highlight.
 */
export class Chrome implements SuggestionNav, CopySink {
  private readonly statusEventEl: HTMLElement;
  private readonly statusContextEl: HTMLElement;
  private readonly suggestEl: HTMLElement;
  private readonly sidePanelEl: HTMLElement;
  private readonly discardedListEl: HTMLElement;
  private readonly discardedCountEl: HTMLElement;
  /** Total notices this session, including rows already evicted by the cap. */
  private discardedTotal = 0;
  private lastSentMarker: IMarker | null = null;
  private readonly markers: IMarker[] = [];
  // Each delivery tick keeps its anchoring marker + glyph so it can be
  // re-pinned to the new right edge on resize (a decoration's column x is
  // fixed at creation - see reflowDecorations). `decoration` is the live xterm
  // handle, replaced whenever we re-register.
  private readonly ticks: TickSpec[] = [];
  private readonly copies: CopySpec[] = [];
  /** Bumped whenever the copy buttons are withdrawn, so an offer still waiting
   * for its line to be written cannot pin a button after a lock or a clear. */
  private copyEpoch = 0;
  private staleTimer: ReturnType<typeof setTimeout> | null = null;
  /** Whether the echo of a message you send is stamped with the time
   * (/settings timestamps), matching what renderer.ownMessage prints when the
   * same conversation is replayed. Command echoes are never stamped: they are
   * not part of the conversation. */
  private messageTimestamps = true;
  /** The renderer's day-divider state, set by main.ts. Null in any context that
   * never wired one up, which only costs the divider itself. */
  private dayMarker: DayMarker | null = null;
  /** Re-fits both terminals; set by main.ts, which owns the fit addons. */
  private refitCb: (() => void) | null = null;

  // Autosuggest state: the words currently shown, the highlighted row
  // (-1 = none, so Enter still submits the typed line), the input the list was
  // built for, and - after Esc - the input to stay suppressed for until it changes.
  private words: readonly string[] = [];
  private activeIndex = -1;
  private lastInput = "";
  private suppressedFor: string | null = null;
  private onPickCb: ((text: string) => void) | null = null;

  constructor(
    private readonly transcript: Terminal,
    private readonly input: Terminal | null = null,
    private readonly now: () => Date = () => new Date(),
  ) {
    this.statusEventEl = requireEl("status-event");
    this.statusContextEl = requireEl("status-context");
    this.suggestEl = requireEl("autosuggest");
    this.sidePanelEl = requireEl("side-panel");
    this.discardedListEl = requireEl("side-panel-list");
    this.discardedCountEl = requireEl("side-panel-count");
  }

  // ----- discarded-notice panel ----------------------------------------------

  /** Record an inbound message that could not be delivered (renderer.NoticeSink).
   * Opens the right-hand panel on the first notice and appends a row; the list
   * is capped, and the count reflects every notice this session. App-generated
   * text only, assigned through textContent. */
  noteDiscarded(code: string, text: string): void {
    this.discardedTotal += 1;

    const row = document.createElement("div");
    row.className = "dropped-row";
    const head = document.createElement("div");
    head.className = "dropped-head";
    const codeEl = document.createElement("span");
    codeEl.className = "dropped-code";
    codeEl.textContent = code;
    const time = document.createElement("span");
    time.textContent = this.timestamp();
    head.append(codeEl, time);
    const body = document.createElement("span");
    body.className = "dropped-text";
    body.textContent = text;
    row.append(head, body);
    this.discardedListEl.appendChild(row);

    while (this.discardedListEl.childElementCount > MAX_DISCARDED_ROWS) {
      const oldest = this.discardedListEl.firstChild;
      if (oldest === null) {
        break;
      }
      this.discardedListEl.removeChild(oldest);
    }

    this.discardedCountEl.textContent = String(this.discardedTotal);
    this.sidePanelEl.classList.add("open");
    this.discardedListEl.scrollTop = this.discardedListEl.scrollHeight;
  }

  // ----- status strip --------------------------------------------------------

  /** Latest transient status: timestamp, level glyph, then the text,
   * overwritten in place and faded to dim after a few seconds so a stale
   * status does not read as current. Security events never fade. Implements
   * renderer.StatusSink structurally; only textContent assignment, never
   * markup. */
  status(level: EventLevel, text: string): void {
    if (this.staleTimer !== null) {
      clearTimeout(this.staleTimer);
      this.staleTimer = null;
    }
    this.clearChildren(this.statusEventEl);
    this.statusEventEl.classList.remove("stale");
    this.statusEventEl.className = `status-event status-${level}`;
    // The strip is a live region (index.html). A security event interrupts;
    // everything else waits its turn, so ordinary chatter does not talk over
    // whatever the user is reading.
    this.statusEventEl.setAttribute(
      "aria-live",
      level === "security" ? "assertive" : "polite",
    );

    const time = document.createElement("span");
    time.className = "status-time";
    time.textContent = this.timestamp();
    const body = document.createElement("span");
    body.className = "status-text";
    body.textContent = text;
    if (GLYPH[level] === "") {
      this.statusEventEl.append(time, body);
    } else {
      const glyph = document.createElement("span");
      glyph.className = "status-glyph";
      glyph.textContent = GLYPH[level];
      this.statusEventEl.append(time, glyph, body);
    }

    if (level !== "security") {
      this.staleTimer = setTimeout(() => {
        this.statusEventEl.classList.add("stale");
      }, STATUS_STALE_MS);
    }
  }

  /** Persistent right-hand context: `[chatting with: bob (UNVERIFIED)] [timer: 1h]`
   * (spec ). Never fades; null clears it. App-generated text only. */
  setChatContext(text: string | null): void {
    this.statusContextEl.textContent = text ?? "";
  }

  // ----- transcript echo + delivery ticks ------------------------------------

  /** Follow /settings timestamps for the echo of a message you send, so the
   * live line agrees with the same line replayed by renderer.ownMessage. */
  setMessageTimestamps(enabled: boolean): void {
    this.messageTimestamps = enabled;
  }

  /** Adopt the renderer's day-divider state, so a message sent after midnight
   * opens the new day here exactly as a received one does through the
   * renderer. Set once by main.ts, which owns both objects. */
  setDayMarker(marker: DayMarker): void {
    this.dayMarker = marker;
  }

  /** Echo a submitted line into the transcript and remember its row, so a
   * following confirmSent()/rejectSent() can pin a tick to it. Commands render
   * fully dim; message text renders bright after a dim `> ` so conversations
   * stand out from command chatter. The marker is registered in the write
   * callback (xterm.write is asynchronous) one row above the cursor. */
  echoInput(line: string, kind: EchoKind = "command"): void {
    if (kind === "message") {
      // Before the echo is written, so the divider lands above it: both writes
      // go to the same terminal, whose write queue preserves their order. A
      // command echo is not part of the conversation and never dates it.
      this.dayMarker?.markMessageDay();
    }
    const stamp =
      kind === "message" && this.messageTimestamps ? `${DIM}${this.timestamp()}${RESET} ` : "";
    // The shell already refuses control characters, but this line is written
    // straight into the terminal, so it is cleaned here as well.
    const clean = sanitizeText(line);
    const rendered =
      kind === "message" ? `${stamp}${DIM}> ${RESET}${clean}` : `${DIM}> ${clean}${RESET}`;
    if (kind !== "message") {
      // A command echo never carries a tick, and must not take over the row a
      // message still in flight will pin its tick to.
      this.transcript.write(`${rendered}\r\n`);
      return;
    }
    this.transcript.write(`${rendered}\r\n`, () => {
      const marker = this.transcript.registerMarker(-1) ?? null;
      this.lastSentMarker = marker;
      if (marker !== null) {
        this.markers.push(marker);
      }
    });
  }

  /** Pin a delivered tick at the right edge of the most recently echoed line. */
  confirmSent(): void {
    this.tick("✓", "tick");
  }

  /** Pin a failed tick at the right edge of the most recently echoed line.
   * The reason is left to the transcript/status the executor already emitted,
   * so this only marks the row - keeping the UiChrome contract argument-free. */
  rejectSent(): void {
    this.tick("✗", "tick tick-fail");
  }

  private tick(glyph: string, className: string): void {
    // xterm parses writes asynchronously and runs write callbacks in order, so
    // queueing the tick behind an empty write lets the echo's own callback
    // record its row first. Read now, a fast failure would still see the
    // previous line's marker, or none.
    this.transcript.write("", () => {
      const marker = this.lastSentMarker;
      if (marker === null || marker.line < 0) {
        return; // nothing to anchor to (e.g. the row scrolled out of scrollback)
      }
      const spec: TickSpec = { marker, glyph, className, decoration: null };
      this.ticks.push(spec);
      this.pinTick(spec);
    });
  }

  /** Register (or re-register) a tick's decoration at the CURRENT right edge.
   * A decoration's column x is read once at creation and can't be mutated, so
   * this is also the re-pin path used by reflowDecorations after a resize. */
  private pinTick(spec: TickSpec): void {
    if (spec.marker.line < 0) {
      return; // row scrolled out of scrollback since it was echoed
    }
    const decoration = this.transcript.registerDecoration({
      marker: spec.marker,
      x: Math.max(0, this.transcript.cols - 1),
      width: 1,
    });
    if (decoration === undefined) {
      return;
    }
    spec.decoration = decoration;
    decoration.onRender((el) => {
      // onRender may fire repeatedly (scroll/resize); these ops are idempotent.
      // ADD our classes rather than replacing className - xterm's own decoration
      // class carries `position: absolute`, which anchors the glyph to the cell.
      el.textContent = spec.glyph;
      for (const cls of spec.className.split(" ")) {
        el.classList.add(cls);
      }
    });
  }

  /** Re-pin every delivery tick to the right edge after the terminal reflows,
   * and every copy button to wherever its line now ends.
   * fit() on resize changes the column count, but each decoration's x was fixed
   * at the old cols-1, so the ticks would otherwise drift inward from the edge
   * (and be wrong from the very first fit if the terminal opened at a default
   * width). Disposing and re-registering against the retained markers is cheap
   * (ticks are few) and idempotent; markers scrolled out of view are skipped by
   * pinTick. Wired to the ResizeObserver/refit path in main.ts. */
  reflowDecorations(): void {
    for (const spec of this.ticks) {
      spec.decoration?.dispose();
      spec.decoration = null;
      this.pinTick(spec);
    }
    for (const spec of this.copies) {
      this.pinCopy(spec);
    }
  }

  // ----- copy buttons -----------------------------------------------------------

  /** Pin a copy button beside the line the renderer just printed
   * (renderer.CopySink). Whether it fits beside the line is settled now, from
   * the line's width, while the line is still queued: a row reserved under it
   * has to be written in sequence with it, or it would land after whatever
   * prints next. The anchoring waits for the write, like echoInput's marker. */
  offerCopy(value: string, label: string, cells: number): void {
    const ownRow = needsOwnRow(cells, this.transcript.cols);
    if (ownRow) {
      this.transcript.write("\r\n");
    }
    const epoch = this.copyEpoch;
    this.transcript.write("", () => {
      if (epoch !== this.copyEpoch) {
        return; // withdrawn (a lock, a screen clear) before the line was written
      }
      const buffer = this.transcript.buffer.active;
      const cursor = buffer.baseY + buffer.cursorY;
      const first = firstRowOf(buffer, cursor - (ownRow ? 2 : 1));
      const spec: CopySpec = {
        value,
        label,
        start: this.transcript.registerMarker(first - cursor),
        spare: ownRow ? this.transcript.registerMarker(-1) : null,
        placement: null,
        decoration: null,
      };
      this.copies.push(spec);
      this.pinCopy(spec);
    });
  }

  /** Remove every copy button. The executor calls this whenever the store
   * locks - /lock, the idle auto-lock, /logout, /wipe - so no button outlives
   * the unlocked session that printed it, and a screen clear does it too. */
  withdrawCopies(): void {
    this.copyEpoch += 1;
    for (const spec of this.copies) {
      spec.decoration?.dispose();
      spec.placement?.dispose();
      spec.start.dispose();
      spec.spare?.dispose();
    }
    this.copies.length = 0;
  }

  /** Place (or re-place) a copy button for its line as laid out now. Disposes
   * the previous placement first, so this is also the reflow path. */
  private pinCopy(spec: CopySpec): void {
    spec.decoration?.dispose();
    spec.decoration = null;
    spec.placement?.dispose();
    spec.placement = null;
    if (spec.start.line < 0) {
      return; // the line scrolled out of scrollback
    }
    const buffer = this.transcript.buffer.active;
    const place = placeCopyButton(
      buffer,
      spec.start.line,
      spec.spare?.line ?? null,
      this.transcript.cols,
      spec.value,
    );
    if (place === null) {
      return; // no room beside the line and no row reserved under it
    }
    const marker = this.transcript.registerMarker(place.row - (buffer.baseY + buffer.cursorY));
    const decoration = this.transcript.registerDecoration({ marker, x: place.x, width: COPY_CELLS });
    if (decoration === undefined) {
      marker.dispose();
      return;
    }
    spec.placement = marker;
    spec.decoration = decoration;
    decoration.onRender((el) => {
      // onRender fires on every refresh of the same element: build it once.
      if (el.childElementCount === 0) {
        el.appendChild(this.copyButton(spec));
      }
    });
  }

  private copyButton(spec: CopySpec): HTMLButtonElement {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "copy-button";
    button.textContent = COPY_TEXT;
    button.title = `Copy ${spec.label}`;
    button.setAttribute("aria-label", `Copy ${spec.label}`);
    // xterm starts a text selection on mousedown anywhere over its screen,
    // clearing any selection already made; neither belongs under a button.
    button.addEventListener("mousedown", (e) => {
      e.stopPropagation();
    });
    button.addEventListener("click", () => {
      void this.copy(spec);
    });
    return button;
  }

  /** Put a button's value on the clipboard and say what happened. Where the
   * page may not write it - plain http is not a secure context, and a browser
   * can refuse - the value is selected on screen instead, to copy by hand.
   * Typing goes back to the command line either way. */
  private async copy(spec: CopySpec): Promise<void> {
    const host = typeof navigator === "undefined" ? undefined : navigator;
    if (await writeClipboard(spec.value, host)) {
      this.status("success", `${spec.label} copied to the clipboard.`);
      this.input?.focus();
    } else {
      this.selectValue(spec);
      this.status(
        "warning",
        `Your browser did not allow copying here. The ${spec.label} is selected instead, so copy it from the screen.`,
      );
      // Focus stays with the transcript holding the selection: on the command
      // line, the Ctrl+C meant to copy it would cancel the line instead.
      this.transcript.focus();
    }
  }

  private selectValue(spec: CopySpec): void {
    if (spec.start.line < 0) {
      return;
    }
    const at = locateValue(
      this.transcript.buffer.active,
      spec.start.line,
      this.transcript.cols,
      spec.value,
    );
    if (at !== null) {
      this.transcript.select(at.col, at.row, spec.value.length);
    }
  }

  // ----- autosuggest dropdown -------------------------------------------------

  /** Called on a suggestion row pick (click or Enter/Tab via the nav seam);
   * wired by main.ts to fill the shell's input buffer. */
  setOnPick(cb: (text: string) => void): void {
    this.onPickCb = cb;
  }

  /** Render the dropdown for the current input, or hide it when there is
   * nothing to show. After an Esc close, stays hidden until the input changes. */
  showSuggestions(words: readonly string[], forInput = ""): void {
    this.lastInput = forInput;
    if (this.suppressedFor !== null) {
      if (this.suppressedFor === forInput) {
        this.render([]);
        return;
      }
      this.suppressedFor = null;
    }
    this.render(words);
  }

  hideSuggestions(): void {
    this.render([]);
  }

  private render(words: readonly string[]): void {
    this.words = words;
    this.activeIndex = -1;
    this.clearChildren(this.suggestEl);
    if (words.length === 0) {
      this.suggestEl.classList.remove("open");
      return;
    }
    for (const word of words) {
      const row = document.createElement("div");
      row.className = "suggestion";
      const name = document.createElement("span");
      name.className = "suggestion-name";
      name.textContent = word;
      row.appendChild(name);
      const key = word.slice(1);
      if (isCommandWord(key)) {
        const args = COMMAND_USAGE[key].slice(word.length);
        if (args.length > 0) {
          const hint = document.createElement("span");
          hint.className = "suggestion-hint";
          hint.textContent = args;
          row.appendChild(hint);
        }
      }
      // pointerdown (not click) + preventDefault keeps focus on the input
      // terminal while the pick lands in its buffer.
      row.addEventListener("pointerdown", (e) => {
        e.preventDefault();
        // Closed first: the pick refills the input, which may open a fresh
        // list (the command's subcommands) that closing afterwards would hide.
        this.render([]);
        this.onPickCb?.(`${word} `);
      });
      this.suggestEl.appendChild(row);
    }
    this.suggestEl.classList.add("open");
  }

  // SuggestionNav (driven by the shell's arrow/Enter/Tab/Esc routing) ---------

  isOpen(): boolean {
    return this.suggestEl.classList.contains("open");
  }

  move(delta: 1 | -1): void {
    if (this.words.length === 0) {
      return;
    }
    const len = this.words.length;
    this.activeIndex =
      this.activeIndex === -1
        ? delta === 1
          ? 0
          : len - 1
        : (this.activeIndex + delta + len) % len;
    const rows = this.suggestEl.children;
    for (let i = 0; i < rows.length; i += 1) {
      const row = rows[i];
      if (row !== undefined) {
        row.classList.toggle("active", i === this.activeIndex);
        if (i === this.activeIndex) {
          row.scrollIntoView({ block: "nearest" });
        }
      }
    }
  }

  /** The highlighted completion (with a trailing space), or null when no row
   * has been navigated to - Enter then submits the typed line as usual. */
  accept(): string | null {
    const word = this.activeIndex === -1 ? undefined : this.words[this.activeIndex];
    if (word === undefined) {
      return null;
    }
    this.render([]);
    return `${word} `;
  }

  /** Esc: hide and stay hidden until the input buffer changes. */
  close(): void {
    this.suppressedFor = this.lastInput;
    this.render([]);
  }

  // ----- atmosphere layers ----------------------------------------------------

  /** Toggle the CSS-driven visual layers (emblem medallion, scanlines,
   * vignette, footer dock) via body classes. Persisted by the executor in the
   * unencrypted display prefs so the choice applies before unlock too. */
  applyTheme(theme: ThemePrefs): void {
    applyThemeClasses(theme);
  }

  /** Drive the medallion's animation state: paused when idle, a slow 9s spin
   * while a session is live, and the fast spin + pulse ring while something
   * awaits acknowledgement. The alert state keeps is-playing set - is-tx only
   * shortens the animation, so it must also be running. */
  setEmblemState(state: EmblemState): void {
    document.body.classList.toggle("is-playing", state !== "idle");
    document.body.classList.toggle("is-tx", state === "alert");
  }

  /** Apply a resolved color scheme: the five slot values become CSS custom
   * properties on :root (everything in style.css derives from them), and both
   * terminals get matching xterm themes - transparent backgrounds preserved so
   * the atmosphere layers keep showing through, transcript cursor kept
   * invisible, ANSI overrides applied for light schemes. */
  applyScheme(scheme: ResolvedScheme): void {
    applySchemeVars(scheme);

    const shared = terminalTheme(scheme);
    this.transcript.options.theme = { ...shared, cursor: `${scheme.background}00` };
    if (this.input !== null) {
      this.input.options.theme = shared;
    }
  }

  /** Select which glyph the medallion shows (the ring framing is shared). */
  applyEmblem(name: EmblemName): void {
    applyEmblemClass(name);
  }

  /** The transcript's current width in cells, so laid-out output (/help) fits
   * the screen it lands on. Follows every refit, since xterm updates cols as
   * part of resize. */
  columns(): number {
    return this.transcript.cols;
  }

  // ----- fonts and accessibility ----------------------------------------------

  /** Register the callback that re-fits both terminals. Wired by main.ts, which
   * owns the FitAddon instances. Anything here that changes cell metrics has to
   * call it, or `cols` keeps a value measured against the previous face and
   * long lines start wrapping outside the visible area. */
  setRefit(refit: () => void): void {
    this.refitCb = refit;
  }

  /** Apply the text metrics everywhere: the DOM custom properties and both
   * xterm instances. Face, size, letter spacing and line height all move the
   * cell box, so this always ends in a re-fit; skipping it would leave `cols`
   * measured against the previous metrics and start wrapping long lines outside
   * the visible area. */
  applyTextStyle(style: TextStyle): void {
    applyTextVars(style);
    const options = {
      fontFamily: FONT_STACKS[style.font],
      fontSize: clampFontSize(style.fontSize),
      letterSpacing: clampLetterSpacing(style.letterSpacing),
      lineHeight: clampLineHeight(style.lineHeight),
    };
    Object.assign(this.transcript.options, options);
    if (this.input !== null) {
      Object.assign(this.input.options, options);
    }
    this.refitCb?.();
  }

  // ----- desktop notifications -------------------------------------------------

  /** Ask for notification permission, reporting honestly what came back. The
   * browser only shows its prompt in response to a user gesture, which
   * /settings notify is, so this is the one place it can be asked. */
  async requestNotifyPermission(): Promise<"granted" | "denied" | "unsupported"> {
    if (typeof Notification === "undefined") {
      return "unsupported";
    }
    if (Notification.permission === "granted") {
      return "granted";
    }
    if (Notification.permission === "denied") {
      // Already refused at the browser level: asking again does nothing, and
      // pretending otherwise would leave the user waiting for a prompt that
      // will never appear.
      return "denied";
    }
    return (await Notification.requestPermission()) === "granted" ? "granted" : "denied";
  }

  /** Say only that a message arrived. No sender, no alias, no text.
   *
   * The notification leaves the browser for the operating system, which may log
   * it, mirror it to a paired device, or paint it on a lock screen. None of
   * that is under this app's control, so nothing worth protecting goes into it.
   * Skipped entirely while the tab is focused, where the transcript has already
   * shown the message. */
  notifyMessage(): void {
    if (typeof Notification === "undefined" || Notification.permission !== "granted") {
      return;
    }
    if (typeof document !== "undefined" && !document.hidden) {
      return;
    }
    try {
      // `tag` collapses a burst into one entry rather than stacking a row per
      // message, which would itself leak how much traffic arrived.
      new Notification("Meridian Edge", {
        body: "New message.",
        tag: "meridian-edge-message",
      });
    } catch {
      // Some platforms throw for notifications outside a service worker.
      // A missing notification is not worth surfacing as an error.
    }
  }

  /** Apply the accessibility switches. xterm's screenReaderMode maintains its
   * own ARIA live region mirroring the terminal, which is the only way a screen
   * reader can follow canvas-free terminal output; it is off by default for the
   * render cost, not for any exposure reason (the same text is already in the
   * DOM as cells). */
  applyAccessibility(prefs: AccessibilityPrefs): void {
    applyAccessibilityClasses(prefs);
    this.transcript.options.screenReaderMode = prefs.screenReader;
    if (this.input !== null) {
      this.input.options.screenReaderMode = prefs.screenReader;
    }
  }

  // ----- screen clear ---------------------------------------------------------

  /** /clr and Ctrl+L: wipe the transcript, its tick decorations and copy
   * buttons, the strip, and the discarded-notice panel (the only way to dismiss
   * it, so a screen clear genuinely resets what is on screen).
   * `announce` (default true) posts a "Screen cleared." status; the conversation
   * redraw after a /delete passes false so the wipe is silent before it reprints. */
  clearScreen(announce = true): void {
    this.withdrawCopies();
    // The buffer work waits its turn in xterm's write queue. clear() itself is
    // immediate, while writes already issued (the echo of the /clr that asked
    // for this, say) are still pending and would land on the cleared screen;
    // queued, it also runs after the callbacks of those writes, so no echo can
    // re-arm a tick marker on a row that is about to vanish.
    this.transcript.write("", () => {
      for (const spec of this.ticks) {
        spec.decoration?.dispose();
      }
      for (const marker of this.markers) {
        marker.dispose();
      }
      this.ticks.length = 0;
      this.markers.length = 0;
      this.lastSentMarker = null;
      this.transcript.clear();
    });
    // The dividers went with it. Ctrl+L reaches here without passing through
    // the executor, so this is the only place that catches every wipe.
    this.dayMarker?.resetMessageDay();
    this.clearChildren(this.discardedListEl);
    this.discardedTotal = 0;
    this.discardedCountEl.textContent = "0";
    this.sidePanelEl.classList.remove("open");
    if (announce) {
      this.status("info", "Screen cleared.");
    }
  }

  private timestamp(): string {
    const d = this.now();
    const pad = (n: number): string => n.toString().padStart(2, "0");
    return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  }

  private clearChildren(el: HTMLElement): void {
    while (el.firstChild !== null) {
      el.removeChild(el.firstChild);
    }
  }
}

function requireEl(id: string): HTMLElement {
  const el = document.getElementById(id);
  if (el === null) {
    throw new Error(`missing #${id} in the page shell`);
  }
  return el;
}
