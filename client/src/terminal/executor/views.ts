// Transcript views: the focused conversation view /chat switches
// into, the home dashboard /home returns to, the /return toggle between
// them, and the /contacts listing. xterm is append-only, so "removing" a
// line from a view always means clearing the screen and reprinting what
// remains; every rebuild here runs on the executor's render lane.

import { formatUid } from "../parser";
import {
  currentViewRef,
  findContactByUid,
  refreshChatContext,
} from "./context";
import type { ExecutorInternals } from "./context";
import { formatDuration } from "./format";
import { favouriteMark, sortContacts } from "./records";
import type { StoredMessage } from "./records";
import { loadGroup, loadGroups, rosterDigest } from "./groups";
import type { Group } from "./groups";
import { loadGroupHistory } from "./group-commands";

/** Rebuild the transcript as the focused conversation view: clear the screen
 * and reprint only the active conversation's stored history, oldest first.
 * This is what /chat switches into and what a /delete redraws, so a deleted
 * line actually disappears rather than lingering in an interleaved log.
 * No-op when nothing is active or the store is locked, and abandoned when the
 * focus moved, the store locked, or (`stale`, from the render lane) the user
 * typed something while the history was being read: painting then would put
 * the wrong conversation on screen or wipe the line just echoed. */
export async function renderActiveConversation(
  x: ExecutorInternals,
  stale?: () => boolean,
): Promise<void> {
  if (x.active === null || !x.store.isUnlocked()) {
    return;
  }
  const uid = x.active.uid;
  const records: StoredMessage[] = [];
  for (const key of await x.store.listKeys(`msg/${uid}/`)) {
    const record = await x.store.getJson<StoredMessage>(key);
    if (record !== null) {
      records.push(record);
    }
  }
  if (
    stale?.() === true ||
    x.active?.uid !== uid ||
    x.activeGroup !== null ||
    !x.store.isUnlocked()
  ) {
    return;
  }
  const contact = findContactByUid(x, uid) ?? x.active;
  records.sort((a, b) => a.ts - b.ts);
  x.chrome.clearScreen(false); // silent wipe before reprinting
  x.renderer.resetMessageDay(); // the dividers went with it; date the first line again
  const trust = contact.verified ? "verified" : "UNVERIFIED";
  const timer =
    contact.timerSeconds === null ? "" : ` · timer ${formatDuration(contact.timerSeconds)}`;
  x.renderer.divider(`-- conversation with ${contact.alias} (${trust})${timer} --`);
  if (records.length === 0) {
    x.renderer.plain("  (No messages yet. Type to send the first one, or /home to go back.)");
  }
  for (const record of records) {
    // The record's own `ts`, not the moment of the rebuild: a /delete redraw
    // must not restamp the whole conversation with the time it was redrawn.
    if (record.dir === "in") {
      x.renderer.peerMessage(contact.alias, record.text, record.ts);
    } else {
      x.renderer.ownMessage(record.text, record.ts);
    }
  }
  if (contact.keyChangeBlocked) {
    x.renderer.event(
      "security",
      `Sending to ${contact.alias} is blocked by an unacknowledged key change. Run /ack ${contact.alias}, then /verify and /verified to resume.`,
    );
  }
}

/** Rebuild the transcript as a group conversation: the roster header, then the
 * stored history with each line attributed to its sender. Attribution matters
 * more here than in a one-to-one view, because a group transcript is assembled
 * from N independently authenticated pairwise streams and the sender label is
 * the only thing carrying who said what. */
export async function renderGroupConversation(
  x: ExecutorInternals,
  group: Group,
  stale?: () => boolean,
): Promise<void> {
  if (!x.store.isUnlocked()) {
    return;
  }
  const records = await loadGroupHistory(x, group.gid);
  // Same abandonment rule as the one-to-one view.
  if (
    stale?.() === true ||
    x.activeGroup?.gid !== group.gid ||
    x.active !== null ||
    !x.store.isUnlocked()
  ) {
    return;
  }
  x.chrome.clearScreen(false);
  x.renderer.resetMessageDay();
  x.renderer.divider(
    `-- ${group.name} · ${group.members.length} members · fingerprint ${rosterDigest(group.members)} --`,
  );
  if (records.length === 0) {
    x.renderer.plain("  (No messages yet. Type to send the first one, or /home to go back.)");
  }
  for (const record of records) {
    if (record.dir === "in") {
      x.renderer.peerMessage(`${group.name}/${record.sender}`, record.text, record.ts);
    } else {
      x.renderer.ownMessage(record.text, record.ts);
    }
  }
}

/** Redraw whichever conversation is on screen, one-to-one or group. Used where
 * a display setting changes how a message line is drawn: the transcript is
 * append-only, so the only way such a change reaches lines already printed is
 * to clear and reprint them. The home dashboard carries no message lines, so
 * sitting there is a no-op. */
export async function redrawConversation(x: ExecutorInternals): Promise<void> {
  if (x.activeGroup !== null) {
    await renderGroupConversation(x, x.activeGroup);
    return;
  }
  if (x.active !== null) {
    await renderActiveConversation(x);
  }
}

/** Rebuild the transcript as the home view: the dashboard of every
 * conversation (the "everything else" that /chat hides and /home brings
 * back). Lists contacts with their trust, unread count, timer and any
 * key-change block, plus held contact requests. Falls back to a minimal
 * screen while locked/logged out. No untrusted markup: plain sanitized text
 * only. Everything is read before the screen is cleared, and the rebuild is
 * abandoned if the view changed or the store locked during those reads. */
export async function renderHome(x: ExecutorInternals, stale?: () => boolean): Promise<void> {
  if (x.identity === null || !x.store.isUnlocked()) {
    x.chrome.clearScreen(false);
    x.renderer.resetMessageDay();
    x.renderer.divider("-- home --");
    x.renderer.plain("  Locked. Run /login to unlock, or /register to create an identity.");
    return;
  }
  const groups = await loadGroups(x);
  const pending = await x.store.listKeys("pending/");
  if (
    stale?.() === true ||
    x.active !== null ||
    x.activeGroup !== null ||
    x.identity === null ||
    !x.store.isUnlocked()
  ) {
    return;
  }
  x.chrome.clearScreen(false);
  x.renderer.resetMessageDay();
  x.renderer.divider("-- home --");
  // Favourites first (/favourite), then alphabetical - the same order /contacts
  // prints, with a leading '*' marking the pinned ones.
  const contacts = sortContacts([...x.contacts.values()]);
  if (contacts.length === 0) {
    x.renderer.plain("  No contacts yet. Run /add <uid> [alias] to add one.");
  } else {
    x.renderer.plain("  contacts:");
    const width = Math.max(...contacts.map((c) => c.alias.length));
    for (const contact of contacts) {
      const unread = x.unread.get(contact.uid) ?? 0;
      const flags = [
        contact.verified ? "verified" : "UNVERIFIED",
        unread > 0 ? `${unread} unread` : "",
        contact.keyChangeBlocked ? "KEY CHANGED (/ack)" : "",
        contact.timerSeconds === null ? "" : `timer ${formatDuration(contact.timerSeconds)}`,
      ]
        .filter((s) => s.length > 0)
        .join(" · ");
      x.renderer.plain(`  ${favouriteMark(contact)} ${contact.alias.padEnd(width)}  ${flags}`);
    }
  }
  if (groups.length > 0) {
    x.renderer.plain("");
    x.renderer.plain("  groups:");
    const gwidth = Math.max(...groups.map((g) => g.name.length));
    for (const group of groups) {
      const unread = x.unread.get(group.gid) ?? 0;
      const flags = [
        `${group.members.length} members`,
        group.active ? "" : "left",
        unread > 0 ? `${unread} unread` : "",
      ]
        .filter((s) => s.length > 0)
        .join(" · ");
      x.renderer.plain(`    ${group.name.padEnd(gwidth)}  ${flags}`);
    }
  }
  if (pending.length > 0) {
    x.renderer.plain("");
    x.renderer.plain("  contact requests:");
    for (const key of pending) {
      const uid = key.slice("pending/".length);
      x.renderer.plain(`    ${formatUid(uid)}   /add ${uid} [alias] to accept`);
    }
  }
  x.renderer.plain("");
  x.renderer.divider(
    "  /chat <alias> to open a conversation · /contacts for UIDs · /help for commands",
  );
}

/** Drop whatever conversation is focused and show the home dashboard: no
 * one-to-one chat, no group, the bare "> " prompt, the status-strip context
 * cleared, and a home redraw queued on the render lane.
 *
 * Every path that leaves a conversation goes through here. Clearing `active`
 * and `activeGroup` together is the point: a "> " prompt over a group that is
 * still focused would send the next typed line into that group.
 *
 * @param x - executor state
 * @param forgetPrevious - also drop the /return target, for when the screen it
 *   names no longer exists (a removed contact, a purged group). Defaults to false.
 */
export function focusHome(x: ExecutorInternals, forgetPrevious = false): void {
  x.active = null;
  x.activeGroup = null;
  if (forgetPrevious) {
    x.previousView = null;
  }
  x.shell.setPrompt("> ");
  refreshChatContext(x);
  x.enqueueRender((stale) => renderHome(x, stale));
}

/** `/return`: toggle back to the screen shown before the current one, naming
 * where it went. The two screens swap each call, so /return alternates like
 * a back/forward button. Falls back to home if the remembered conversation's
 * contact, or group, is gone (removed, left, purged, or wiped). */
export async function returnToPreviousView(x: ExecutorInternals): Promise<void> {
  if (x.previousView === null) {
    x.renderer.event("info", "There is no previous screen to return to.");
    return;
  }
  const current = currentViewRef(x);
  const target = x.previousView;
  x.previousView = current; // swap so a second /return comes back here
  if (target.kind === "home") {
    focusHome(x);
    x.renderer.event("info", "Returned to home.");
    return;
  }
  if (target.kind === "group") {
    const group = await loadGroup(x, target.gid);
    if (group === null) {
      focusHome(x, true);
      x.renderer.event("warning", "That group is no longer available, so you are back at home.");
      return;
    }
    x.active = null;
    x.activeGroup = group;
    x.unread.delete(group.gid);
    x.shell.setPrompt(`[${group.name}] > `);
    refreshChatContext(x);
    x.renderer.event("info", `Returned to '${group.name}'.`);
    x.enqueueRender((stale) => renderGroupConversation(x, group, stale));
    return;
  }
  const contact = findContactByUid(x, target.uid);
  if (contact === null) {
    focusHome(x, true);
    x.renderer.event("warning", "That conversation is no longer available, so you are back at home.");
    return;
  }
  x.active = contact;
  x.activeGroup = null;
  x.unread.delete(contact.uid);
  x.shell.setPrompt(`[${contact.alias}] > `);
  refreshChatContext(x);
  x.renderer.event("info", `Returned to the conversation with ${contact.alias}.`);
  x.enqueueRender((stale) => renderActiveConversation(x, stale));
}
