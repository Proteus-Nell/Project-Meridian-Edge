// Contact management: /add (which doubles as accepting a held contact
// request) and the /contacts listing. Aliases are local-only; the
// server never learns them.

import { formatUid } from "../parser";
import type { RemoveTarget } from "../parser";
import {
  findContactByUid,
  pinKey,
  refreshChatContext,
  refreshEmblemState,
  resolveContact,
  saveContacts,
} from "./context";
import type { ExecutorInternals } from "./context";
import { formatDuration } from "./format";
import { favouriteMark, normalizeContact, sortContacts } from "./records";
import type { Contact, PendingRequest } from "./records";
import { loadGroups } from "./groups";
import { recordMessage } from "./messaging";
import { renderHome } from "./views";

export async function doAdd(
  x: ExecutorInternals,
  uid: string,
  alias: string | undefined,
): Promise<void> {
  if (!x.store.isUnlocked()) {
    x.renderer.error("E403");
    return;
  }
  const name = alias ?? uid;
  // Contacts are keyed by alias: adding under a name another UID already uses
  // would silently replace that contact, pinned key and all.
  const clash = x.contacts.get(name);
  if (clash !== undefined && clash.uid !== uid) {
    x.renderer.error("E510", name);
    return;
  }
  const existing = findContactByUid(x, uid);
  const contact = normalizeContact({
    uid,
    alias: name,
    ik: existing?.ik ?? null,
    verified: existing?.verified,
    keyChangeBlocked: existing?.keyChangeBlocked,
    // Carried over, or a re-add would quietly switch disappearing messages off
    // for both sides on the next send.
    timerSeconds: existing?.timerSeconds,
    favourite: existing?.favourite,
  });
  if (existing !== null) {
    x.contacts.delete(existing.alias);
  }
  x.contacts.set(name, contact);
  if (x.active?.uid === uid) {
    // Re-adding the focused contact under a new alias renames the open chat.
    x.active = contact;
    x.shell.setPrompt(`[${name}] > `);
    refreshChatContext(x);
  }

  const pending = await x.store.getJson<PendingRequest>(`pending/${uid}`);
  if (pending !== null) {
    // Accepting a held first-contact message: promote its session
    // and show the message that was queued behind the request line.
    await x.withSessionLock(() => x.store.putJson(`session/${uid}`, pending.session));
    // Shown under the sender's clock where they gave one (already clamped when
    // the request was held), while the disappearing timer still counts from
    // when this device got it.
    const at = { ts: pending.sentAt ?? pending.receivedAt, receivedAt: pending.receivedAt };
    if (pending.text !== null) {
      await recordMessage(x, uid, "in", pending.text, at, pending.mid ?? null);
    }
    await x.store.deleteKey(`pending/${uid}`);
    x.contacts.set(name, pinKey(x, contact, pending.senderIk));
    await saveContacts(x);
    await refreshEmblemState(x); // the held request is resolved
    x.renderer.event("success", `Added contact ${name} (${formatUid(uid)}).`);
    // The same instant recordMessage just stored it under, so the held line and
    // the one a later view rebuild prints agree.
    if (pending.text !== null) {
      x.renderer.peerMessage(name, pending.text, at.ts);
    }
    if (pending.session.reducedFs) {
      x.renderer.event(
        "warning",
        "This session has reduced forward secrecy, because no one-time prekey was used.",
      );
    }
    return;
  }
  await saveContacts(x);
  await refreshEmblemState(x); // a group member may just have become reachable
  x.renderer.event(
    "success",
    `Added contact ${name} (${formatUid(uid)}). The alias is local only.`,
  );
}

/** `/contacts`: list every saved contact with its alias, full UID, and trust
 * state, plus any saved contact-request UIDs still awaiting /add. A plain
 * informational listing (like /keys status); it does not switch views. */
export async function doContacts(x: ExecutorInternals): Promise<void> {
  if (!x.store.isUnlocked()) {
    x.renderer.event("warning", "Contacts are kept in the encrypted store. Please run /login first.");
    return;
  }
  const contacts = sortContacts([...x.contacts.values()]);
  if (contacts.length === 0) {
    x.renderer.event("info", "No contacts yet. Run /add <uid> [alias] to add one.");
  } else {
    x.renderer.event("info", `Contacts (${contacts.length}):`);
    const width = Math.max(...contacts.map((c) => c.alias.length));
    for (const contact of contacts) {
      const flags = [
        contact.verified ? "verified" : "UNVERIFIED",
        contact.keyChangeBlocked ? "KEY CHANGED (/ack)" : "",
        contact.timerSeconds === null ? "" : `timer ${formatDuration(contact.timerSeconds)}`,
      ]
        .filter((s) => s.length > 0)
        .join(" · ");
      x.renderer.plain(
        `  ${favouriteMark(contact)} ${contact.alias.padEnd(width)}  ${formatUid(contact.uid)}  ${flags}`,
      );
    }
  }
  const pending = await x.store.listKeys("pending/");
  if (pending.length > 0) {
    x.renderer.event("info", `Contact requests (${pending.length}). Run /add to accept:`);
    for (const key of pending) {
      const uid = key.slice("pending/".length);
      x.renderer.plain(`  ${formatUid(uid)}`);
    }
  }
}

/** `/remove <alias|uid|all> [purge]`: remove a contact locally. Ends the
 * relationship - deletes the contact entry and tears down the ratchet
 * session, so a later message from them arrives as a fresh contact request -
 * and drops any held request and unread mark. Message history is KEPT unless
 * `purge` is given, which also deletes msg/<uid> (irreversible; browser
 * deletion is not forensic erasure). `all` clears every contact and
 * confirms first. Nothing is signalled to the peer; removal is purely local. */
export async function doRemove(
  x: ExecutorInternals,
  target: RemoveTarget,
  purge: boolean,
): Promise<void> {
  if (!x.store.isUnlocked()) {
    x.renderer.error("E403");
    return;
  }
  if (target.kind === "all") {
    await removeAllContacts(x, purge);
    return;
  }
  const contact = resolveContact(x, target.value);
  if (contact === null) {
    x.renderer.error("E501", target.value);
    return;
  }
  x.contacts.delete(contact.alias);
  await forgetContact(x, contact, purge);
  await saveContacts(x);
  if (x.active?.uid === contact.uid) {
    goHomeAfterRemoval(x);
  } else if (x.previousView?.kind === "chat" && x.previousView.uid === contact.uid) {
    x.previousView = null; // the remembered screen is gone
  }
  await refreshEmblemState(x);
  x.renderer.event(
    "success",
    purge
      ? `Removed ${contact.alias} (${formatUid(contact.uid)}) and its message history.`
      : `Removed ${contact.alias} (${formatUid(contact.uid)}). Message history was kept; add 'purge' to delete it too.`,
  );
  await warnStaleGroupMemberships(x, [contact]);
}

async function removeAllContacts(x: ExecutorInternals, purge: boolean): Promise<void> {
  const count = x.contacts.size;
  if (count === 0) {
    x.renderer.event("info", "There are no contacts to remove.");
    return;
  }
  const suffix = purge ? " and their message history" : "";
  const answer = await x.shell.readLine(`remove ALL ${count} contact(s)${suffix}? (yes/NO): `);
  if (answer === null || answer.trim().toLowerCase() !== "yes") {
    x.renderer.event("info", "Removal cancelled. Nothing was changed.");
    return;
  }
  const removed = [...x.contacts.values()];
  for (const contact of removed) {
    await forgetContact(x, contact, purge);
  }
  x.contacts.clear();
  x.unread.clear();
  await saveContacts(x);
  goHomeAfterRemoval(x);
  await refreshEmblemState(x);
  x.renderer.event("success", `Removed all ${count} contact(s)${suffix}.`);
  await warnStaleGroupMemberships(x, removed);
}

/** Tear down a single contact's stored side artifacts: the ratchet session,
 * any held request, its unread mark, and (only when `purge`) its at-rest
 * message history. Does not touch the contacts map - the caller owns that. */
async function forgetContact(
  x: ExecutorInternals,
  contact: Contact,
  purge: boolean,
): Promise<void> {
  // Under the session lock, so a receive already decrypting with this session
  // cannot write it back after the deletion and resurrect it.
  await x.withSessionLock(() => x.store.deleteKey(`session/${contact.uid}`));
  await x.store.deleteKey(`pending/${contact.uid}`);
  x.unread.delete(contact.uid);
  if (purge) {
    for (const key of await x.store.listKeys(`msg/${contact.uid}/`)) {
      await x.store.deleteKey(key);
    }
  }
}

/** Warn when a just-removed contact is still in a group's roster.
 *
 * /remove is documented as purely local, and group membership is not: it is
 * a group-wide change that has to be announced to every member (see
 * doGroupRemove in group-commands.ts), so /remove must not reach into a
 * roster and edit it behind the group's back. The best it can do is say so,
 * naming the groups that still list the uid and pointing at the command that
 * actually removes them there. Single removals name the groups; `/remove
 * all` only totals them, since listing every (contact, group) pair for a
 * mass removal would be noise, not information. */
async function warnStaleGroupMemberships(
  x: ExecutorInternals,
  removed: readonly Contact[],
): Promise<void> {
  const removedUids = new Set(removed.map((c) => c.uid));
  const stale = (await loadGroups(x)).filter((g) => g.members.some((uid) => removedUids.has(uid)));
  if (stale.length === 0) {
    return;
  }
  const [contact, ...rest] = removed;
  if (contact !== undefined && rest.length === 0) {
    x.renderer.event(
      "warning",
      `${contact.alias} is still listed in ${stale.length} group(s): ${stale.map((g) => g.name).join(", ")}. Run /group remove <name> ${contact.uid} for each one, or they will show up as an unreachable member on the next send.`,
    );
    return;
  }
  x.renderer.event(
    "warning",
    `${stale.length} group(s) still list one or more of the removed contacts. Run /group remove <name> <uid> for each stale member, or they will show up as unreachable on the next send.`,
  );
}

/** Return to the home dashboard after the focused (or every) contact was
 * removed: the conversation it showed no longer exists. Clears a focused group
 * too, so the "> " prompt never hides a group that typed lines still go to. */
function goHomeAfterRemoval(x: ExecutorInternals): void {
  x.active = null;
  x.activeGroup = null;
  x.previousView = null;
  x.shell.setPrompt("> ");
  refreshChatContext(x);
  x.enqueueRender((stale) => renderHome(x, stale));
}

/** `/favourite <alias|uid> [off]`: pin a contact to the top of every listing,
 * or unpin it. Purely a local sort preference - it lives in the encrypted
 * contact record beside the alias, is never transmitted, and the contact is
 * never told. */
export async function doFavourite(
  x: ExecutorInternals,
  target: string,
  on: boolean,
): Promise<void> {
  if (!x.store.isUnlocked()) {
    x.renderer.error("E403");
    return;
  }
  const contact = resolveContact(x, target);
  if (contact === null) {
    x.renderer.error("E501", target);
    return;
  }
  if (contact.favourite === on) {
    x.renderer.event(
      "info",
      on
        ? `${contact.alias} is already a favourite.`
        : `${contact.alias} is not a favourite.`,
    );
    return;
  }
  x.contacts.set(contact.alias, { ...contact, favourite: on });
  await saveContacts(x);
  // The home dashboard is the listing this reorders; refresh it if it is what
  // the transcript is showing (not a one-to-one chat, and not a group either).
  if (x.active === null && x.activeGroup === null) {
    x.enqueueRender((stale) => renderHome(x, stale));
  }
  x.renderer.event(
    "success",
    on
      ? `${contact.alias} favourited. They now sit at the top of your contact list.`
      : `${contact.alias} unfavourited.`,
  );
}

/** `/rename <alias|uid> <new-alias>`: give a contact a new local alias.
 * Aliases never leave the device. Rekeys the contacts map; message history is
 * stored by UID, so it is unaffected. Rejects a name already used by another
 * contact. */
export async function doRename(
  x: ExecutorInternals,
  target: string,
  newAlias: string,
): Promise<void> {
  if (!x.store.isUnlocked()) {
    x.renderer.error("E403");
    return;
  }
  const contact = resolveContact(x, target);
  if (contact === null) {
    x.renderer.error("E501", target);
    return;
  }
  if (contact.alias === newAlias) {
    x.renderer.event("info", `${contact.alias} already goes by that name.`);
    return;
  }
  const clash = x.contacts.get(newAlias);
  if (clash !== undefined && clash.uid !== contact.uid) {
    x.renderer.error("E510", newAlias);
    return;
  }
  const oldAlias = contact.alias;
  const renamed: Contact = { ...contact, alias: newAlias };
  x.contacts.delete(oldAlias);
  x.contacts.set(newAlias, renamed);
  await saveContacts(x);
  if (x.active?.uid === contact.uid) {
    x.active = renamed;
    x.shell.setPrompt(`[${newAlias}] > `);
  }
  refreshChatContext(x);
  x.renderer.event("success", `Renamed ${oldAlias} to ${newAlias}.`);
}
