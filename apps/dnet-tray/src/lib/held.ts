/**
 * T269 - the name of the change a refusal says is waiting, so the window can start the approval of the very thing
 * it just asked for. The words are the service's (`dnet_ipc::IpcError::ApprovalRequired`, pinned by a test
 * there). Anything else gives `null`, and the person presses Approve in the list as before.
 */
export function heldId(reason: string): string | null {
  // The words before the service's own carry names other people chose, so the last match is the service's.
  const found = [...reason.matchAll(/waits for approval \(change ([A-Za-z0-9_-]{1,64})\)\. Approve it with/g)];
  return found.at(-1)?.[1] ?? null;
}
