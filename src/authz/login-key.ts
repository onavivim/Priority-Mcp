/** Case-fold a Priority login for matching. The stored spelling can stay as Priority sent it. */
export function priorityLoginKey(login: string): string {
  return login.normalize('NFC').replaceAll('\u00A0', ' ').trim().toUpperCase();
}
