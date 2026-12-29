const notices = new Map<string, string>();
export function notifyOutOfBand({ approvalId, code }: { approvalId: string; code: string }) {
  notices.set(approvalId, code);
}
export function extractOobCode(approval: unknown) {
  const { approvalId } = approval as { approvalId: string };
  const code = notices.get(approvalId);
  if (!code) throw new Error('Missing approval notice');
  notices.delete(approvalId);
  return code;
}
