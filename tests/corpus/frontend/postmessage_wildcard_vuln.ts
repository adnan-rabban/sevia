export function notifyParent(tokenPayload: { state: string }) {
  const target = window.parent;
  if (target) {
    target.postMessage(tokenPayload, "*");
  }
}
