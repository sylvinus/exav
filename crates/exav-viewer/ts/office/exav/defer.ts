/** `step` after the messages that are waiting: a message to itself runs after those. */
export function createDefer(): (step: () => void) => void {
  const channel = new MessageChannel();
  let next: (() => void) | null = null;
  channel.port1.onmessage = () => {
    const step = next;
    next = null;
    step?.();
  };
  return (step) => {
    next = step;
    channel.port2.postMessage(null);
  };
}
