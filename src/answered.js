// Which sources said something while one request was checked: an answer names a source only when it did. The functions
// that read a source (also from a cache) call answered(); analyze() listens with hearing(), and heard() is what it heard.
import { AsyncLocalStorage } from "node:async_hooks";

const listening = new AsyncLocalStorage();

export const hearing = (check) => listening.run(new Set(), check);
export const heard = (...sources) => sources.filter((s) => listening.getStore()?.has(s));
export function answered(source, answer) {
  listening.getStore()?.add(source);
  return answer;
}
