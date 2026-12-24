// Loaded before a program, this lets it reach this machine only: every other connection is refused before it is made,
// whatever opens it (fetch, https, a Redis client), in child processes too.
//
//   NODE_OPTIONS="--import=$PWD/.claude/skills/verify/scripts/no-network.mjs" npm test
import net from "node:net";

const local = (host) => !host || host === "localhost" || host === "::1" || host === "[::1]" || /^127\.\d+\.\d+\.\d+$/.test(host);
const connect = net.Socket.prototype.connect;
net.Socket.prototype.connect = function (...args) {
  // net.connect hands over its arguments as one list; a caller may also give (port, host) or an object.
  const first = Array.isArray(args[0]) ? args[0][0] : args[0];
  const host = first && typeof first === "object" ? (first.path ? "" : first.host) : typeof args[1] === "string" ? args[1] : "";
  if (local(host)) return connect.apply(this, args);
  process.nextTick(() => this.destroy(Object.assign(new Error(`no network in this run: ${host}`), { code: "ENETUNREACH" })));
  return this;
};
