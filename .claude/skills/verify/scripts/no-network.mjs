// Loaded before a Node program, this lets it reach this machine only: every other TCP connection is refused before it is
// made, whatever opens it (fetch, https, a Redis client), and in the Node programs it starts too.
//
//   NODE_OPTIONS="--import=$PWD/.claude/skills/verify/scripts/no-network.mjs" npm test
//
// Not stopped: other programs it starts (curl, python), UDP, DNS lookups, and a worker made from a string.
import childProcess from "node:child_process";
import net from "node:net";
import { syncBuiltinESMExports } from "node:module";
import { promisify } from "node:util";

// Node's own proxy support would send everything through a proxy, and one on this machine looks local.
if (process.env.NODE_USE_ENV_PROXY === "1" || /--use-env-proxy/.test(`${process.env.NODE_OPTIONS} ${process.execArgv.join(" ")}`)) {
  throw new Error("no-network: run this without NODE_USE_ENV_PROXY and --use-env-proxy");
}
// Some libraries (axios) read these by themselves.
const withoutProxy = (env) => { for (const name of Object.keys(env)) if (/^(https?|all)_proxy$/i.test(name)) delete env[name]; return env; };
withoutProxy(process.env);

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

// The Node programs it starts get this file as well, also with an environment of their own.
const ours = `--import=${import.meta.url}`;
const options = (env) => (/no-network\.mjs/.test(env.NODE_OPTIONS) ? env.NODE_OPTIONS : [env.NODE_OPTIONS, ours].filter(Boolean).join(" "));
const withOurs = (env) => ({ ...withoutProxy({ ...env }), NODE_USE_ENV_PROXY: "0", NODE_OPTIONS: options(env) });
const carry = (args) => args.map((a) => (a && typeof a === "object" && !Array.isArray(a) && a.env ? { ...a, env: withOurs(a.env) } : a));
process.env.NODE_OPTIONS = options(process.env); // for a program that is started without one, also when this came in by --import
for (const name of ["spawn", "spawnSync", "exec", "execSync", "execFile", "execFileSync", "fork"]) {
  const real = childProcess[name];
  const guarded = function (...args) { return real.apply(this, carry(args)); };
  const asPromise = real[promisify.custom];
  if (asPromise) guarded[promisify.custom] = (...args) => asPromise(...carry(args));
  childProcess[name] = guarded;
}
syncBuiltinESMExports();
