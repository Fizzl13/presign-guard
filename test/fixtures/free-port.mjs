// A port the system says is free. One picked at random can be in use by a connection of another test (Linux takes those
// from 32768 to 60999), and then the server under test doesn't start.
import net from "node:net";

export function freePort() {
  return new Promise((resolve, reject) => {
    const probe = net.createServer().on("error", reject);
    probe.listen(0, "127.0.0.1", () => { const { port } = probe.address(); probe.close(() => resolve(port)); });
  });
}
