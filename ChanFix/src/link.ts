// Keeps one connection to the IRC server alive; each connection starts from a clean state.
import { Service, type Identity } from "./service";
import type { Scores } from "./scores";

export type Uplink = { host: string; port: number; tls?: boolean; retryMs?: number; scoreMs?: number; fixMs?: number; queueMs?: number };

export function run(up: Uplink, id: Identity, scores: Scores, log: (l: string) => void = console.log) {
  let stopped = false, current: { end(): void } | undefined;
  async function once(): Promise<void> {
    let buf = "", timers: Timer[] = [], service: Service;
    await new Promise<void>(async done => {
      const closed = () => { timers.forEach(clearInterval); done(); };
      try {
        current = await Bun.connect({
          hostname: up.host, port: up.port, tls: up.tls,
          socket: {
            open(sock) {
              service = new Service(id, scores, l => void sock.write(l + "\r\n"), log);
              service.start();
              timers = [setInterval(() => service.score(), up.scoreMs ?? 300_000), setInterval(() => service.scan(), up.fixMs ?? 30_000), setInterval(() => service.step(), up.queueMs ?? 2_000)];
            },
            data(_s, d) {
              buf += d.toString();
              const lines = buf.split(/\r?\n/);
              buf = lines.pop()!;
              for (const l of lines) if (l) try { service.line(l); } catch (e) { log(`bad line: ${e}`); }
            },
            close: closed,
            error: closed,
          },
        });
      } catch (e) { log(`cannot connect: ${e}`); closed(); }
    });
  }
  const done = (async () => {
    while (!stopped) {
      await once();
      if (!stopped) { log("link lost, reconnecting"); await Bun.sleep(up.retryMs ?? 15_000); }
    }
  })();
  return { stop: async () => { stopped = true; current?.end(); await done; } };
}
