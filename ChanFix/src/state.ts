// What the network looks like, built from UnrealIRCd server-to-server lines.
export type User = { uid: string; nick: string; account: string; oper: boolean };
export type Channel = { name: string; ts: number; modes: Set<string>; bans: Set<string>; members: Map<string, Set<string>> }; // uid -> status modes

const PREFIX: Record<string, string> = { "*": "q", "~": "a", "@": "o", "%": "h", "+": "v" };
const STATUS = new Set(["q", "a", "o", "h", "v"]);
export const lower = (s: string) => s.toLowerCase();

export function parse(line: string): { src: string; cmd: string; args: string[] } {
  let rest = line, src = "";
  if (rest.startsWith("@")) rest = rest.slice(rest.indexOf(" ") + 1); // message tags
  if (rest.startsWith(":")) { const i = rest.indexOf(" "); src = rest.slice(1, i); rest = rest.slice(i + 1); }
  const t = rest.indexOf(" :");
  const args = (t < 0 ? rest : rest.slice(0, t)).split(" ").filter(Boolean);
  if (t >= 0) args.push(rest.slice(t + 2));
  return { src, cmd: (args.shift() ?? "").toUpperCase(), args };
}

export class Network {
  users = new Map<string, User>();
  channels = new Map<string, Channel>();
  private nicks = new Map<string, string>(); // lower nick -> uid
  private servers = new Map<string, { sid: string; parent: string }>(); // name -> ...

  user(ref: string): User | undefined {
    return this.users.get(ref) ?? this.users.get(this.nicks.get(lower(ref)) ?? "");
  }
  channel(name: string): Channel | undefined { return this.channels.get(lower(name)); }

  private make(name: string): Channel {
    let c = this.channels.get(lower(name));
    if (!c) this.channels.set(lower(name), (c = { name, ts: Math.floor(Date.now() / 1000), modes: new Set(), bans: new Set(), members: new Map() }));
    return c;
  }
  private leave(uid: string, name: string) {
    const c = this.channel(name);
    if (!c) return;
    c.members.delete(uid);
    if (!c.members.size && !c.modes.has("P")) this.channels.delete(lower(name));
  }
  private drop(uid: string) {
    const u = this.users.get(uid);
    if (!u) return;
    for (const c of [...this.channels.values()]) this.leave(uid, c.name);
    this.nicks.delete(lower(u.nick));
    this.users.delete(uid);
  }
  private umodes(u: User, change: string) {
    let add = true;
    for (const m of change) {
      if (m === "+") add = true;
      else if (m === "-") add = false;
      else if (m === "o") u.oper = add;
    }
  }
  private cmodes(c: Channel, change: string, params: string[]) {
    let add = true, i = 0;
    for (const m of change) {
      if (m === "+") add = true;
      else if (m === "-") add = false;
      else if (STATUS.has(m)) {
        const u = this.user(params[i++] ?? "");
        const set = u && c.members.get(u.uid);
        if (set) add ? set.add(m) : set.delete(m);
      } else {
        // modes with a parameter consume it, so status params stay aligned
        if (m === "b") { const mask = params[i++]; if (mask) add ? c.bans.add(mask) : c.bans.delete(mask); continue; }
        if ("eI".includes(m)) { i++; continue; }
        if (m === "k" || (add && "lLfHBF".includes(m)) || m === "j") i++;
        add ? c.modes.add(m) : c.modes.delete(m);
      }
    }
  }

  apply(line: string): void {
    const { src, cmd, args } = parse(line);
    switch (cmd) {
      case "UID": {
        const [nick, , , , , uid, account, umodes] = args;
        const u = { uid, nick, account: account === "0" || /^\d+$/.test(account) ? "" : account, oper: false };
        this.umodes(u, umodes);
        this.users.set(uid, u);
        this.nicks.set(lower(nick), uid);
        break;
      }
      case "NICK": {
        const u = this.user(src);
        if (!u) break;
        this.nicks.delete(lower(u.nick));
        u.nick = args[0];
        this.nicks.set(lower(u.nick), u.uid);
        break;
      }
      case "QUIT": { const u = this.user(src); if (u) this.drop(u.uid); break; }
      case "KILL": { const u = this.user(args[0]); if (u) this.drop(u.uid); break; }
      case "UMODE2": { const u = this.user(src); if (u) this.umodes(u, args[0]); break; }
      case "SVSMODE":
      case "SVS2MODE": {
        if (args[0].startsWith("#")) break;
        const u = this.user(args[0]);
        if (!u) break;
        this.umodes(u, args[1] ?? "");
        if (args[1]?.includes("d") && args[2] !== undefined)
          u.account = /^\d+$/.test(args[2]) || args[2] === "*" ? "" : args[2];
        break;
      }
      case "SVSLOGIN": {
        const u = this.user(args[1]);
        if (u) u.account = args[2] === "0" || args[2] === "*" ? "" : args[2];
        break;
      }
      case "SJOIN": {
        const [ts, name, ...rest] = args;
        const list = rest.pop() ?? "";
        const c = this.make(name);
        c.ts = Number(ts);
        if (rest.length) this.cmodes(c, rest[0], rest.slice(1));
        for (let item of list.split(" ").filter(Boolean)) {
          item = item.replace(/^<[^>]*>/, "");
          if (item[0] === "&") { c.bans.add(item.slice(1)); continue; }
          if (item[0] === '"' || item[0] === "'") continue; // except and invex entries
          const status = new Set<string>();
          while (PREFIX[item[0]]) { status.add(PREFIX[item[0]]); item = item.slice(1); }
          if (this.users.has(item)) c.members.set(item, status);
        }
        break;
      }
      case "JOIN": {
        const u = this.user(src);
        if (u) for (const name of args[0].split(",")) this.make(name).members.set(u.uid, new Set());
        break;
      }
      case "PART": { const u = this.user(src); if (u) for (const n of args[0].split(",")) this.leave(u.uid, n); break; }
      case "KICK": { const u = this.user(args[1]); if (u) this.leave(u.uid, args[0]); break; }
      case "MODE": {
        const c = this.channel(args[0]);
        if (c) this.cmodes(c, args[1], args.slice(2));
        break;
      }
      case "SID": this.servers.set(lower(args[0]), { sid: args[2], parent: src }); break;
      case "SQUIT": {
        const gone = this.servers.get(lower(args[0]));
        if (!gone) break;
        for (const uid of [...this.users.keys()]) if (uid.startsWith(gone.sid)) this.drop(uid);
        this.servers.delete(lower(args[0]));
        break;
      }
    }
  }
}
