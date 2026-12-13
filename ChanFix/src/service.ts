// The protocol side: handshake, the ChanFix user, commands and fixes.
import { Network, parse, lower, type Channel } from "./state";
import { Scores, OPS, opped } from "./scores";

export type Identity = { name: string; sid: string; password: string; nick: string; description: string; channel?: string; cooldownSec?: number; helpChannel?: string };

export class Service {
  net = new Network();
  synced = false;
  private queue = new Map<string, "auto" | "request">(); // opless channels, oldest first
  private told = new Set<string>(); // channels told that no regular is here
  private fixedAt = new Map<string, number>();
  private clearedAt = new Map<string, number>();
  private uplink = ""; // the server we are linked to; only its EOS ends the burst
  readonly uid: string;
  constructor(private id: Identity, private scores: Scores, private write: (line: string) => void, private log: (l: string) => void = () => {}, private now: () => number = () => Date.now()) {
    this.uid = id.sid + "AAAAAA";
  }

  start(): void {
    const { name, sid, password, nick, description } = this.id;
    this.write(`PASS :${password}`);
    this.write("PROTOCTL NICKv2 VHP UMODE2 NICKIP SJOIN SJOIN2 SJ3 NOQUIT TKLEXT MLOCK SID");
    this.write(`PROTOCTL EAUTH=${name} SID=${sid}`);
    this.write(`SERVER ${name} 1 :${description}`);
    this.write(`:${sid} UID ${nick} 0 ${Math.floor(Date.now() / 1000)} chanfix ${name} ${this.uid} 0 +ioqS ${name} ${name} * :${description}`);
    this.write(`:${sid} EOS`);
  }

  line(line: string): void {
    const { src, cmd, args } = parse(line);
    if (cmd === "PING") return this.write(`:${this.id.sid} PONG ${this.id.name} :${args[0]}`);
    if (cmd === "ERROR") return this.log("server error: " + args.join(" "));
    this.net.apply(line);
    if (cmd === "PROTOCTL") this.uplink ||= args.find(a => a.startsWith("SID="))?.slice(4) ?? "";
    if (cmd === "EOS" && !this.synced && (!this.uplink || src === this.uplink)) { this.synced = true; this.log("linked and synced"); this.join(); }
    if (cmd === "KICK" && args[1] === this.uid) this.rejoin();
    if (cmd === "PRIVMSG" && (args[0] === this.uid || lower(args[0]).split("@")[0] === lower(this.id.nick))) this.command(src, args[1] ?? "");
  }

  /** Join the report channel as op, with its current age so the server keeps the op. */
  private join(): void {
    const name = this.id.channel;
    if (!name) return;
    const ts = this.net.channel(name)?.ts ?? Math.floor(Date.now() / 1000);
    this.write(`:${this.id.sid} SJOIN ${ts} ${name} :@${this.uid}`);
  }

  private kicks: number[] = [];
  /** Three kicks within a minute means someone wants us out: stay out. */
  private rejoin(): void {
    const now = Date.now();
    this.kicks = [...this.kicks.filter(t => now - t < 60_000), now];
    if (this.kicks.length < 3) this.join();
    else this.log("kicked three times in a minute, not rejoining");
  }

  private notice(uid: string, text: string) { this.write(`:${this.uid} NOTICE ${uid} :${text}`); }

  command(from: string, text: string): void {
    const u = this.net.user(from);
    if (!u) return;
    const [word, target, option] = text.trim().split(/\s+/);
    if (lower(word ?? "") === "requestop" && target?.startsWith("#")) return this.notice(u.uid, this.requestOp(u.account, target, lower(option ?? "") === "notify"));
    if (lower(word ?? "") === "canfix" && target?.startsWith("#")) return this.canFix(u.account, target).forEach(l => this.notice(u.uid, l));
    const usage = "You can use: canfix #channel, requestop #channel [notify]";
    if (!u.oper) return this.notice(u.uid, ["score", "fix"].includes(lower(word ?? "")) ? `Only IRC operators can use score and fix. ${usage}` : usage);
    if (!["score", "fix"].includes(lower(word ?? "")) || !target?.startsWith("#"))
      return this.notice(u.uid, "Commands: canfix #channel, requestop #channel [notify], score #channel, fix #channel");
    const c = this.net.channel(target);
    if (c?.modes.has("r")) return this.notice(u.uid, `${c.name} is registered: ChanServ looks after it.`);
    if (lower(word) === "score") {
      const top = this.scores.top(target);
      return this.notice(u.uid, top.length ? `${target}: ` + top.map(s => `${s.account} ${s.points}`).join(", ") : `No scores for ${target}.`);
    }
    if (!c) return this.notice(u.uid, `${target} is empty.`);
    const wait = this.wait(target);
    if (wait) return this.notice(u.uid, `You must wait ${wait} seconds before ${c.name} can be fixed again with this command, or ask in ${this.id.helpChannel ?? "#help"}.`);
    const n = this.fix(target);
    this.notice(u.uid, n ? `Opped ${n} in ${c.name}.` : `Nobody in ${c.name} has a high enough score.`);
  }

  /** Who could ask for this channel to be fixed. */
  canFix(account: string, target: string): string[] {
    if (!account) return ["You must be logged in to NickServ to use CANFIX."];
    if (this.net.channel(target)?.modes.has("r")) return [`${target} is a registered channel.`];
    if (!this.scores.top(target, 1).length) return [`There are no scores in the database for ${target}.`];
    const who = this.scores.canFix(target);
    if (!who.length) return [`Nobody has a high enough score to fix ${target} yet.`];
    const stamp = (ms: number) => new Date(ms).toISOString().replace("T", " ").slice(0, 19); // UTC
    return [`Accounts who can issue fixes in channel ${target}:`, "Account -- Time first opped / Time last opped",
      ...who.map(a => { const t = this.scores.opTimes(target, a); return `${a} -- ${stamp(t.first).slice(0, 10)} / ${stamp(t.last)}`; })];
  }

  /** A user asking for their channel back. Returns the answer to give. */
  requestOp(account: string, target: string, notify = false): string {
    if (!this.synced) return "Sorry, chanfix cannot fix channels at the moment, please try again soon.";
    if (!account) return "You must be logged in to NickServ to use REQUESTOP.";
    const c = this.net.channel(target);
    if (!c) return `No such channel ${target}.`;
    if (c.modes.has("r")) return `${c.name} is a registered channel.`;
    if (!this.scores.top(c.name, 1).length) return `There are no scores in the database for ${c.name}.`;
    const { top10, enough } = this.scores.standing(c.name, account);
    if (!top10) return `Sorry, you are not within the top 10 channel ops in ${c.name}.`;
    if (!enough) return `Your score for ${c.name} is not high enough to issue a fix.`;
    const mine = this.scores.points(c.name, account), regulars = this.scores.canFix(c.name);
    const guarded = [...c.members].some(([uid, status]) => {
      const a = lower(this.net.users.get(uid)?.account ?? "");
      return OPS.some(m => status.has(m)) && !!a && (regulars.includes(a) || this.scores.points(c.name, a) >= mine);
    });
    if (guarded) return `Sorry, there is somebody currently opped on ${c.name} with a high score.`;
    const key = lower(c.name), help = this.id.helpChannel ?? "#help";
    const wait = Math.max(this.wait(key), this.left(this.clearedAt.get(key)));
    if (wait) return `You must wait ${wait} seconds before ${c.name} can be fixed again with this command, or contact a help channel.`;
    if (this.queue.get(key) === "auto") return `The channel ${c.name} is being automatically fixed. You cannot issue another fix at the moment.`;
    if (this.queue.has(key)) return `The channel ${c.name} is already being fixed.`;
    const changes = this.clearing(c);
    if (changes.length && !this.scores.mayClear(c.name, account)) return `Your score for ${c.name} is not high enough to issue a fix.`;
    const present = this.net.users;
    const here = [...c.members.keys()].some(uid => regulars.includes(lower(present.get(uid)?.account ?? "")));
    if (!here && !notify) return `None of the regular operators is in ${c.name}. Use requestop ${c.name} notify to call them, or contact ${help}.`;
    if (key === lower(this.id.channel ?? "")) return `The channel ${c.name} cannot be fixed, please contact ${help} for further information.`;
    if (changes.length) this.clearedAt.set(key, this.now());
    this.clear(c, changes, account);
    if (notify) this.notifyRegulars(c, regulars);
    this.queue.set(key, "request");
    return `Fixing ${c.name}, please wait.`;
  }

  /** Ops, the modes that keep people out or silent, and bans. */
  private clearing(c: Channel): { mode: string; param?: string }[] {
    const changes: { mode: string; param?: string }[] = [];
    for (const [uid, status] of c.members) for (const mode of [...OPS, "h"]) if (status.has(mode)) changes.push({ mode, param: uid });
    for (const mode of "iklmMRzL") if (c.modes.has(mode)) changes.push(mode === "k" ? { mode, param: "*" } : { mode });
    for (const mask of c.bans) changes.push({ mode: "b", param: mask });
    return changes;
  }

  private clear(c: Channel, changes: { mode: string; param?: string }[], account: string): void {
    if (!changes.length) return;
    for (let i = 0; i < changes.length; i += 6) {
      const part = changes.slice(i, i + 6), params = part.flatMap(x => x.param ? [x.param] : []);
      this.write([`:${this.id.sid} MODE ${c.name} -${part.map(x => x.mode).join("")}`, ...params, "0"].join(" "));
    }
    for (const status of c.members.values()) for (const mode of [...OPS, "h"]) status.delete(mode);
    for (const { mode } of changes) c.modes.delete(mode);
    c.bans.clear();
    this.say(c.name, `Removing ops, restrictive modes and bans for a fix requested by ${account}.`);
    this.log(`cleared ${c.name} for ${account}`);
    if (this.id.channel) this.write(`:${this.uid} PRIVMSG ${this.id.channel} :Cleared ${c.name}: requested by ${account}`);
  }

  /** Call the top scorers who are online but not in the channel. */
  private notifyRegulars(c: Channel, regulars: string[]): void {
    for (const u of this.net.users.values())
      if (u.account && regulars.includes(lower(u.account)) && !c.members.has(u.uid))
        this.notice(u.uid, `${c.name} channel modes have been removed to allow you to return. Please return so that I can op you during the channel fixing process.`);
  }

  /** Seconds left before this channel may be fixed again. */
  wait(name: string): number {
    return this.left(this.fixedAt.get(lower(name)));
  }

  private left(at: number | undefined): number {
    return at === undefined ? 0 : Math.max(0, Math.ceil((at + (this.id.cooldownSec ?? 300) * 1000 - this.now()) / 1000));
  }

  fix(name: string): number {
    const c = this.net.channel(name);
    if (!c) return 0;
    const chosen = this.scores.choose(this.net, c);
    for (const uid of chosen) {
      this.write(`:${this.id.sid} MODE ${c.name} +o ${uid} 0`);
      c.members.get(uid)!.add("o");
    }
    if (chosen.length) {
      this.fixedAt.set(lower(name), this.now());
      this.say(c.name, `Gave op back to ${chosen.map(u => this.net.users.get(u)!.nick).join(", ")}.`);
      const report = `${c.name}: opped ${chosen.map(u => this.net.users.get(u)!.account).join(", ")}`;
      this.log("fixed " + report);
      if (this.id.channel) this.write(`:${this.uid} PRIVMSG ${this.id.channel} :Fixed ${report}`);
    }
    return chosen.length;
  }

  private say(channel: string, text: string) { this.write(`:${this.uid} NOTICE ${channel} :${text}`); }

  /** Put every opless channel we can help into the queue, and tell it. */
  scan(): void {
    if (!this.synced) return;
    const own = lower(this.id.channel ?? ""); // ChanFix is op there, and is not in its own member list
    for (const key of this.told) {
      const c = this.net.channel(key);
      if (!c || opped(c)) this.told.delete(key);
    }
    for (const c of this.net.channels.values()) {
      const key = lower(c.name);
      if (key === own || this.queue.has(key) || c.modes.has("r") || opped(c)) continue;
      const fixable = this.scores.choose(this.net, c).length > 0, wait = this.wait(key);
      if (fixable && wait) {
        if (!this.told.has(key)) this.say(c.name, `This channel was just fixed. It can be fixed again in ${wait} seconds.`);
        this.told.add(key);
      } else if (fixable) {
        this.queue.set(key, "auto");
        this.told.delete(key);
        this.say(c.name, `This channel has no operator. It is queued for fixing, position ${this.queue.size}.`);
      } else if (!this.told.has(key) && this.scores.hasRegulars(key)) {
        this.told.add(key);
        this.say(c.name, "This channel has no operator. Waiting for one of its regular operators to be here.");
      }
    }
  }

  /** Fix the oldest queued channel that still needs it. */
  step(): void {
    for (const key of this.queue.keys()) {
      this.queue.delete(key);
      const c = this.net.channel(key);
      if (c && !opped(c) && !this.wait(key) && this.fix(key)) return;
    }
  }

  score(): void { if (this.synced) this.scores.round(this.net); }
}
