import { Database } from "bun:sqlite";
import { type Channel, type Network, lower } from "./state";

export type Rules = { minAgeDays: number; minUsers: number; expireDays: number; minScore: number; topShare: number; maxOps: number; maxScore: number; clearScore: number };
export const DEFAULTS: Rules = { minAgeDays: 2, minUsers: 4, expireDays: 14, minScore: 6, topShare: 0.3, maxOps: 5, maxScore: 4032, clearScore: 36 };
export const OPS = ["q", "a", "o"];

export const opped = (c: Channel) => [...c.members.values()].some(s => OPS.some(m => s.has(m)));

export class Scores {
  private db: Database;
  constructor(path: string, private rules: Rules, private now: () => number = () => Date.now()) {
    this.db = new Database(path);
    this.db.run("CREATE TABLE IF NOT EXISTS score (channel TEXT, account TEXT, points INTEGER, seen INTEGER, first INTEGER, PRIMARY KEY (channel, account))");
    // databases from before `first` was kept: the last time seen is the best we know
    if (!this.db.query("PRAGMA table_info(score)").all().some((c: any) => c.name === "first")) {
      this.db.run("ALTER TABLE score ADD COLUMN first INTEGER");
      this.db.run("UPDATE score SET first = seen");
    }
  }

  /** One point per logged-in op of each unregistered channel that is busy and old enough. */
  round(net: Network): void {
    this.db.run("DELETE FROM score WHERE seen < ?", [this.now() - this.rules.expireDays * 86_400_000]);
    for (const c of net.channels.values()) {
      if (c.modes.has("r") || c.members.size < this.rules.minUsers) continue;
      // c.ts is when the server created the channel: one that empties starts again
      if (this.now() - c.ts * 1000 < this.rules.minAgeDays * 86_400_000) continue;
      const accounts = new Set<string>(); // two clients of one account score once
      for (const [uid, status] of c.members) {
        const account = net.users.get(uid)?.account;
        if (account && OPS.some(m => status.has(m))) accounts.add(lower(account));
      }
      for (const account of accounts)
        this.db.run(`INSERT INTO score (channel, account, points, seen, first) VALUES (?, ?, 1, ?, ?) ON CONFLICT (channel, account)
          DO UPDATE SET points = MIN(points + 1, ?), seen = excluded.seen`, [lower(c.name), account, this.now(), this.now(), this.rules.maxScore]);
    }
  }

  top(channel: string, limit = 10): { account: string; points: number }[] {
    return this.db.query("SELECT account, points FROM score WHERE channel = ? AND seen >= ? ORDER BY points DESC, account LIMIT ?")
      .all(lower(channel), this.now() - this.rules.expireDays * 86_400_000, limit) as { account: string; points: number }[];
  }

  private floor(all: { points: number }[]): number {
    return Math.max(this.rules.minScore, (all[0]?.points ?? 0) * this.rules.topShare);
  }

  /** Does anyone, present or not, have enough of a score to be opped here? */
  hasRegulars(channel: string): boolean {
    const all = this.top(channel, 1);
    return !!all[0] && all[0].points >= this.floor(all);
  }

  /** The accounts that may ask for a fix, best first. */
  canFix(channel: string): string[] {
    const all = this.top(channel, 10);
    return all.filter(s => s.points >= this.floor(all)).map(s => s.account);
  }

  /** When an account was first and last seen as op, in milliseconds. */
  opTimes(channel: string, account: string): { first: number; last: number } {
    return this.db.query("SELECT first, seen AS last FROM score WHERE channel = ? AND account = ?").get(lower(channel), lower(account)) as { first: number; last: number };
  }

  points(channel: string, account: string): number {
    return this.top(channel, 1000).find(s => s.account === lower(account))?.points ?? 0;
  }

  /** May this account have ops, modes and bans removed here? */
  mayClear(channel: string, account: string): boolean {
    return this.points(channel, account) >= this.rules.clearScore;
  }

  /** Where an account stands in a channel: in the top ten, and with enough of a score. */
  standing(channel: string, account: string): { top10: boolean; enough: boolean } {
    const all = this.top(channel, 10), mine = all.find(s => s.account === lower(account));
    return { top10: !!mine, enough: !!mine && mine.points >= this.floor(all) };
  }

  /** Who to op, best first: present, logged in, not yet opped, with enough of a score. */
  choose(net: Network, c: Channel): string[] {
    if (c.modes.has("r")) return [];
    const all = this.top(c.name, 1000);
    const floor = this.floor(all);
    const picked: string[] = [];
    for (const { account, points } of all) {
      if (points < floor) break;
      for (const [uid, status] of c.members) {
        if (picked.length >= this.rules.maxOps) return picked;
        const u = net.users.get(uid);
        if (u?.account && lower(u.account) === account && !OPS.some(m => status.has(m))) picked.push(uid);
      }
    }
    return picked;
  }
}
