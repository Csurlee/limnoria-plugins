import { expect, test } from "bun:test";
import { Database } from "bun:sqlite";
import { Network } from "../src/state";
import { DEFAULTS, Scores, opped } from "../src/scores";
import { Service } from "../src/service";
import { run } from "../src/link";

const uid = (n: number) => `001AAAAA${n}`;
const user = (n: number, account = "0", umodes = "+i") => `:001 UID u${n} 0 1 u h ${uid(n)} ${account} ${umodes} v c ip :r`;
const RULES = { ...DEFAULTS, minScore: 2 };

function setup(modes = "+nt", list = `@${uid(1)} ${uid(2)} ${uid(3)} ${uid(4)}`, rules = RULES) {
  let now = 1_000_000_000;
  const scores = new Scores(":memory:", rules, () => now);
  const sent: string[] = [];
  const s = new Service({ name: "cf.test", sid: "0CF", password: "p", nick: "ChanFix", description: "d" }, scores, l => sent.push(l));
  for (const l of [user(1, "alice"), user(2, "bob"), user(3), user(4), `:001 SJOIN 5 #a ${modes} :${list}`, ":001 EOS"]) s.line(l);
  return { s, scores, sent, later: (days: number) => (now += days * 86_400_000) };
}
const modes = (sent: string[]) => sent.filter(l => l.includes(" MODE "));
const deop = `:${uid(1)} MODE #a -o ${uid(1)}`;

test("tracks members, status, registration and accounts", () => {
  const n = new Network();
  for (const l of [user(1, "alice"), user(2), `:001 SJOIN 5 #A +ntk key :~@${uid(1)} +${uid(2)} &*!*@bad`]) n.apply(l);
  const c = n.channel("#a")!;
  expect([...c.members.get(uid(1))!].sort()).toEqual(["a", "o"]);
  expect(c.members.size).toBe(2);
  n.apply(":001 MODE #a +lro 9 u2 0");
  expect(c.members.get(uid(2))!.has("o")).toBe(true);
  expect(c.modes.has("r")).toBe(true);
  n.apply(`:00BAAAAAG SVS2MODE ${uid(2)} +d bob`);
  expect(n.user("u2")!.account).toBe("bob");
  n.apply(`:00BAAAAAG SVS2MODE ${uid(2)} +d 0`);
  expect(n.user("u2")!.account).toBe("");
  n.apply(`:${uid(1)} NICK z 6`); n.apply(`:${uid(1)} PART #a :`);
  expect(n.user("z")!.uid).toBe(uid(1));
  n.apply(`:001 KICK #a u2 :x`);
  expect(n.channel("#a")).toBeUndefined();
});

test("scores only logged-in ops of busy unregistered channels", () => {
  const { s, scores } = setup("+nt", `@${uid(1)} ${uid(2)} @${uid(3)} ${uid(4)}`);
  s.score(); s.score();
  expect(scores.top("#A")).toEqual([{ account: "alice", points: 2 }]);
  for (const small of [setup("+r"), setup("+nt", `@${uid(1)} ${uid(2)}`)]) {
    small.s.score();
    expect(small.scores.top("#a")).toEqual([]);
  }
});

test("a channel earns nothing until it has existed for two days", () => {
  const { s, scores, later } = setup();
  const n = 1_000_000_000 / 1000; // the test clock, in seconds
  const make = (name: string, ts: number) => s.line(`:001 SJOIN ${ts} ${name} +nt :@${uid(1)} ${uid(2)} ${uid(3)} ${uid(4)}`);
  make("#new", n - 86_400);
  s.score();
  expect(scores.top("#new")).toEqual([]);
  expect(scores.top("#a")).toEqual([{ account: "alice", points: 1 }]);
  later(1);
  s.score();
  expect(scores.top("#new")).toEqual([{ account: "alice", points: 1 }]);
});

test("scores expire and survive a restart", () => {
  const path = `/tmp/chanfix-${crypto.randomUUID()}.db`;
  const { s, scores, later } = setup();
  s.score(); later(15);
  expect(scores.top("#a")).toEqual([]);
  const net = s.net, first = new Scores(path, RULES);
  first.round(net);
  expect(new Scores(path, RULES).top("#a")).toEqual([{ account: "alice", points: 1 }]);
});

test("re-ops the scored account only when the channel has no op", () => {
  const { s, sent } = setup();
  s.score(); s.score();
  s.scan(); s.step();
  expect(modes(sent)).toEqual([]); // still opped
  s.line(deop); s.scan(); s.step();
  expect(modes(sent)).toEqual([`:0CF MODE #a +o ${uid(1)} 0`]);
  expect(opped(s.net.channel("#a")!)).toBe(true);
});

test("never fixes a registered channel, a low score or a logged-out user", () => {
  for (const change of [`:001 MODE #a +r`, `:00BAAAAAG SVS2MODE ${uid(1)} +d 0`]) {
    const { s, sent } = setup();
    s.score(); s.score(); s.line(deop); s.line(change); s.scan(); s.step();
    expect(modes(sent)).toEqual([]);
  }
  const once = setup();
  once.s.score(); once.s.line(deop); once.s.scan(); once.s.step();
  expect(modes(once.sent)).toEqual([]);
});

test("a low scorer is not opped beside a much higher one, and maxOps holds", () => {
  const { s, sent } = setup("+nt", `@${uid(1)} ${uid(2)} ${uid(3)} ${uid(4)}`);
  for (let i = 0; i < 10; i++) s.score();
  s.line(`:001 MODE #a +o u2`); s.score(); s.score();
  s.line(deop); s.line(`:001 MODE #a -o u2`); s.scan(); s.step();
  expect(modes(sent)).toEqual([`:0CF MODE #a +o ${uid(1)} 0`]);
  const one = setup("+nt", `@${uid(1)} @${uid(2)} ${uid(3)} ${uid(4)}`, { ...RULES, maxOps: 1 });
  one.s.score(); one.s.score();
  one.s.line(deop); one.s.line(`:001 MODE #a -o u2`); one.s.scan(); one.s.step();
  expect(modes(one.sent).length).toBe(1);
});

test("commands are for operators only", () => {
  const { s, sent } = setup();
  s.line(user(9, "root", "+io"));
  s.score(); s.score(); s.line(deop);
  const ask = (n: number, text: string) => { sent.length = 0; s.line(`:${uid(n)} PRIVMSG ${s.uid} :${text}`); return sent.join("\n"); };
  expect(ask(2, "fix #a")).toContain("Only IRC operators");
  for (const text of ["help", "hello there"]) {
    expect(ask(2, text)).toContain("You can use: canfix #channel, requestop #channel [notify]");
    expect(ask(2, text)).not.toContain("operator");
  }
  expect(ask(9, "score #a")).toContain("alice 2");
  expect(ask(9, "fix #a")).toContain("Opped 1 in #a");
  s.line(`:001 MODE #a +r`);
  expect(ask(9, "fix #a")).toContain("is registered");
});

test("joins its channel as op with the channel's age, rejoins after a kick and reports fixes", () => {
  const sent: string[] = [];
  const scores = new Scores(":memory:", RULES);
  const s = new Service({ name: "cf.test", sid: "0CF", password: "p", nick: "ChanFix", description: "d", channel: "#opers" }, scores, l => sent.push(l));
  for (const l of [user(1, "alice"), user(2), user(3), user(4), `:001 SJOIN 77 #Opers +s :${uid(2)}`, `:001 SJOIN 5 #a +nt :@${uid(1)} ${uid(2)} ${uid(3)} ${uid(4)}`, ":001 EOS"]) s.line(l);
  const join = `:0CF SJOIN 77 #opers :@${s.uid}`;
  expect(sent).toContain(join);
  const early: string[] = [];
  const t = new Service({ name: "cf.test", sid: "0CF", password: "p", nick: "ChanFix", description: "d", channel: "#opers" }, scores, l => early.push(l));
  for (const l of ["PROTOCTL NOQUIT SID=001", ":00B EOS"]) t.line(l);
  expect(t.synced).toBe(false);
  t.line(":001 EOS");
  expect(t.synced).toBe(true);
  sent.length = 0; s.line(`:${uid(2)} KICK #opers ${s.uid} :out`);
  expect(sent).toContain(join);
  sent.length = 0;
  for (let i = 0; i < 3; i++) s.line(`:${uid(2)} KICK #opers ${s.uid} :out`);
  expect(sent.filter(l => l === join).length).toBe(1); // second kick rejoins, third and later do not
  s.score(); s.score(); s.line(`:${uid(1)} MODE #a -o ${uid(1)}`); sent.length = 0; s.scan(); s.step();
  expect(sent).toEqual([
    `:${s.uid} NOTICE #a :This channel has no operator. It is queued for fixing, position 1.`,
    `:0CF MODE #a +o ${uid(1)} 0`,
    `:${s.uid} NOTICE #a :Gave op back to u1.`,
    `:${s.uid} PRIVMSG #opers :Fixed #a: opped alice`,
  ]);
});

test("queues opless channels and fixes one per step, oldest first", () => {
  const { s, sent } = setup();
  for (const name of ["#b", "#c"]) s.line(`:001 SJOIN 5 ${name} +nt :@${uid(1)} ${uid(2)} ${uid(3)} ${uid(4)}`);
  s.score(); s.score();
  for (const name of ["#a", "#b", "#c"]) s.line(`:${uid(1)} MODE ${name} -o ${uid(1)}`);
  sent.length = 0; s.scan(); s.scan();
  expect(sent.length).toBe(3); // queued once each
  expect(sent[2]).toContain("NOTICE #c :");
  expect(sent[2]).toContain("position 3");
  const fixed: string[] = [];
  for (let i = 0; i < 4; i++) { sent.length = 0; s.step(); fixed.push(...modes(sent).map(l => l.split(" ")[2])); expect(modes(sent).length).toBeLessThanOrEqual(1); }
  expect(fixed).toEqual(["#a", "#b", "#c"]);
});

test("tells a channel once that it is waiting for a regular, and says nothing without history", () => {
  const { s, sent } = setup("+nt", `@${uid(1)} ${uid(2)} ${uid(3)} ${uid(4)}`);
  s.score(); s.score();
  s.line(`:${uid(1)} PART #a`);
  s.line(`:001 SJOIN 5 #quiet +nt :${uid(2)}`);
  sent.length = 0; s.scan(); s.scan(); s.step();
  expect(sent).toEqual([`:${s.uid} NOTICE #a :This channel has no operator. Waiting for one of its regular operators to be here.`]);
  s.line(`:${uid(1)} JOIN #a`);
  sent.length = 0; s.scan(); s.step();
  expect(modes(sent)).toEqual([`:0CF MODE #a +o ${uid(1)} 0`]);
});

test("a fixed channel has to wait before it is fixed again", () => {
  let now = 0;
  const scores = new Scores(":memory:", RULES);
  const sent: string[] = [];
  const s = new Service({ name: "cf.test", sid: "0CF", password: "p", nick: "ChanFix", description: "d" }, scores, l => sent.push(l), () => {}, () => now);
  for (const l of [user(1, "alice"), user(2), user(3), user(4), user(9, "root", "+io"), `:001 SJOIN 5 #a +nt :@${uid(1)} ${uid(2)} ${uid(3)} ${uid(4)}`, ":001 EOS"]) s.line(l);
  s.score(); s.score();
  s.line(deop); s.scan(); s.step();
  now += 100_000; s.line(deop); sent.length = 0; s.scan(); s.scan(); s.step();
  expect(sent).toEqual([`:${s.uid} NOTICE #a :This channel was just fixed. It can be fixed again in 200 seconds.`]);
  sent.length = 0; s.line(`:${uid(9)} PRIVMSG ${s.uid} :fix #a`);
  expect(sent.join()).toContain("You must wait 200 seconds before #a can be fixed again");
  expect(modes(sent)).toEqual([]);
  now += 200_000; sent.length = 0; s.scan(); s.step();
  expect(modes(sent)).toEqual([`:0CF MODE #a +o ${uid(1)} 0`]);
});

test("requestop queues a fix for a high scorer and says why not otherwise", () => {
  const { s, sent } = setup("+nt", `@${uid(1)} @${uid(2)} ${uid(3)} ${uid(4)}`);
  const ask = (n: number, chan = "#a") => { sent.length = 0; s.line(`:${uid(n)} PRIVMSG ${s.uid} :REQUESTOP ${chan}`); return sent.join("\n"); };
  expect(ask(1)).toContain("There are no scores in the database for #a.");
  s.line(`:001 MODE #a -o u2`);
  for (let i = 0; i < 10; i++) s.score();
  s.line(`:001 MODE #a +o u2`); s.line(`:001 MODE #a -o u1`); s.score(); s.line(`:001 MODE #a +o u1`);
  expect(ask(3)).toContain("You must be logged in");
  expect(ask(1, "#none")).toContain("No such channel #none.");
  expect(ask(2)).toContain("not high enough"); // 1 point against alice's 10
  expect(ask(1)).toContain("somebody currently opped");
  s.line(`:001 MODE #a -oo u1 u2`);
  expect(ask(1)).toContain("Fixing #a, please wait.");
  expect(ask(1)).toContain("already being fixed");
  sent.length = 0; s.scan(); s.step();
  expect(modes(sent)).toEqual([`:0CF MODE #a +o ${uid(1)} 0`]);
  s.line(deop);
  expect(ask(1)).toContain("You must wait");
  s.line(`:001 SJOIN 5 #b +nt :${uid(1)}`); 
  expect(ask(1, "#b")).toContain("no scores");
  s.line(`:001 MODE #a +r`);
  expect(ask(1)).toContain("#a is a registered channel.");
  const auto = setup(); auto.s.score(); auto.s.score(); auto.s.line(deop); auto.s.scan(); auto.sent.length = 0;
  auto.s.line(`:${uid(1)} PRIVMSG ${auto.s.uid} :requestop #a`);
  expect(auto.sent.join()).toContain("being automatically fixed");
});

test("canfix lists who may request a fix", () => {
  const { s, sent } = setup("+nt", `@${uid(1)} ${uid(2)} ${uid(3)} ${uid(4)}`);
  const ask = (n: number, chan = "#a") => { sent.length = 0; s.line(`:${uid(n)} PRIVMSG ${s.uid} :CanFix ${chan}`); return sent.join("\n"); };
  expect(ask(1)).toContain("no scores");
  s.score();
  expect(ask(1)).toContain("Nobody has a high enough score");
  s.score();
  expect(ask(2).split("\n").map(l => l.slice(l.indexOf(" :") + 2))).toEqual([
    "Accounts who can issue fixes in channel #a:", "Account -- Time first opped / Time last opped",
    "alice -- 1970-01-12 / 1970-01-12 13:46:40",
  ]);
  expect(ask(3)).toContain("You must be logged in");
  s.line(`:001 MODE #a +r`);
  expect(ask(1)).toContain("#a is a registered channel.");
});

test("requestop removes ops, modes and bans, and notify calls the regulars", () => {
  const rules = { ...RULES, clearScore: 3 };
  const build = (scored: number) => {
    const x = setup("+ntikml secret 9", `&*!*@bad &x!*@* @${uid(1)} ${uid(2)} ${uid(3)} ${uid(4)}`, rules);
    for (let i = 0; i < scored; i++) x.s.score();
    x.s.line(`:001 MODE #a -o u1`); x.s.line(`:001 MODE #a +o u3`); // a logged-out stranger holds op
    const ask = (n: number, extra = "") => { x.sent.length = 0; x.s.line(`:${uid(n)} PRIVMSG ${x.s.uid} :requestop #a${extra}`); return x.sent.join("\n"); };
    return { ...x, ask };
  };
  const low = build(2);
  expect(low.ask(1)).toContain("not high enough");
  expect(modes(low.sent)).toEqual([]);

  const ok = build(3);
  ok.ask(1);
  expect(modes(ok.sent)).toEqual([`:0CF MODE #a -oiklmb ${uid(3)} * *!*@bad 0`, `:0CF MODE #a -b x!*@* 0`]);
  expect(ok.sent.join("\n")).toContain("requested by alice");
  expect(ok.sent.at(-1)).toContain("Fixing #a, please wait.");
  expect(ok.s.net.channel("#a")!.bans.size).toBe(0);
  ok.sent.length = 0; ok.s.scan(); ok.s.step();
  expect(modes(ok.sent)).toEqual([`:0CF MODE #a +o ${uid(1)} 0`]);

  const away = build(3);
  away.s.line(`:${uid(1)} PART #a`);
  expect(away.ask(1)).toContain("requestop #a notify");
  expect(modes(away.sent)).toEqual([]);
  const called = away.ask(1, " notify");
  expect(called).toContain(`NOTICE ${uid(1)} :#a channel modes have been removed to allow you to return.`);
  expect(modes(away.sent).length).toBe(2);
  expect(away.ask(1, " notify")).toContain("You must wait");

  const held = build(3);
  held.s.line(`:001 MODE #a +o u1`);
  held.s.line(user(5, "alice"));
  expect(held.ask(5, " notify")).toContain("opped on #a with a high score");
  expect(modes(held.sent)).toEqual([]);
});

test("scores saved before first-opped times were kept survive", () => {
  const path = `/tmp/chanfix-${crypto.randomUUID()}.db`, old = new Database(path);
  old.run("CREATE TABLE score (channel TEXT, account TEXT, points INTEGER, seen INTEGER, PRIMARY KEY (channel, account))");
  old.run("INSERT INTO score VALUES ('#a', 'alice', 9, 5000)"); old.close();
  const scores = new Scores(path, { ...RULES, minAgeDays: 0 }, () => 6000); // the test channel is a second old
  expect(scores.top("#a")).toEqual([{ account: "alice", points: 9 }]);
  expect(scores.opTimes("#a", "alice")).toEqual({ first: 5000, last: 5000 });
  const { s } = setup(); scores.round(s.net);
  expect(scores.opTimes("#a", "alice")).toEqual({ first: 5000, last: 6000 });
});

test("reconnects after the link drops and starts from a clean state", async () => {
  const seen: string[] = [];
  let links = 0;
  const server = Bun.listen({ hostname: "127.0.0.1", port: 0, socket: {
    open(sock) { links++; if (links === 1) setTimeout(() => sock.end(), 100); },
    data(_s, d) { seen.push(...d.toString().split("\r\n")); },
  } });
  const link = run({ host: "127.0.0.1", port: server.port, retryMs: 50 },
    { name: "cf.test", sid: "0CF", password: "p", nick: "ChanFix", description: "d" }, new Scores(":memory:", RULES), () => {});
  await Bun.sleep(600);
  expect(links).toBe(2);
  expect(seen.filter(l => l.startsWith("SERVER cf.test")).length).toBe(2);
  await link.stop(); server.stop(true);
});
