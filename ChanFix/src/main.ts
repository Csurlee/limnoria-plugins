import { run } from "./link";
import { DEFAULTS, Scores } from "./scores";

const path = process.argv[2] ?? "config.json";
const config = await Bun.file(path).json();
const scores = new Scores(config.database ?? "chanfix.db", { ...DEFAULTS, ...config.rules });
run(config.uplink, { nick: "ChanFix", description: "Channel fix service", ...config.service }, scores);
