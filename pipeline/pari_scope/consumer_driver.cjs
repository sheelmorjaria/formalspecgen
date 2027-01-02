"use strict";
// The snapshot contains inputs and the implementation, never the host oracle.
const fs = require("node:fs");
const cases = JSON.parse(fs.readFileSync("/input/cases.json", "utf8"));
const decide = require("/input/consumer.cjs").decide;
if (typeof decide !== "function") throw new Error("consumer must export decide");
const observed = cases.map(c => ({id: c.id, outputs: decide(Object.freeze(c.inputs))}));
process.stdout.write(JSON.stringify({schema_version: "formalspecgen-consumer-output-v1", cases: observed}));
