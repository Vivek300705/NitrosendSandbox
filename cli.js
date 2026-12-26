#!/usr/bin/env node
import { createSandbox, KEY } from "./index.js";

const { url } = await createSandbox({ port: Number(process.env.PORT ?? 8000), stepMs: Number(process.env.STEP_MS ?? 1000), log: console.log });
console.log(`Nitrosend sandbox (unofficial) on ${url}
  NITROSEND_API_KEY=${KEY}`);
