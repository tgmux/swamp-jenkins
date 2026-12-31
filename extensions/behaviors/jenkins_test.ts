/**
 * Unit tests against an in-memory fake Jenkins; no network calls. The
 * behavior of a real controller is covered by jenkins_live_test.ts.
 *
 * @module
 */
import {
  assert,
  assertEquals,
  assertRejects,
  assertStringIncludes,
} from "jsr:@std/assert@1.0.19";
import { createModelTestContext } from "jsr:@swamp-club/swamp-testing@0.20261211.92";
import {
  behavior,
  buildRecordName,
  hashSecret,
  isItemPath,
  itemUrl,
  secretMatches,
  type Transport,
} from "./jenkins.ts";
import { child, el, parseXml, writeXml } from "./_lib/xml.ts";

// deno-lint-ignore no-explicit-any
type Any = any;
const FOLDER = "com.cloudbees.hudson.plugins.folder.Folder";

/** Items by URL (`/job/a/job/b`) and credentials by URL, as config.xml. */
class FakeJenkins {
  items = new Map<string, string>();
  creds = new Map<string, string>();
  writes: string[] = [];
  /** Answers to give instead, by path prefix. */
  answers: Array<[string, Any]> = [];

  transport: Transport = (method, path, body) => {
    if (method !== "GET") this.writes.push(`${method} ${path}`);
    const i = this.answers.findIndex(([p]) => path.startsWith(p));
    if (i >= 0) {
      const [, a] = this.answers[i];
      // A list is used up one by one; its last answer stays.
      const r = Array.isArray(a) ? (a.length > 1 ? a.shift() : a[0]) : a;
      return Promise.resolve({ status: 200, body: "", ...r });
    }
    return Promise.resolve(this.handle(method, path, body?.content ?? ""));
  };

  private handle(method: string, full: string, body: string) {
    const [path, query] = full.split("?");
    const ok = (b = "") => ({ status: 200, body: b });
    const no = (status: number) => ({ status, body: "<html>secret page" });
    if (path.endsWith("/createItem")) {
      const at = `${path.slice(0, -11)}/job/${query.slice(5)}`;
      if (this.items.has(at)) return no(400);
      this.items.set(at, body);
      return ok();
    }
    if (path.endsWith("/createCredentials")) {
      const id = child(parseXml(body), "id")!.text;
      this.creds.set(`${path.slice(0, -18)}/credential/${id}`, body);
      return ok();
    }
    if (path.endsWith("/_/api/json")) {
      const at = path.slice(0, -9);
      return ok(JSON.stringify({
        credentials: [...this.creds.keys()]
          .filter((k) => k.startsWith(at + "/credential/"))
          .map((k) => ({ id: k.split("/").pop() })),
      }));
    }
    if (path.endsWith("/api/json")) {
      const at = path.slice(0, -9);
      if (at && !this.items.has(at)) return no(404);
      const jobs = [...this.items].filter(([k]) =>
        k.startsWith(at + "/job/") && !k.slice(at.length + 5).includes("/")
      ).map(([k, x]) => ({
        _class: parseXml(x).name === FOLDER ? FOLDER : "x.WorkflowJob",
        name: decodeURIComponent(k.split("/").pop()!),
      }));
      return ok(JSON.stringify({ jobs, buildable: true, property: [] }));
    }
    const at = path.replace(/\/(config\.xml)?$/, "");
    const map = at.includes("/credential/") ? this.creds : this.items;
    if (!map.has(at)) return no(404);
    if (method === "DELETE") {
      for (const k of [...this.items.keys(), ...this.creds.keys()]) {
        if (k === at || k.startsWith(at + "/")) {
          this.items.delete(k);
          this.creds.delete(k);
        }
      }
      return { status: 204, body: "" };
    }
    if (method === "POST") {
      map.set(at, body);
      return ok();
    }
    return ok(
      map === this.creds
        ? map.get(at)!.replace(
          /<(password|secret|privateKey)>[^<]*</g,
          "<$1><secret-redacted/><",
        )
        : map.get(at)!,
    );
  }
}

function setup(declared: Any = {}, stored: Any = {}, signal?: AbortSignal) {
  const fake = new FakeJenkins();
  const store: Record<string, Any> = { ...stored };
  let logs: Any[] = [];
  const run = async (method: string, args: Any = {}, over: Any = {}) => {
    const t = createModelTestContext({
      globalArgs: behavior.globalArguments.parse({
        url: "https://ci.example.com/",
        username: "bot",
        apiToken: "tok-en",
        ...declared,
        ...over,
      }),
      storedResources: store,
      ...(signal ? { signal } : {}),
    });
    const m = (behavior.methods as Any)[method];
    try {
      await m.execute(
        { ...m.arguments.parse(args), _transport: fake.transport },
        t.context,
      );
    } finally {
      for (const r of t.getWrittenResources()) store[r.name] = r.data;
      logs = t.getLogs();
    }
    return store[method === "build" ? "build-j" : method];
  };
  return { fake, store, run, logs: () => logs };
}

const secret = (over: Any = {}) => ({
  kind: "secretText",
  id: "t",
  secret: "hunter2",
  ...over,
});

Deno.test("item paths", () => {
  assertEquals(itemUrl("a b/c"), "/job/a%20b/job/c");
  for (const p of ["a", "a/b", "a b", "ü"]) assert(isItemPath(p), p);
  for (
    const p of ["", "/a", "a/", "a//b", "..", "a/../b", "a?b", "a%2f", " a"]
  ) {
    assertEquals(isItemPath(p), false, p);
  }
});

Deno.test("secret hashes are salted and match only their secret", () => {
  const h = hashSecret("x");
  assert(h !== hashSecret("x"));
  assert(secretMatches("x", h));
  assertEquals(secretMatches("y", h), false);
  assertEquals(secretMatches("x", "junk"), false);
});

Deno.test("apply runs parents first, then plan is in sync", async () => {
  const { fake, store, run } = setup({
    jobs: [{ path: "a/b/j", script: "echo 1" }],
    credentials: [secret({ folder: "a/b" })],
    folders: [{ path: "a/b" }, { path: "a" }],
  });
  const p = await run("plan");
  assertEquals(p.changes.length, 4);
  assertEquals(fake.writes, []);
  assertEquals((await run("apply")).status, "changed");
  assertEquals(fake.writes, [
    "POST /createItem?name=a",
    "POST /job/a/createItem?name=b",
    "POST /job/a/job/b/credentials/store/folder/domain/_/createCredentials",
    "POST /job/a/job/b/createItem?name=j",
  ]);
  fake.writes = [];
  assertEquals((await run("plan")).inSync, true);
  assertEquals((await run("apply")).status, "unchanged");
  assertEquals(fake.writes, []);
  assertEquals(JSON.stringify(store).includes("hunter2"), false);
});

Deno.test("an existing credential is set once, then only when it changes", async () => {
  const { fake, run } = setup({ credentials: [secret()] });
  fake.creds.set(
    "/credentials/store/system/domain/_/credential/t",
    `<org.jenkinsci.plugins.plaincredentials.impl.StringCredentialsImpl><id>t</id><secret>old</secret></org.jenkinsci.plugins.plaincredentials.impl.StringCredentialsImpl>`,
  );
  assertStringIncludes((await run("apply")).applied[0].detail[0], "not set");
  assertEquals((await run("apply")).status, "unchanged");
  const a = await run("apply", { rewriteSecrets: true });
  assertEquals(a.applied.length, 1);
  const b = await run("apply", {}, { credentials: [secret({ secret: "n" })] });
  assertEquals(b.applied[0].detail, ["secret"]);
});

Deno.test("state of another controller is not used", async () => {
  const { store, run } = setup({ credentials: [secret()] });
  await run("apply");
  store.state.url = "https://other.example.com";
  assertEquals((await run("plan")).changes.length, 1);
});

Deno.test("a folder update keeps everything else in the folder", async () => {
  const { fake, run } = setup({ folders: [{ path: "a", description: "new" }] });
  fake.items.set(
    "/job/a",
    writeXml(el(FOLDER, [
      el("description", "old"),
      el("properties", [el("creds", "{AQAAABAAAA}")]),
    ])),
  );
  await run("apply");
  assertStringIncludes(
    fake.items.get("/job/a")!,
    "<creds>{AQAAABAAAA}</creds>",
  );
  assertStringIncludes(fake.items.get("/job/a")!, "new");
});

Deno.test("a job Jenkins rewrites is unchanged, until someone edits it", async () => {
  const { fake, run } = setup({
    jobs: [{ path: "j", configXml: "<project><a>1</a></project>" }],
  });
  const post = fake.transport;
  fake.transport = async (m, p, b) => {
    const r = await post(m, p, b);
    if (m === "POST") {
      fake.items.set(
        "/job/j",
        `<project plugin="x@2"><a>1</a><b>2</b></project>`,
      );
    }
    return r;
  };
  await run("apply");
  assertEquals((await run("plan")).inSync, true);
  fake.items.set("/job/j", "<project><a>1</a><b>3</b></project>");
  assertEquals((await run("plan")).changes[0].detail, ["project/b: removed"]);
});

Deno.test("conflicts stop apply before any write", async () => {
  const { fake, store, run } = setup({
    folders: [{ path: "job" }, { path: "new" }],
    jobs: [{ path: "folder", script: "x" }, { path: "free", script: "x" }, {
      path: "nowhere/j",
      script: "x",
    }],
    credentials: [secret()],
    absentJobs: ["dir"],
    absentFolders: ["plain"],
  });
  for (const f of ["folder", "dir"]) {
    fake.items.set(`/job/${f}`, `<${FOLDER}/>`);
  }
  for (const f of ["job", "free", "plain"]) {
    fake.items.set(`/job/${f}`, "<project/>");
  }
  fake.creds.set("/credentials/store/system/domain/_/credential/t", "<other/>");
  await assertRejects(() => run("apply"), Error, "Nothing applied");
  assertEquals(store.apply.status, "conflict");
  assertEquals(store.apply.conflicts.length, 7);
  assertEquals(fake.writes, []);
});

Deno.test("a failed write stops, and what came before it is kept", async () => {
  const { fake, store, run } = setup({
    credentials: [secret()],
    jobs: [{ path: "j", script: "x" }, { path: "k", script: "x" }],
  });
  fake.answers = [["/createItem?name=j", {
    status: 400,
    error: "bad job",
    body: "hunter2",
  }]];
  const e = await assertRejects(() => run("apply"), Error, "bad job");
  assertEquals(e.message.includes("hunter2"), false);
  assertEquals(store.apply.status, "failed");
  assertEquals(store.apply.applied.map((c: Any) => c.id), ["t"]);
  assert(JSON.parse(store.state.secrets).t);
  assertEquals(fake.writes.length, 2);
});

Deno.test("secret hashes are one sensitive string", async () => {
  // Swamp gives a sensitive field back as a string, so it must be one here.
  const shape = behavior.resources.state.schema.shape;
  assertEquals(shape.secrets.meta()?.sensitive, true);
  const { store, run } = setup({ credentials: [secret()] });
  await run("apply");
  assertEquals(typeof store.state.secrets, "string");
  assertEquals((await run("plan")).inSync, true);
  await run("apply", {}, { credentials: [], absentCredentials: [{ id: "t" }] });
  assertEquals(store.state.secrets, "{}");
});

Deno.test("hashes gone from the vault are made again; a broken vault stops", async () => {
  const run = (code: string) => {
    const fake = new FakeJenkins();
    const t = createModelTestContext({
      globalArgs: behavior.globalArguments.parse({
        url: "https://ci.example.com",
        username: "u",
        apiToken: "tok-en",
        credentials: [secret()],
      }),
    });
    const m = (behavior.methods as Any).apply;
    const readResource = () =>
      Promise.reject(Object.assign(new Error("vault"), { code }));
    return {
      fake,
      done: m.execute(
        { ...m.arguments.parse({}), _transport: fake.transport },
        { ...t.context, readResource },
      ) as Promise<unknown>,
    };
  };
  const gone = run("secret_not_found");
  await gone.done;
  assertEquals(gone.fake.writes.length, 1);
  const broken = run("denied");
  await assertRejects(() => broken.done, Error, "vault");
  assertEquals(broken.fake.writes, []);
});

Deno.test("nothing unlisted is deleted, and it is reported", async () => {
  const { fake, run } = setup({ absentFolders: ["old"] });
  fake.items.set("/job/old", `<${FOLDER}/>`);
  fake.items.set("/job/old/job/x", "<project/>");
  fake.items.set("/job/mine", "<project/>");
  fake.creds.set("/credentials/store/system/domain/_/credential/c", "<x/>");
  const a = await run("apply");
  assertEquals(a.applied[0].detail, ["deletes the 1 item(s) in it"]);
  assertEquals(a.unmanaged, { items: ["mine"], credentials: ["c"] });
  assertEquals([...fake.items.keys()], ["/job/mine"]);
});

Deno.test("contradicting states are refused", async () => {
  const cases: Array<[Any, string]> = [
    [{ jobs: [{ path: "a", script: "x" }], folders: [{ path: "A" }] }, "twice"],
    [
      { jobs: [{ path: "a", script: "x" }], absentJobs: ["a"] },
      "both declared",
    ],
    [{ credentials: [secret()], absentCredentials: [{ id: "t" }] }, "both"],
    [{ folders: [{ path: "a/b" }], absentFolders: ["a"] }, "absentFolders"],
    [{ credentials: [secret({ secret: "${{ vault }}" })] }, "unresolved"],
    [{ jobs: [{ path: "a", configXml: "<a>" }] }, "XML"],
    [{ jobs: [{ path: "a", configXml: `<${FOLDER}/>` }] }, "use folders"],
  ];
  for (const [declared, why] of cases) {
    const { fake, run } = setup(declared);
    await assertRejects(() => run("apply"), Error, why);
    assertEquals(fake.writes, []);
  }
});

Deno.test("arguments that cannot work are refused", () => {
  const ok = (over: Any) =>
    behavior.globalArguments.safeParse({
      url: "https://ci",
      username: "u",
      apiToken: "t",
      ...over,
    }).success;
  assert(ok({}));
  for (
    const bad of [
      { url: "https://u:p@ci" },
      { url: "ftp://ci" },
      { jobs: [{ path: "a" }] },
      { jobs: [{ path: "a", script: "x", configXml: "<a/>" }] },
      { jobs: [{ path: "a", git: { url: "https://u:pw@git/x" } }] },
      { credentials: [secret({ id: "a/b" })] },
    ]
  ) assertEquals(ok(bad), false, JSON.stringify(bad));
  assert(ok({ jobs: [{ path: "a", git: { url: "ssh://git@h:22/x" } }] }));
  assert(ok({ jobs: [{ path: "a", git: { url: "git@h:x/y.git" } }] }));
});

Deno.test("refusals are explained", async () => {
  for (
    const [answer, why] of [
      [{ status: 401 }, "API token"],
      [{ status: 403 }, "permission"],
      [{ status: 503 }, "starting"],
      [{ status: 200, body: "<html>" }, "not JSON"],
    ] as Array<[Any, string]>
  ) {
    const { fake, run } = setup();
    fake.answers = [["/", answer]];
    await assertRejects(() => run("plan"), Error, why);
  }
});

const QUEUED = { status: 201, location: "https://ci/queue/item/7/" };
const json = (v: unknown) => ({ body: JSON.stringify(v) });

function buildSetup(signal?: AbortSignal) {
  const s = setup({}, {}, signal);
  s.fake.answers = [
    ["/job/j/build?", QUEUED],
    ["/queue/item/7/", [
      json({ why: "x" }),
      json({ executable: { number: 3 } }),
    ]],
    ["/job/j/3/api", [
      json({ building: true, result: null }),
      json({ building: false, result: "SUCCESS", duration: 1500 }),
    ]],
    ["/job/j/3/consoleText", { body: "a\nb\r\nc\n" }],
    ["/job/j/api", json({ buildable: true, property: [{}] })],
  ];
  return s;
}
const B = { job: "j", pollSeconds: 0.01 };

Deno.test("build waits for the queue and the build", async () => {
  const { run, fake } = buildSetup();
  const b = await run("build", { ...B, consoleLines: 2 });
  assertEquals([b.number, b.status, b.result], [3, "finished", "SUCCESS"]);
  assertEquals([b.durationSeconds, b.console], [1.5, ["b", "c"]]);
  assertEquals(b.consoleTruncated, true);
  assertEquals(b.buildUrl, "https://ci.example.com/job/j/3/");
  assertEquals(fake.writes.length, 1);
});

Deno.test("a finished build counts, also when its output cannot be read", async () => {
  const { run, fake } = buildSetup();
  fake.answers[3][1] = { status: 500 };
  const b = await run("build", B);
  assertEquals([b.result, b.console, b.consoleTruncated], [
    "SUCCESS",
    [],
    null,
  ]);
});

Deno.test("build outlasts short trouble, not lasting or real refusals", async () => {
  const down = { status: 503 };
  const done = json({ building: false, result: "SUCCESS", duration: 1 });
  const s = buildSetup();
  s.fake.answers[2][1] = [down, down, down, down, done];
  assertEquals((await s.run("build", B)).result, "SUCCESS");

  for (const [answers, why] of [[[down], "503"], [[{ status: 401 }], "401"]]) {
    const { run, fake, store } = buildSetup();
    fake.answers[2][1] = answers;
    await assertRejects(() => run("build", B), Error, why as string);
    assertEquals([store["build-j"].status, store["build-j"].number], [
      "running",
      3,
    ]);
    assertEquals(fake.writes.length, 1);
  }
});

Deno.test("no two jobs share a build record", () => {
  assertEquals(buildRecordName("team/my-app"), "build-team--my-app");
  const paths = ["a/b", "a--b", "a-/b", "a/-b", "a b", "a_b", "ü", "ö"];
  const names = paths.map(buildRecordName);
  assertEquals(new Set(names).size, paths.length);
  for (const n of names) assert(/^[A-Za-z0-9_.-]+$/.test(n), n);
});

Deno.test("deleting a folder keeps the state of a credential of its name", async () => {
  const { run } = setup({
    folders: [{ path: "t" }],
    credentials: [secret(), secret({ folder: "t", id: "in" })],
  });
  await run("apply");
  const after = { folders: [], absentFolders: ["t"], credentials: [secret()] };
  await run("apply", {}, after);
  assertEquals((await run("plan", {}, after)).inSync, true);
});

Deno.test("over HTTP: signs in, keeps the end of a long output, times out", async () => {
  const line = "x".repeat(99) + "\n";
  const stop = new AbortController();
  const posts: string[] = [];
  const server = Deno.serve(
    {
      port: 0,
      hostname: "127.0.0.1",
      signal: stop.signal,
      onListen: () => {},
    },
    async (req) => {
      const { pathname: p } = new URL(req.url);
      if (req.headers.get("authorization") !== `Basic ${btoa("u:tok-en")}`) {
        return new Response("", { status: 401 });
      }
      if (req.method === "POST") posts.push(p);
      if (p === "/job/slow/build") {
        await new Promise((r) => setTimeout(r, 1500));
      }
      if (p.endsWith("/build")) {
        return new Response("", {
          status: 201,
          headers: { location: QUEUED.location },
        });
      }
      if (p.startsWith("/queue/")) {
        return Response.json({ executable: { number: 3 } });
      }
      if (p.endsWith("/consoleText")) {
        return new Response("first\n" + line.repeat(60_000) + "last\n");
      }
      if (p === "/job/j/3/api/json") {
        return Response.json({
          building: false,
          result: "SUCCESS",
          duration: 1,
        });
      }
      return Response.json({ buildable: true, property: [] });
    },
  );
  try {
    const m = (behavior.methods as Any).build;
    const run = async (args: Any, apiToken = "tok-en") => {
      const t = createModelTestContext({
        globalArgs: behavior.globalArguments.parse({
          url: `http://127.0.0.1:${server.addr.port}`,
          username: "u",
          apiToken,
          timeoutSeconds: 1,
        }),
      });
      await m.execute(m.arguments.parse({ ...B, ...args }), t.context);
      return t.getWrittenResources()[0].data as Any;
    };
    const b = await run({ consoleLines: 2000 });
    assertEquals([b.console.length, b.console.at(-1)], [2000, "last"]);
    assertEquals([b.console[0].length, b.consoleTruncated], [99, true]);
    await assertRejects(() => run({}, "wrong"), Error, "401");
    await assertRejects(
      () => run({ job: "slow" }),
      Error,
      "timed out after 1 s",
    );
    // Sent once: a second one would start a second build.
    await new Promise((r) => setTimeout(r, 700));
    assertEquals(posts, ["/job/j/build", "/job/slow/build"]);
  } finally {
    // Not shutdown(): that waits for idle keep-alive connections.
    stop.abort();
    await server.finished;
  }
});

Deno.test("build without waiting", async () => {
  const b = await buildSetup().run("build", { ...B, wait: false });
  assertEquals([b.status, b.queueId, b.number], ["queued", 7, null]);
});

Deno.test("unstable fails unless accepted", async () => {
  for (const acceptUnstable of [false, true]) {
    const { run, fake, store } = buildSetup();
    fake.answers[2][1] = json({ building: false, result: "UNSTABLE" });
    const p = run("build", { ...B, acceptUnstable });
    if (acceptUnstable) await p;
    else await assertRejects(() => p, Error, "UNSTABLE");
    assertEquals(store["build-j"].result, "UNSTABLE");
  }
});

Deno.test("a build cancelled in the queue fails", async () => {
  const { run, fake, store } = buildSetup();
  fake.answers[1][1] = json({ cancelled: true });
  await assertRejects(() => run("build", B), Error, "cancelled in the queue");
  assertEquals(store["build-j"].status, "cancelled");
});

Deno.test("a cancelled run records the build it leaves behind", async () => {
  const c = new AbortController();
  const { run, fake, store } = buildSetup(c.signal);
  fake.answers[2][1] = json({ building: true });
  setTimeout(() => c.abort(), 50);
  await assertRejects(() => run("build", B), Error, "cancelled");
  assertEquals([store["build-j"].status, store["build-j"].number], [
    "running",
    3,
  ]);
});

Deno.test("overview works without the right to read plugins", async () => {
  const { run, fake } = setup();
  fake.answers = [
    ["/api/json?tree=quieting", {
      ...json({ quietingDown: false }),
      version: "2.580.3",
    }],
    ["/computer/", json({ computer: [{ displayName: "n", offline: true }] })],
    ["/queue/", json({ items: [{ why: "w", task: { fullName: "a/b" } }] })],
    ["/pluginManager/", { status: 403 }],
    [
      "/api/json?tree=jobs",
      json({
        jobs: [{
          name: "j",
          _class: "x.WorkflowJob",
          color: "disabled",
          lastBuild: { number: 2, result: "FAILURE", timestamp: 0 },
        }],
      }),
    ],
  ];
  const o = await run("overview");
  assertEquals([o.version, o.plugins, o.queue[0].job], [
    "2.580.3",
    null,
    "a/b",
  ]);
  assertEquals([o.jobs[0].disabled, o.jobs[0].lastBuild.number], [true, 2]);
});
