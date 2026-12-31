/**
 * Runs the behavior against a real Jenkins. Skipped unless JENKINS_TEST_URL,
 * JENKINS_TEST_USER and JENKINS_TEST_TOKEN are set. Use a disposable
 * controller: it creates and deletes a folder `swamp-live-test`.
 *
 * @module
 */
import { assert, assertEquals, assertRejects } from "jsr:@std/assert@1.0.19";
import { createModelTestContext } from "jsr:@swamp-club/swamp-testing@0.20261211.92";
import { behavior } from "./jenkins.ts";

// deno-lint-ignore no-explicit-any
type Any = any;
const env = (n: string) => Deno.env.get(n) ?? "";
const url = env("JENKINS_TEST_URL");
const F = "swamp-live-test";

const schema = behavior.globalArguments;
let store: Record<string, Any> = {};

async function run(
  method: "plan" | "apply" | "build" | "overview",
  declared: Any,
  args: Any = {},
): Promise<Any> {
  const { context, getWrittenResources } = createModelTestContext({
    globalArgs: schema.parse({
      url,
      username: env("JENKINS_TEST_USER"),
      apiToken: env("JENKINS_TEST_TOKEN"),
      ...declared,
    }),
    storedResources: store,
  });
  const m = behavior.methods[method] as Any;
  try {
    await m.execute(m.arguments.parse(args), context);
  } finally {
    for (const r of getWrittenResources()) store[r.name] = r.data;
  }
  return getWrittenResources().at(-1)!.data;
}

const key =
  `-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----`;
const declared = {
  folders: [
    { path: F, displayName: "Live", description: "a & b" },
    { path: `${F}/sub` },
  ],
  credentials: [
    {
      kind: "usernamePassword",
      id: "up",
      folder: F,
      username: "u",
      password: "p<&>1",
    },
    {
      kind: "secretText",
      id: "txt",
      folder: F,
      secret: "s3cret-value",
      description: "d",
    },
    {
      kind: "sshKey",
      id: "key",
      folder: F,
      username: "git",
      privateKey: key,
      passphrase: "x",
    },
  ],
  jobs: [{
    path: `${F}/hello`,
    description: "line1\nline2 <b>",
    script:
      `node { withCredentials([string(credentialsId: 'txt', variable: 'S')]) { sh 'echo "len \${#S} $WHO"; echo $S' } }`,
    parameters: [
      { kind: "string", name: "WHO", default: "world" },
      { kind: "boolean", name: "DRY", default: true },
      { kind: "choice", name: "ENV", choices: ["dev", "prod"] },
    ],
    keepBuilds: 5,
    concurrent: false,
  }, {
    path: `${F}/sub/repo`,
    git: { url: "https://git.example.com/a.git", credentialsId: "up" },
    cron: "H 2 * * *",
    pollScm: "H/5 * * * *",
    disabled: true,
  }, {
    path: `${F}/fails`,
    script: "error 'no'",
  }, {
    path: `${F}/slow`,
    script: "sleep 20",
  }, {
    // Bare XML: Jenkins fills in many fields when it stores this.
    path: `${F}/free`,
    configXml:
      "<project><description>f</description><builders><hudson.tasks.Shell><command>true</command></hudson.tasks.Shell></builders></project>",
  }],
};

Deno.test({
  name: "live: apply, idempotence, drift, builds, removal",
  ignore: !url,
  fn: async (t) => {
    store = {};
    const v = (over: Any) => ({ ...declared, ...over });
    await run("apply", { absentFolders: [F] });

    await t.step("creates everything", async () => {
      const a = await run("apply", declared);
      assertEquals(a.status, "changed");
      assertEquals(a.applied.length, 10);
      assertEquals(JSON.stringify(store).includes("s3cret-value"), false);
    });
    await t.step("then has nothing to do", async () => {
      const p = await run("plan", declared);
      assertEquals(p.changes, []);
      assertEquals(p.inSync, true);
      assertEquals((await run("apply", declared)).status, "unchanged");
    });
    await t.step(
      "without state, only what cannot be compared is set",
      async () => {
        const { state, ...rest } = store;
        store = rest;
        const p = await run("plan", declared);
        assertEquals(
          p.changes.map((c: Any) => c.id).sort(),
          [`${F}/free`, `${F}/key`, `${F}/txt`, `${F}/up`],
        );
        store.state = state;
      },
    );
    await t.step("a folder update keeps the folder's credentials", async () => {
      const d = v({
        folders: [
          { path: F, displayName: "New", description: "" },
          declared.folders[1],
        ],
      });
      const a = await run("apply", d);
      assertEquals(a.applied.map((c: Any) => [c.kind, c.detail]), [
        ["folder", ["displayName", "description"]],
      ]);
      assertEquals((await run("plan", d)).inSync, true);
      const b = await run("build", d, { job: `${F}/hello`, pollSeconds: 0.5 });
      assertEquals(b.result, "SUCCESS");
      assert(b.console.some((l: string) => l.includes("len 12 world")));
      assert(b.console.some((l: string) => l.includes("****")));
    });
    await t.step("the folder goes back", async () => {
      assertEquals((await run("apply", declared)).applied.length, 1);
    });
    await t.step("builds with parameters and reports failures", async () => {
      const b = await run("build", declared, {
        job: `${F}/hello`,
        parameters: { WHO: "you & me=1", DRY: false },
        pollSeconds: 0.5,
      });
      assert(b.console.some((l: string) => l.includes("you & me=1")));
      assertEquals(b.parameters, ["WHO", "DRY"]);
      await assertRejects(
        () =>
          run("build", declared, { job: `${F}/hello`, parameters: { NO: 1 } }),
        Error,
        "no parameter NO",
      );
      await assertRejects(
        () => run("build", declared, { job: `${F}/fails`, pollSeconds: 0.5 }),
        Error,
        "FAILURE",
      );
      await assertRejects(
        () => run("build", declared, { job: `${F}/sub/repo` }),
        Error,
        "disabled",
      );
      await assertRejects(
        () =>
          run("build", declared, {
            job: `${F}/slow`,
            timeoutSeconds: 2,
            pollSeconds: 0.5,
          }),
        Error,
        "goes on in Jenkins",
      );
      assertEquals(store[`build-${F}--slow`].status, "running");
    });
    await t.step("changed secret, job and kind", async () => {
      const creds = structuredClone(declared.credentials) as Any[];
      creds[1].secret = "other";
      const jobs = structuredClone(declared.jobs) as Any[];
      jobs[1].cron = "H 3 * * *";
      const d = v({ credentials: creds, jobs });
      const a = await run("apply", d);
      assertEquals(a.applied.map((c: Any) => c.id), [
        `${F}/txt`,
        `${F}/sub/repo`,
      ]);
      assertEquals((await run("plan", d)).inSync, true);
      jobs[4] = { path: `${F}/free`, script: "echo 1" };
      await assertRejects(
        () => run("apply", v({ jobs })),
        Error,
        "another type",
      );
    });
    await t.step("overview", async () => {
      const o = await run("overview", {});
      assert(o.folders.includes(`${F}/sub`));
      assertEquals(
        o.jobs.find((j: Any) => j.path === `${F}/fails`).lastBuild.result,
        "FAILURE",
      );
      assert(o.plugins.installed > 0 && o.nodes.length > 0);
    });
    await t.step("wrong token", async () => {
      await assertRejects(
        () => run("plan", { apiToken: "nope" }),
        Error,
        "wrong user name or API token",
      );
    });
    await t.step("removes only what is listed", async () => {
      const a = await run("apply", {
        absentJobs: [`${F}/fails`, `${F}/not-there`],
        absentCredentials: [{ id: "up", folder: F }],
      });
      assertEquals(a.applied.length, 2);
      assert(a.unmanaged.items.includes(`${F}/hello`));
      assertEquals(
        (await run("apply", { absentFolders: [F] })).applied.length,
        1,
      );
      assertEquals(store.state.jobs, {});
      assertEquals(store.state.secrets, "{}");
      assertEquals((await run("plan", { absentFolders: [F] })).inSync, true);
    });
  },
});
