/**
 * Manages what is inside a Jenkins controller through its HTTP API.
 *
 * The definition declares folders, credentials and pipeline jobs. `plan`
 * compares them with the controller and changes nothing; `apply` makes the
 * controller match. Nothing is removed unless an `absent*` argument lists it.
 * `build` starts a job, waits for it and records the result. `overview`
 * records versions, nodes, the queue, jobs and pending plugin updates.
 *
 * Jenkins never gives a stored secret back, and it rewrites job
 * configurations when it saves them. So `apply` keeps a `state` record: a
 * salted scrypt hash of each secret it set, and a hash of each job as Jenkins
 * stored it. That is how a second `apply` knows there is nothing to do, and
 * how a job edited in the UI is noticed. A secret changed in the UI is not.
 *
 * Connects with a user name and an API token. A password does not work:
 * Jenkins wants a CSRF crumb with it.
 *
 * @module
 */
import { z } from "npm:zod@4";
import https from "node:https";
import http from "node:http";
import { Buffer } from "node:buffer";
import {
  createHash,
  randomBytes,
  scryptSync,
  timingSafeEqual,
} from "node:crypto";
import { isIP } from "node:net";
import {
  child,
  diffPaths,
  el,
  normalize,
  parseXml,
  writeXml,
  type XmlNode,
} from "./_lib/xml.ts";

// ---------------------------------------------------------------------------
// Arguments
// ---------------------------------------------------------------------------

/** True for an item path such as `team/app` that Jenkins accepts. */
export function isItemPath(p: string): boolean {
  return p.split("/").every((s) =>
    s !== "" && s === s.trim() && !/^\.+$/.test(s) && !s.endsWith(".") &&
    // deno-lint-ignore no-control-regex
    !/[?*\\%!@#$^&|<>\[\]:;\x00-\x1f\x7f]/.test(s)
  );
}

const ItemPath = z.string().max(1000).refine(isItemPath, {
  message:
    "must be names joined with /, without a leading or trailing / and without any of ? * \\ % ! @ # $ ^ & | < > [ ] : ;",
});
const CredentialId = z.string().regex(/^[A-Za-z0-9_.-]{1,255}$/, {
  message: "may only have letters, digits, _ . and -",
});
const Secret = z.string().min(1).meta({ sensitive: true });

/** A folder the controller must have. */
export const FolderSchema = z.object({
  path: ItemPath.describe("Folder path, e.g. `team` or `team/apps`."),
  displayName: z.string().optional().describe(
    "Name shown in the UI. Left as Jenkins has it when unset.",
  ),
  description: z.string().optional().describe(
    "Description. Left as Jenkins has it when unset.",
  ),
});

const credentialBase = {
  id: CredentialId.describe("Credential ID, as jobs refer to it."),
  folder: ItemPath.optional().describe(
    "Keep it in this folder, for the jobs in it only. Default: the global store, for every job.",
  ),
  description: z.string().default("").describe("Description."),
};

/** A credential the controller must have. */
// swamp-quality-ignore credentials-sensitive-field: a schema, not a value; the secret fields in it are marked
export const CredentialSchema = z.discriminatedUnion("kind", [
  z.object({
    kind: z.literal("usernamePassword"),
    ...credentialBase,
    username: z.string().min(1).describe("User name."),
    password: Secret.describe("Password. Wire it with vault.get(...)."),
  }),
  z.object({
    kind: z.literal("secretText"),
    ...credentialBase,
    secret: Secret.describe(
      "The secret, e.g. an API token. Wire it with vault.get(...).",
    ),
  }),
  z.object({
    kind: z.literal("sshKey"),
    ...credentialBase,
    username: z.string().min(1).describe("SSH user name, e.g. git."),
    privateKey: Secret.describe(
      "Private key, PEM or OpenSSH. Wire it with vault.get(...).",
    ),
    passphrase: Secret.optional().describe("Passphrase of the key, if any."),
  }),
]);

const parameterBase = {
  name: z.string().regex(/^[A-Za-z_][A-Za-z0-9_]*$/).describe(
    "Parameter name, an environment variable in the build.",
  ),
  description: z.string().default("").describe("Description."),
};

/** A build parameter of a job. */
export const ParameterSchema = z.discriminatedUnion("kind", [
  z.object({
    kind: z.literal("string"),
    ...parameterBase,
    default: z.string().default("").describe("Default value."),
  }),
  z.object({
    kind: z.literal("boolean"),
    ...parameterBase,
    default: z.boolean().default(false).describe("Default value."),
  }),
  z.object({
    kind: z.literal("choice"),
    ...parameterBase,
    choices: z.array(z.string().min(1)).min(1).describe(
      "Choices; the first is the default.",
    ),
  }),
]);

/** A job the controller must have: a pipeline, or any type as raw XML. */
export const JobSchema = z.object({
  path: ItemPath.describe("Job path, e.g. `build` or `team/app`."),
  description: z.string().default("").describe("Description."),
  git: z.object({
    url: z.string().min(1).refine(
      (u) => !/^[a-z+]+:\/\/[^/@]*:[^/@]*@/i.test(u),
      {
        message: "must not have a password in it; use credentialsId",
      },
    ).describe("Repository URL."),
    branch: z.string().min(1).default("*/main").describe(
      "Branch specifier, e.g. */main or refs/tags/v1.",
    ),
    credentialsId: CredentialId.optional().describe(
      "Credential for the clone, by ID.",
    ),
    scriptPath: z.string().min(1).default("Jenkinsfile").describe(
      "Path of the Jenkinsfile in the repository.",
    ),
    lightweight: z.boolean().default(true).describe(
      "Fetch only the Jenkinsfile to start with, not the whole repository.",
    ),
  }).optional().describe("Pipeline from a Jenkinsfile in a Git repository."),
  script: z.string().min(1).optional().describe(
    "Pipeline script kept in the job itself. It runs in the Groovy sandbox.",
  ),
  configXml: z.string().min(1).optional().describe(
    "The job's whole config.xml, for any other job type. Get one from <job URL>/config.xml. The other fields are not used with it. Never put a secret in it.",
  ),
  parameters: z.array(ParameterSchema).default([]).describe(
    "Build parameters.",
  ),
  cron: z.string().min(1).optional().describe(
    "Schedule, in Jenkins cron syntax, e.g. `H 2 * * *`.",
  ),
  pollScm: z.string().min(1).optional().describe(
    "Schedule for polling the repository for changes, e.g. `H/5 * * * *`.",
  ),
  keepBuilds: z.number().int().min(1).optional().describe(
    "Keep this many builds. Default: all of them.",
  ),
  concurrent: z.boolean().default(true).describe(
    "Allow more than one build at a time.",
  ),
  disabled: z.boolean().default(false).describe("Do not run builds."),
}).refine(
  (j) =>
    [j.git, j.script, j.configXml].filter((x) => x !== undefined).length === 1,
  { message: "needs exactly one of git, script and configXml" },
);

/** A credential that must not exist. */
export const CredentialRefSchema = z.object({
  id: CredentialId.describe("Credential ID."),
  folder: ItemPath.optional().describe(
    "Folder it is in. Default: the global store.",
  ),
});

function isBaseUrl(v: string): boolean {
  try {
    const u = new URL(v);
    return (u.protocol === "https:" || u.protocol === "http:") &&
      !u.username && !u.password && !u.search && !u.hash;
  } catch {
    return false;
  }
}

const GlobalArgsSchema = z.object({
  url: z.string().refine(isBaseUrl, {
    message: "must be an http:// or https:// URL without credentials or query",
  }).describe(
    "Jenkins URL, e.g. https://jenkins.example.com. Use https: the API token travels in every request.",
  ),
  username: z.string().min(1).describe("Jenkins user the token belongs to."),
  apiToken: Secret.describe(
    "API token of that user (user page, Security, API Token). Not the password. Wire it with vault.get(...).",
  ),
  caCert: z.string().optional().describe(
    "PEM CA certificate(s) to trust, for a certificate from a private CA. Default: the system trust store.",
  ),
  skipTlsVerify: z.boolean().default(false).describe(
    "Do not verify the TLS certificate. Use caCert instead where you can.",
  ),
  timeoutSeconds: z.number().int().min(1).max(600).default(30).describe(
    "Time limit for each API request.",
  ),
  folders: z.array(FolderSchema).default([]).describe(
    "Folders that must exist.",
  ),
  credentials: z.array(CredentialSchema).default([]).describe(
    "Credentials that must exist.",
  ),
  jobs: z.array(JobSchema).default([]).describe("Jobs that must exist."),
  absentJobs: z.array(ItemPath).default([]).describe(
    "Jobs to delete if present, with their builds.",
  ),
  absentCredentials: z.array(CredentialRefSchema).default([]).describe(
    "Credentials to delete if present.",
  ),
  absentFolders: z.array(ItemPath).default([]).describe(
    "Folders to delete if present, with every job, build and credential in them.",
  ),
});

/** The behavior's global arguments, after defaults are applied. */
export type GlobalArgs = z.infer<typeof GlobalArgsSchema>;
type Credential = z.infer<typeof CredentialSchema>;
type Job = z.infer<typeof JobSchema>;

const ApplyArgsSchema = z.object({
  rewriteSecrets: z.boolean().default(false).describe(
    "Set every declared credential again, also those that look unchanged. Use it when a secret was changed in the Jenkins UI.",
  ),
});

const BuildArgsSchema = z.object({
  job: ItemPath.describe("Job to build, e.g. team/app."),
  parameters: z.record(
    z.string(),
    z.union([z.string(), z.number(), z.boolean()]),
  ).default({}).describe(
    "Build parameters. The record keeps their names only, but swamp shows the values in the output of the run: no secrets here.",
  ),
  wait: z.boolean().default(true).describe(
    "Wait for the build to finish. False: return once it is queued.",
  ),
  timeoutSeconds: z.number().int().min(1).max(86400).default(1800).describe(
    "Longest wait, queue time included. The build goes on after it.",
  ),
  pollSeconds: z.number().min(0.01).max(300).default(5).describe(
    "Time between two looks at the build.",
  ),
  acceptUnstable: z.boolean().default(false).describe(
    "Count UNSTABLE as success.",
  ),
  consoleLines: z.number().int().min(0).max(2000).default(50).describe(
    "Last lines of the console output to record. Jenkins masks the credentials it knows; other secrets a build prints are recorded. 0: none.",
  ),
});
type BuildArgs = z.infer<typeof BuildArgsSchema>;

// ---------------------------------------------------------------------------
// Records
// ---------------------------------------------------------------------------

const ChangeSchema = z.object({
  action: z.enum(["create", "update", "delete", "conflict"]),
  kind: z.enum(["folder", "credential", "job"]),
  id: z.string().describe("Path; a credential is `[folder/]id`."),
  detail: z.array(z.string()),
});
/** One difference between the declared state and the controller. */
export type Change = z.infer<typeof ChangeSchema>;

const UnmanagedSchema = z.object({
  items: z.array(z.string()).describe("Jobs and folders, by path"),
  credentials: z.array(z.string()).describe(
    "Credentials in the global store and in declared folders",
  ),
}).describe("On the controller, but neither declared nor listed as absent");

const PlanSchema = z.object({
  url: z.string(),
  inSync: z.boolean().describe("True when there is nothing to change."),
  changes: z.array(ChangeSchema),
  conflicts: z.array(ChangeSchema),
  unchanged: z.number(),
  unmanaged: UnmanagedSchema,
  plannedAt: z.string(),
});

const ApplySchema = z.object({
  url: z.string(),
  status: z.enum(["unchanged", "changed", "conflict", "failed"]),
  applied: z.array(ChangeSchema),
  conflicts: z.array(ChangeSchema),
  error: z.string().nullable(),
  unmanaged: UnmanagedSchema,
  appliedAt: z.string(),
});

const StateSchema = z.object({
  url: z.string(),
  jobs: z.record(
    z.string(),
    z.object({
      declared: z.string().describe("SHA-256 of the declared configuration"),
      stored: z.string().describe("SHA-256 of what Jenkins made of it"),
    }),
  ),
  // One JSON string, not a record: swamp gives a sensitive field back as text,
  // and one vault key leaves nothing behind when a credential goes away.
  secrets: z.string().meta({ sensitive: true }).describe(
    "Salted scrypt hash of each secret, as JSON: ID to salt:hash",
  ),
});
type State = Omit<z.infer<typeof StateSchema>, "secrets"> & {
  secrets: Record<string, string>;
};
const HashesSchema = z.record(z.string(), z.string());

const OverviewSchema = z.object({
  url: z.string(),
  version: z.string().nullable(),
  quietingDown: z.boolean(),
  nodes: z.array(z.object({
    name: z.string(),
    offline: z.boolean(),
    executors: z.number(),
    offlineReason: z.string().nullable(),
  })),
  queue: z.array(z.object({
    job: z.string().nullable(),
    why: z.string().nullable(),
    stuck: z.boolean(),
  })),
  folders: z.array(z.string()),
  jobs: z.array(z.object({
    path: z.string(),
    type: z.string(),
    disabled: z.boolean(),
    lastBuild: z.object({
      number: z.number(),
      building: z.boolean(),
      result: z.string().nullable(),
      startedAt: z.string(),
    }).nullable(),
  })),
  plugins: z.object({
    installed: z.number(),
    updates: z.array(z.string()).describe("Plugins with a newer version"),
  }).nullable().describe("null when the user may not read the plugin list"),
  fetchedAt: z.string(),
});

const BuildSchema = z.object({
  url: z.string(),
  job: z.string(),
  parameters: z.array(z.string()).describe("Names of the parameters given"),
  queueId: z.number(),
  number: z.number().nullable(),
  buildUrl: z.string().nullable(),
  status: z.enum(["queued", "running", "finished", "cancelled"]),
  result: z.string().nullable().describe(
    "SUCCESS, UNSTABLE, FAILURE, ABORTED or NOT_BUILT; null until finished",
  ),
  durationSeconds: z.number().nullable(),
  console: z.array(z.string()),
  consoleTruncated: z.boolean().nullable().describe(
    "True when earlier lines were left out; null when the output was not read",
  ),
  recordedAt: z.string(),
});

// ---------------------------------------------------------------------------
// HTTP
// ---------------------------------------------------------------------------

/** A raw HTTP answer from Jenkins. */
export interface HttpResponse {
  status: number;
  body: string;
  /** Location header. */
  location?: string;
  /** X-Error header, where Jenkins puts the reason of a refusal. */
  error?: string;
  /** X-Jenkins header. */
  version?: string;
  /** The start of the body was dropped, to stay within `tailBytes`. */
  truncated?: boolean;
}

/** Sends one request. `path` starts with / and is already percent-encoded. */
export type Transport = (
  method: "GET" | "POST" | "DELETE",
  path: string,
  body?: { type: string; content: string },
  /** Keep about this much of the end of the answer. Default: all of it. */
  tailBytes?: number,
) => Promise<HttpResponse>;

/** Jenkins answered, but not with what was asked for. */
class AnswerError extends Error {
  constructor(message: string, readonly status: number) {
    super(message);
  }
}

/** Worth asking again: no answer at all, or one that says "not now". */
const isTransient = (e: unknown) =>
  !(e instanceof AnswerError) || [429, 502, 503, 504].includes(e.status);

const baseUrl = (url: string) => url.replace(/\/+$/, "");

function nodeTransport(g: GlobalArgs, signal?: AbortSignal): Transport {
  const base = baseUrl(g.url);
  const auth = "Basic " +
    Buffer.from(`${g.username}:${g.apiToken}`, "utf8").toString("base64");
  return (method, path, body, tailBytes = Infinity) => {
    const url = new URL(base + path);
    const secure = url.protocol === "https:";
    const host = url.hostname.replace(/^\[(.*)\]$/, "$1");
    const headers: Record<string, string> = { Authorization: auth };
    if (body) {
      headers["Content-Type"] = body.type;
      headers["Content-Length"] = String(Buffer.byteLength(body.content));
    }
    return new Promise((resolve, reject) => {
      const fail = (e: Error) => {
        clearTimeout(deadline);
        reject(
          new Error(`Jenkins ${method} ${url.pathname}: ${e.message}`),
        );
      };
      const req = (secure ? https : http).request({
        hostname: host,
        port: url.port ? parseInt(url.port, 10) : (secure ? 443 : 80),
        path: url.pathname + url.search,
        method,
        headers,
        // A fresh connection each time. On a reused one, Deno 2.9 answers the
        // deadline below by sending the request again: a build started twice.
        agent: false,
        ...(signal ? { signal } : {}),
        ...(secure
          ? {
            // SNI carries host names only, never an address.
            ...(isIP(host) ? {} : { servername: host }),
            rejectUnauthorized: !g.skipTlsVerify,
            ...(g.caCert ? { ca: g.caCert } : {}),
          }
          : {}),
      }, (res) => {
        const chunks: Buffer[] = [];
        const header = (n: string) => {
          const v = res.headers[n];
          return Array.isArray(v) ? v[0] : v;
        };
        let size = 0, truncated = false;
        res.on("data", (c) => {
          chunks.push(c as Buffer);
          size += c.length;
          while (chunks.length > 1 && size - chunks[0].length >= tailBytes) {
            size -= chunks.shift()!.length;
            truncated = true;
          }
        });
        res.on("error", fail);
        res.on("end", () => {
          clearTimeout(deadline);
          resolve({
            status: res.statusCode ?? 0,
            body: Buffer.concat(chunks).toString("utf8"),
            location: header("location"),
            error: header("x-error"),
            version: header("x-jenkins"),
            truncated,
          });
        });
      });
      // For the whole request, not just an idle socket.
      const deadline = setTimeout(
        () => req.destroy(new Error(`timed out after ${g.timeoutSeconds} s`)),
        g.timeoutSeconds * 1000,
      );
      req.on("error", fail);
      if (body) req.write(body.content);
      req.end();
    });
  };
}

type Json = Record<string, unknown>;
const XML = "application/xml; charset=utf-8";

/** Thin wrapper over a Transport that turns refusals into errors. */
class Api {
  constructor(private t: Transport) {}

  fail(method: string, path: string, r: HttpResponse): never {
    // Error bodies are HTML pages that can quote the request: not repeated.
    const hint = r.status === 401
      ? "wrong user name or API token"
      : r.status === 403
      ? /No valid crumb/.test(r.body)
        ? "use an API token, not a password"
        : "the user lacks a permission this needs"
      : r.status === 503
      ? "Jenkins is starting or not available"
      : "";
    const why = [r.error?.trim(), hint].filter(Boolean).join("; ");
    throw new AnswerError(
      `Jenkins ${method} ${path.split("?")[0]} -> HTTP ${r.status}${
        why ? `: ${why}` : ""
      }`,
      r.status,
    );
  }

  /** GET; null on 404. */
  async raw(path: string, tailBytes?: number): Promise<HttpResponse | null> {
    const r = await this.t("GET", path, undefined, tailBytes);
    if (r.status === 404) return null;
    if (r.status !== 200) this.fail("GET", path, r);
    return r;
  }

  async json<T = Json>(path: string): Promise<T | null> {
    const r = await this.raw(path);
    if (!r) return null;
    try {
      return JSON.parse(r.body) as T;
    } catch {
      throw new AnswerError(
        `Jenkins GET ${path.split("?")[0]}: answer is not JSON`,
        r.status,
      );
    }
  }

  /** GET of a config.xml; null on 404. */
  async xml(path: string): Promise<XmlNode | null> {
    const r = await this.raw(path);
    return r ? parseXml(r.body) : null;
  }

  async postXml(path: string, doc: XmlNode): Promise<void> {
    const r = await this.t("POST", path, { type: XML, content: writeXml(doc) });
    if (r.status !== 200) this.fail("POST", path, r);
  }

  /** POST of a form; returns the answer when its status is expected. */
  async postForm(path: string, form: URLSearchParams): Promise<HttpResponse> {
    const r = await this.t("POST", path, {
      type: "application/x-www-form-urlencoded",
      content: form.toString(),
    });
    if (r.status !== 201) this.fail("POST", path, r);
    return r;
  }

  /** DELETE; a 404 counts as done. */
  async del(path: string): Promise<void> {
    const r = await this.t("DELETE", path);
    if (![200, 204, 404].includes(r.status)) this.fail("DELETE", path, r);
  }
}

// ---------------------------------------------------------------------------
// Paths
// ---------------------------------------------------------------------------

const enc = encodeURIComponent;

/** URL path of an item: `team/app` is `/job/team/job/app`. Empty: the root. */
export function itemUrl(path: string): string {
  return path === ""
    ? ""
    : path.split("/").map((s) => `/job/${enc(s)}`).join("");
}

const parentOf = (p: string) => p.split("/").slice(0, -1).join("/");
const nameOf = (p: string) => p.split("/").pop()!;
const isUnder = (p: string, folder: string) =>
  p === folder || p.startsWith(folder + "/");
const byDepth = (a: string, b: string) =>
  a.split("/").length - b.split("/").length;
const createUrl = (path: string) =>
  `${itemUrl(parentOf(path))}/createItem?name=${enc(nameOf(path))}`;
const storeUrl = (folder?: string) =>
  folder
    ? `${itemUrl(folder)}/credentials/store/folder/domain/_`
    : "/credentials/store/system/domain/_";
const credKey = (c: { id: string; folder?: string }) =>
  c.folder ? `${c.folder}/${c.id}` : c.id;

// ---------------------------------------------------------------------------
// Documents
// ---------------------------------------------------------------------------

const FOLDER = "com.cloudbees.hudson.plugins.folder.Folder";
const PIPELINE = "org.jenkinsci.plugins.workflow";

/** The config.xml of a declared job. */
export function jobXml(j: Job): XmlNode {
  if (j.configXml !== undefined) return parseXml(j.configXml);
  const props: XmlNode[] = [];
  if (j.keepBuilds !== undefined) {
    props.push(el("jenkins.model.BuildDiscarderProperty", [
      el("strategy", [
        el("daysToKeep", -1),
        el("numToKeep", j.keepBuilds),
        el("artifactDaysToKeep", -1),
        el("artifactNumToKeep", -1),
        el("removeLastBuild", false),
      ], { class: "hudson.tasks.LogRotator" }),
    ]));
  }
  if (!j.concurrent) {
    props.push(
      el(`${PIPELINE}.job.properties.DisableConcurrentBuildsJobProperty`, [
        el("abortPrevious", false),
      ]),
    );
  }
  if (j.parameters.length) {
    props.push(el("hudson.model.ParametersDefinitionProperty", [
      el(
        "parameterDefinitions",
        j.parameters.map((p) => {
          const head = [el("name", p.name), el("description", p.description)];
          if (p.kind === "string") {
            return el("hudson.model.StringParameterDefinition", [
              ...head,
              el("defaultValue", p.default),
              el("trim", false),
            ]);
          }
          if (p.kind === "boolean") {
            return el("hudson.model.BooleanParameterDefinition", [
              ...head,
              el("defaultValue", p.default),
            ]);
          }
          return el("hudson.model.ChoiceParameterDefinition", [
            ...head,
            el("choices", [
              el("a", p.choices.map((c) => el("string", c)), {
                class: "string-array",
              }),
            ], { class: "java.util.Arrays$ArrayList" }),
          ]);
        }),
      ),
    ]));
  }
  const triggers: XmlNode[] = [];
  if (j.cron) {
    triggers.push(el("hudson.triggers.TimerTrigger", [el("spec", j.cron)]));
  }
  if (j.pollScm) {
    triggers.push(el("hudson.triggers.SCMTrigger", [
      el("spec", j.pollScm),
      el("ignorePostCommitHooks", false),
    ]));
  }
  if (triggers.length) {
    props.push(el(`${PIPELINE}.job.properties.PipelineTriggersJobProperty`, [
      el("triggers", triggers),
    ]));
  }
  const definition = j.git
    ? el("definition", [
      el("scm", [
        el("configVersion", 2),
        el("userRemoteConfigs", [
          el("hudson.plugins.git.UserRemoteConfig", [
            el("url", j.git.url),
            ...(j.git.credentialsId
              ? [el("credentialsId", j.git.credentialsId)]
              : []),
          ]),
        ]),
        el("branches", [
          el("hudson.plugins.git.BranchSpec", [el("name", j.git.branch)]),
        ]),
        el("doGenerateSubmoduleConfigurations", false),
        el("submoduleCfg", "", { class: "empty-list" }),
        el("extensions"),
      ], { class: "hudson.plugins.git.GitSCM" }),
      el("scriptPath", j.git.scriptPath),
      el("lightweight", j.git.lightweight),
    ], { class: `${PIPELINE}.cps.CpsScmFlowDefinition` })
    : el("definition", [el("script", j.script!), el("sandbox", true)], {
      class: `${PIPELINE}.cps.CpsFlowDefinition`,
    });
  return el("flow-definition", [
    el("description", j.description),
    el("keepDependencies", false),
    el("properties", props),
    definition,
    el("disabled", j.disabled),
  ]);
}

/** The XML of a declared credential, secret included. */
export function credentialXml(c: Credential): XmlNode {
  const head = [
    el("scope", "GLOBAL"),
    el("id", c.id),
    el("description", c.description),
  ];
  switch (c.kind) {
    case "usernamePassword":
      return el(
        "com.cloudbees.plugins.credentials.impl.UsernamePasswordCredentialsImpl",
        [
          ...head,
          el("username", c.username),
          el("password", c.password),
          el("usernameSecret", false),
        ],
      );
    case "secretText":
      return el(
        "org.jenkinsci.plugins.plaincredentials.impl.StringCredentialsImpl",
        [...head, el("secret", c.secret)],
      );
    case "sshKey": {
      const type =
        "com.cloudbees.jenkins.plugins.sshcredentials.impl.BasicSSHUserPrivateKey";
      return el(type, [
        ...head,
        el("username", c.username),
        el("usernameSecret", false),
        ...(c.passphrase ? [el("passphrase", c.passphrase)] : []),
        el("privateKeySource", [
          el("privateKey", c.privateKey.trimEnd() + "\n"),
        ], { class: `${type}$DirectEntryPrivateKeySource` }),
      ]);
    }
  }
}

/** The secret part of a credential, as one string to hash. */
function secretOf(c: Credential): string {
  switch (c.kind) {
    case "usernamePassword":
      return c.password;
    case "secretText":
      return c.secret;
    case "sshKey":
      return JSON.stringify([c.privateKey.trimEnd(), c.passphrase ?? ""]);
  }
}

/** Salted scrypt hash of a secret, as `salt:hash`. */
export function hashSecret(secret: string, salt?: string): string {
  const s = salt ? Buffer.from(salt, "hex") : randomBytes(16);
  return `${s.toString("hex")}:${scryptSync(secret, s, 32).toString("hex")}`;
}

/** Whether a secret has this hash. */
export function secretMatches(secret: string, hash: string): boolean {
  const a = Buffer.from(hashSecret(secret, hash.split(":")[0]));
  const b = Buffer.from(hash);
  return a.length === b.length && timingSafeEqual(a, b);
}

const digest = (n: XmlNode) =>
  createHash("sha256").update(JSON.stringify(normalize(n))).digest("hex");

/** Refuses a declared state that contradicts itself. */
export function validateState(g: GlobalArgs): void {
  const errors: string[] = [];
  const twice = (what: string, keys: string[]) => {
    const seen = new Set<string>();
    for (const k of keys) {
      // Jenkins compares names without case.
      const l = k.toLowerCase();
      if (seen.has(l)) errors.push(`${what} ${k} is declared twice`);
      seen.add(l);
    }
  };
  twice("folder or job", [
    ...g.folders.map((f) => f.path),
    ...g.jobs.map((j) => j.path),
  ]);
  twice("credential", g.credentials.map(credKey));
  for (const j of g.jobs) {
    if (g.absentJobs.includes(j.path)) {
      errors.push(`job ${j.path} is both declared and absent`);
    }
    try {
      if (jobXml(j).name === FOLDER) {
        errors.push(`job ${j.path}: configXml is a folder; use folders`);
      }
    } catch (e) {
      errors.push(`job ${j.path}: ${(e as Error).message}`);
    }
  }
  const absent = new Set(g.absentCredentials.map(credKey));
  for (const c of g.credentials) {
    const k = credKey(c);
    if (absent.has(k)) {
      errors.push(`credential ${k} is both declared and absent`);
    }
    if (secretOf(c).includes("${{")) {
      errors.push(
        `credential ${k}: its secret is an unresolved \${{ }} expression`,
      );
    }
    try {
      writeXml(credentialXml(c));
    } catch (e) {
      errors.push(`credential ${k}: ${(e as Error).message}`);
    }
  }
  for (const a of g.absentFolders) {
    const inside = [
      ...g.folders.map((f) => f.path),
      ...g.jobs.map((j) => j.path),
      ...g.credentials.flatMap((c) => c.folder ? [c.folder] : []),
    ].filter((p) => isUnder(p, a));
    if (inside.length) {
      errors.push(
        `absentFolders deletes ${a}, but ${inside[0]} is declared`,
      );
    }
  }
  if (g.apiToken.includes("${{")) {
    errors.push("apiToken is an unresolved ${{ }} expression");
  }
  if (errors.length) {
    throw new Error("Invalid declared state:\n- " + errors.join("\n- "));
  }
}

// ---------------------------------------------------------------------------
// Planning
// ---------------------------------------------------------------------------

interface Step extends Change {
  run: () => Promise<void>;
}

interface Plan {
  changes: Step[];
  conflicts: Change[];
  unchanged: number;
  unmanaged: { items: string[]; credentials: string[] };
}

interface Item {
  path: string;
  isFolder: boolean;
  raw: Json;
}

/** Every job and folder. Does not look inside multibranch projects. */
async function crawl(api: Api, fields: string): Promise<Item[]> {
  const out: Item[] = [];
  const todo = [""];
  for (let f = todo.shift(); f !== undefined; f = todo.shift()) {
    const r = await api.json(
      `${itemUrl(f)}/api/json?tree=jobs[name${fields}]`,
    );
    for (const raw of (r?.jobs ?? []) as Json[]) {
      const path = (f ? f + "/" : "") + String(raw.name);
      const isFolder = raw._class === FOLDER;
      out.push({ path, isFolder, raw });
      if (isFolder) todo.push(path);
    }
  }
  return out;
}

async function makePlan(
  api: Api,
  g: GlobalArgs,
  state: State,
  rewriteSecrets = false,
): Promise<Plan> {
  validateState(g);
  const changes: Step[] = [];
  const conflicts: Change[] = [];
  let unchanged = 0;
  const conflict = (kind: Change["kind"], id: string, why: string) =>
    conflicts.push({ action: "conflict", kind, id, detail: [why] });

  const items = await crawl(api, "");
  const live = new Map(items.map((i) => [i.path, i]));
  const willExist = new Set([
    ...items.filter((i) => i.isFolder).map((i) => i.path),
    ...g.folders.map((f) => f.path),
  ]);
  const needsFolder = (
    kind: Change["kind"],
    id: string,
    folder: string | undefined,
  ): boolean => {
    if (!folder || willExist.has(folder)) return false;
    conflict(kind, id, `folder ${folder} does not exist and is not declared`);
    return true;
  };

  for (
    const f of [...g.folders].sort((a, b) => byDepth(a.path, b.path))
  ) {
    if (needsFolder("folder", f.path, parentOf(f.path))) continue;
    const have = live.get(f.path);
    const wanted = (["displayName", "description"] as const)
      .filter((k) => f[k] !== undefined).map((k) => [k, f[k]!] as const);
    if (!have) {
      changes.push({
        action: "create",
        kind: "folder",
        id: f.path,
        detail: [],
        run: () =>
          api.postXml(
            createUrl(f.path),
            el(FOLDER, wanted.map(([k, v]) => el(k, v))),
          ),
      });
      continue;
    }
    if (!have.isFolder) {
      conflict("folder", f.path, "exists, but is not a folder");
      continue;
    }
    if (!wanted.length) {
      unchanged++;
      continue;
    }
    const path = `${itemUrl(f.path)}/config.xml`;
    const differs = (x: XmlNode) =>
      wanted.filter(([k, v]) => (child(x, k)?.text ?? "") !== v);
    const doc = await api.xml(path);
    if (!doc) throw new Error(`folder ${f.path} disappeared while planning`);
    const diff = differs(doc);
    if (!diff.length) {
      unchanged++;
      continue;
    }
    changes.push({
      action: "update",
      kind: "folder",
      id: f.path,
      detail: diff.map(([k]) => k),
      run: async () => {
        // The folder's own credentials are part of this document, so the
        // current one is edited: a fresh one would delete them.
        const now = await api.xml(path);
        if (!now) throw new Error("the folder is gone");
        for (const [k, v] of wanted) {
          const c = child(now, k);
          if (c) c.text = v;
          else now.children.push(el(k, v));
        }
        await api.postXml(path, now);
      },
    });
  }

  for (const c of g.credentials) {
    const id = credKey(c);
    if (needsFolder("credential", id, c.folder)) continue;
    const store = storeUrl(c.folder);
    const path = `${store}/credential/${enc(c.id)}/config.xml`;
    const want = credentialXml(c);
    const remember = () => {
      state.secrets[id] = hashSecret(secretOf(c));
    };
    // A folder that is not there yet has no store to ask.
    const have = !c.folder || live.has(c.folder) ? await api.xml(path) : null;
    if (!have) {
      changes.push({
        action: "create",
        kind: "credential",
        id,
        detail: [c.kind],
        run: async () => {
          await api.postXml(`${store}/createCredentials`, want);
          remember();
        },
      });
      continue;
    }
    if (have.name !== want.name) {
      conflict(
        "credential",
        id,
        "exists with another kind; delete it first with absentCredentials",
      );
      continue;
    }
    const detail = ["description", "username"].filter((k) =>
      (child(have, k)?.text ?? "") !== (child(want, k)?.text ?? "")
    );
    const known = Object.hasOwn(state.secrets, id)
      ? state.secrets[id]
      : undefined;
    if (!known) detail.push("secret: not set by swamp before, set");
    else if (!secretMatches(secretOf(c), known)) detail.push("secret");
    else if (rewriteSecrets) detail.push("secret: set again as asked");
    if (!detail.length) {
      unchanged++;
      continue;
    }
    changes.push({
      action: "update",
      kind: "credential",
      id,
      detail,
      run: async () => {
        await api.postXml(path, want);
        remember();
      },
    });
  }

  for (const j of g.jobs) {
    if (needsFolder("job", j.path, parentOf(j.path))) continue;
    const want = jobXml(j);
    const path = `${itemUrl(j.path)}/config.xml`;
    const write = (to: string) => async () => {
      await api.postXml(to, want);
      const stored = await api.xml(path);
      if (stored) {
        state.jobs[j.path] = { declared: digest(want), stored: digest(stored) };
      }
    };
    const item = live.get(j.path);
    if (!item) {
      changes.push({
        action: "create",
        kind: "job",
        id: j.path,
        detail: [],
        run: write(createUrl(j.path)),
      });
      continue;
    }
    const have = item.isFolder ? null : await api.xml(path);
    if (!have || have.name !== want.name) {
      conflict(
        "job",
        j.path,
        `exists as another type (${
          have?.name ?? "folder"
        }), which Jenkins cannot change; delete it first`,
      );
      continue;
    }
    const known = Object.hasOwn(state.jobs, j.path)
      ? state.jobs[j.path]
      : undefined;
    const h = digest(have), w = digest(want);
    if (h === w || (known?.declared === w && known.stored === h)) {
      unchanged++;
      continue;
    }
    const paths = diffPaths(normalize(have), normalize(want));
    changes.push({
      action: "update",
      kind: "job",
      id: j.path,
      detail: paths.length > 20
        ? [...paths.slice(0, 20), `and ${paths.length - 20} more`]
        : paths,
      run: write(path),
    });
  }

  // Deletions. Folders go last and take what is still in them along.
  for (const p of g.absentJobs) {
    const item = live.get(p);
    if (!item) continue;
    if (item.isFolder) {
      conflict("job", p, "is a folder; use absentFolders to delete it");
      continue;
    }
    changes.push({
      action: "delete",
      kind: "job",
      id: p,
      detail: ["deletes its builds"],
      run: async () => {
        await api.del(`${itemUrl(p)}/`);
        delete state.jobs[p];
      },
    });
  }
  for (const c of g.absentCredentials) {
    if (c.folder && !live.has(c.folder)) continue;
    const id = credKey(c);
    const path = `${storeUrl(c.folder)}/credential/${enc(c.id)}/config.xml`;
    if (!await api.xml(path)) continue;
    changes.push({
      action: "delete",
      kind: "credential",
      id,
      detail: [],
      run: async () => {
        await api.del(path);
        delete state.secrets[id];
      },
    });
  }
  for (const p of g.absentFolders) {
    const item = live.get(p);
    if (!item) continue;
    if (!item.isFolder) {
      conflict("folder", p, "is not a folder; use absentJobs to delete it");
      continue;
    }
    const inside = items.filter((i) => i.path !== p && isUnder(i.path, p));
    changes.push({
      action: "delete",
      kind: "folder",
      id: p,
      detail: [`deletes the ${inside.length} item(s) in it`],
      run: async () => {
        await api.del(`${itemUrl(p)}/`);
        for (const k of [state.jobs, state.secrets]) {
          for (const id of Object.keys(k)) {
            if (id.startsWith(p + "/")) delete k[id];
          }
        }
      },
    });
  }

  const known = new Set([
    ...g.folders.map((f) => f.path),
    ...g.jobs.map((j) => j.path),
    ...g.absentJobs,
    ...items.filter((i) => g.absentFolders.some((a) => isUnder(i.path, a)))
      .map((i) => i.path),
  ]);
  const knownCreds = new Set([
    ...g.credentials.map(credKey),
    ...g.absentCredentials.map(credKey),
  ]);
  const credentials: string[] = [];
  const stores = g.folders.map((f) => f.path).filter((p) => live.has(p));
  for (const folder of [undefined, ...stores]) {
    const r = await api.json(
      `${storeUrl(folder)}/api/json?tree=credentials[id]`,
    );
    for (const c of (r?.credentials ?? []) as Json[]) {
      const k = credKey({ id: String(c.id), folder });
      if (!knownCreds.has(k)) credentials.push(k);
    }
  }
  return {
    changes,
    conflicts,
    unchanged,
    unmanaged: {
      items: items.map((i) => i.path).filter((p) => !known.has(p)).sort(),
      credentials: credentials.sort(),
    },
  };
}

// ---------------------------------------------------------------------------
// Behavior
// ---------------------------------------------------------------------------

interface Ctx {
  globalArgs: GlobalArgs;
  signal?: AbortSignal;
  logger?: {
    info: (msg: string, props?: Record<string, unknown>) => void;
    warning: (msg: string, props?: Record<string, unknown>) => void;
  };
  readResource?: (name: string) => Promise<Record<string, unknown> | null>;
  writeResource: (
    specName: string,
    name: string,
    data: Record<string, unknown>,
  ) => Promise<{ name: string }>;
}

/** Test hook: methods take `_transport` to replace the HTTP client. */
type WithTransport<T> = T & { _transport?: Transport };

const num = (v: unknown): number | null =>
  typeof v === "number" && Number.isFinite(v) ? v : null;
const str = (v: unknown): string | null =>
  typeof v === "string" && v !== "" ? v : null;
/** End of the console output to hold in memory; it can be gigabytes. */
const CONSOLE_BYTES = 4 * 1024 * 1024;
/** Failed looks at a build in a row before giving up on it. */
const MAX_MISSES = 5;

/**
 * Name of the record of a job's builds: `team/app` is `build-team--app`. A path
 * that could be mistaken for another one, or that has characters that are
 * awkward in a file name, gets a hash.
 */
export function buildRecordName(job: string): string {
  const plain = job.split("/").every((s) =>
    /^[A-Za-z0-9_.]+(-[A-Za-z0-9_.]+)*$/.test(s)
  );
  const name = `build-${job.replaceAll("/", "--")}`;
  return plain
    ? name
    : `${name.replace(/[^A-Za-z0-9_.-]/g, "_")}-${
      createHash("sha256").update(job).digest("hex").slice(0, 8)
    }`;
}

const message = (e: unknown) => e instanceof Error ? e.message : String(e);

function apiFor(args: { _transport?: Transport }, ctx: Ctx): Api {
  const g = ctx.globalArgs;
  if (g.url.startsWith("http:")) {
    ctx.logger?.warning(
      "{url} is plain http: the API token crosses the network unencrypted",
      { url: baseUrl(g.url) },
    );
  } else if (g.skipTlsVerify) {
    ctx.logger?.warning(
      "skipTlsVerify is on: the certificate is not checked; prefer caCert",
    );
  }
  ctx.logger?.info("Asking {url}", { url: baseUrl(g.url) });
  return new Api(args._transport ?? nodeTransport(g, ctx.signal));
}

async function loadState(ctx: Ctx): Promise<State> {
  const url = baseUrl(ctx.globalArgs.url);
  const none = { url, jobs: {}, secrets: {} };
  let s: z.infer<typeof StateSchema> | null | undefined;
  try {
    s = await ctx.readResource?.("state") as typeof s;
  } catch (e) {
    // The hashes are gone from the vault: set the secrets again. A vault that
    // cannot be read is another matter, and stops the run.
    if ((e as { code?: unknown })?.code !== "secret_not_found") throw e;
    ctx.logger?.warning(
      "The recorded state is gone from the vault; every secret is set again",
    );
    return none;
  }
  // What was recorded about another controller says nothing about this one.
  if (!s || s.url !== url) return none;
  return {
    url,
    jobs: { ...s.jobs },
    secrets: HashesSchema.parse(JSON.parse(s.secrets)),
  };
}

const storedState = (s: State): z.infer<typeof StateSchema> => ({
  ...s,
  secrets: JSON.stringify(s.secrets),
});

const strip = ({ action, kind, id, detail }: Change): Change => ({
  action,
  kind,
  id,
  detail,
});

function sleep(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    const stop = () => {
      clearTimeout(t);
      reject(new Error("cancelled"));
    };
    if (signal?.aborted) return reject(new Error("cancelled"));
    const t = setTimeout(() => {
      signal?.removeEventListener("abort", stop);
      resolve();
    }, ms);
    signal?.addEventListener("abort", stop, { once: true });
  });
}

/** The `@dodgy-cloud/jenkins` behavior type. */
export const behavior = {
  type: "@dodgy-cloud/jenkins",
  version: "2026.12.31.1",
  globalArguments: GlobalArgsSchema,
  resources: {
    overview: {
      description: "Version, nodes, queue, folders, jobs and plugin updates",
      schema: OverviewSchema,
      lifetime: "infinite",
      garbageCollection: 20,
    },
    plan: {
      description:
        "Differences between the declared state and the controller (read-only)",
      schema: PlanSchema,
      lifetime: "infinite",
      garbageCollection: 20,
    },
    apply: {
      description: "Changes made by the last apply",
      schema: ApplySchema,
      lifetime: "infinite",
      garbageCollection: 50,
    },
    state: {
      description:
        "What apply set: hashes of secrets and of job configurations",
      schema: StateSchema,
      lifetime: "infinite",
      garbageCollection: 5,
      display: false,
    },
    build: {
      description: "A build started by swamp, one record per job",
      schema: BuildSchema,
      lifetime: "infinite",
      garbageCollection: 50,
    },
  },
  methods: {
    overview: {
      description:
        "Record version, nodes, build queue, folders, jobs with their last build, and plugins with updates (read-only)",
      kind: "read",
      arguments: z.object({}),
      execute: async (args: WithTransport<Record<string, never>>, ctx: Ctx) => {
        const api = apiFor(args, ctx);
        const top = await api.raw("/api/json?tree=quietingDown");
        if (!top) throw new Error("no Jenkins API at this URL (HTTP 404)");
        const comp = await api.json(
          "/computer/api/json?tree=computer[displayName,offline,numExecutors,offlineCauseReason]",
        );
        const queue = await api.json(
          "/queue/api/json?tree=items[why,stuck,task[fullName,name]]",
        );
        const items = await crawl(
          api,
          ",color,lastBuild[number,building,result,timestamp]",
        );
        let plugins: { installed: number; updates: string[] } | null = null;
        try {
          const p = await api.json(
            "/pluginManager/api/json?tree=plugins[shortName,hasUpdate]",
          );
          const list = (p?.plugins ?? []) as Json[];
          plugins = {
            installed: list.length,
            updates: list.filter((x) => x.hasUpdate === true)
              .map((x) => String(x.shortName)).sort(),
          };
        } catch (e) {
          // Reading plugins takes more rights than the rest.
          if (!(e instanceof AnswerError && e.status === 403)) throw e;
        }
        const data = {
          url: baseUrl(ctx.globalArgs.url),
          version: top.version ?? null,
          quietingDown: (JSON.parse(top.body) as Json).quietingDown === true,
          nodes: ((comp?.computer ?? []) as Json[]).map((n) => ({
            name: String(n.displayName),
            offline: n.offline === true,
            executors: num(n.numExecutors) ?? 0,
            offlineReason: str(n.offlineCauseReason),
          })),
          queue: ((queue?.items ?? []) as Json[]).map((q) => {
            const t = (q.task ?? {}) as Json;
            return {
              job: str(t.fullName) ?? str(t.name),
              why: str(q.why),
              stuck: q.stuck === true,
            };
          }),
          folders: items.filter((i) => i.isFolder).map((i) => i.path),
          jobs: items.filter((i) => !i.isFolder).map((i) => {
            const b = i.raw.lastBuild as Json | null | undefined;
            return {
              path: i.path,
              type: String(i.raw._class ?? "").split(".").pop()!,
              disabled: i.raw.color === "disabled",
              lastBuild: b
                ? {
                  number: num(b.number) ?? 0,
                  building: b.building === true,
                  result: str(b.result),
                  startedAt: new Date(num(b.timestamp) ?? 0).toISOString(),
                }
                : null,
            };
          }),
          plugins,
          fetchedAt: new Date().toISOString(),
        };
        ctx.logger?.info(
          "Jenkins {version}: {jobs} job(s), {queued} queued, {updates} plugin update(s)",
          {
            version: data.version,
            jobs: data.jobs.length,
            queued: data.queue.length,
            updates: plugins?.updates.length ?? "unknown",
          },
        );
        const h = await ctx.writeResource("overview", "overview", data);
        return { dataHandles: [h] };
      },
    },

    plan: {
      description:
        "Compare the declared folders, credentials and jobs with the controller; changes nothing",
      kind: "read",
      arguments: z.object({}),
      execute: async (args: WithTransport<Record<string, never>>, ctx: Ctx) => {
        const g = ctx.globalArgs;
        const p = await makePlan(apiFor(args, ctx), g, await loadState(ctx));
        ctx.logger?.info(
          "{changes} change(s), {conflicts} conflict(s), {unchanged} unchanged",
          {
            changes: p.changes.length,
            conflicts: p.conflicts.length,
            unchanged: p.unchanged,
          },
        );
        const h = await ctx.writeResource("plan", "plan", {
          url: baseUrl(g.url),
          inSync: !p.changes.length && !p.conflicts.length,
          changes: p.changes.map(strip),
          conflicts: p.conflicts,
          unchanged: p.unchanged,
          unmanaged: p.unmanaged,
          plannedAt: new Date().toISOString(),
        });
        return { dataHandles: [h] };
      },
    },

    apply: {
      description:
        "Make the controller match the declared state (creates, updates, and deletes only what absent* lists); changes nothing while there is a conflict",
      arguments: ApplyArgsSchema,
      execute: async (
        args: WithTransport<z.infer<typeof ApplyArgsSchema>>,
        ctx: Ctx,
      ) => {
        const g = ctx.globalArgs;
        const state = await loadState(ctx);
        const before = JSON.stringify(state);
        const p = await makePlan(
          apiFor(args, ctx),
          g,
          state,
          args.rewriteSecrets,
        );
        const applied: Change[] = [];
        const record = (
          status: z.infer<typeof ApplySchema>["status"],
          error: string | null,
        ) =>
          ctx.writeResource("apply", "apply", {
            url: baseUrl(g.url),
            status,
            applied,
            conflicts: p.conflicts,
            error,
            unmanaged: p.unmanaged,
            appliedAt: new Date().toISOString(),
          });
        if (p.conflicts.length) {
          await record("conflict", null);
          throw new Error(
            "Nothing applied, because of conflicts:\n- " +
              p.conflicts.map((c) => `${c.kind} ${c.id}: ${c.detail[0]}`)
                .join("\n- "),
          );
        }
        let error: string | null = null;
        for (const c of p.changes) {
          try {
            await c.run();
          } catch (e) {
            error = `${c.action} ${c.kind} ${c.id}: ${message(e)}`;
            break;
          }
          applied.push(strip(c));
          ctx.logger?.info("{action} {kind} {id}", {
            action: c.action,
            kind: c.kind,
            id: c.id,
          });
        }
        const handles = [];
        // Also after a failure: the changes before it are real.
        if (JSON.stringify(state) !== before) {
          handles.push(
            await ctx.writeResource(
              "state",
              "state",
              storedState(state),
            ),
          );
        }
        handles.push(
          await record(
            error ? "failed" : applied.length ? "changed" : "unchanged",
            error,
          ),
        );
        if (error) {
          throw new Error(
            `Applied ${applied.length} change(s), then failed at ${error}`,
          );
        }
        ctx.logger?.info(
          "{applied} change(s) applied, {unchanged} already as declared",
          { applied: applied.length, unchanged: p.unchanged },
        );
        return { dataHandles: handles };
      },
    },

    build: {
      description:
        "Start a build of a job, wait for it, and record its result and the end of its console output; fails when the build does",
      kind: "action",
      arguments: BuildArgsSchema,
      execute: async (args: WithTransport<BuildArgs>, ctx: Ctx) => {
        const api = apiFor(args, ctx);
        const url = itemUrl(args.job);
        const job = await api.json(
          `${url}/api/json?tree=buildable,property[parameterDefinitions[name]]`,
        );
        if (!job) throw new Error(`job ${args.job} does not exist`);
        if (job.buildable !== true) {
          throw new Error(`job ${args.job} is disabled or cannot be built`);
        }
        const defs = ((job.property ?? []) as Json[])
          .flatMap((p) => (p.parameterDefinitions ?? []) as Json[])
          .map((d) => String(d.name));
        // Jenkins drops a parameter it does not know without a word.
        const unknown = Object.keys(args.parameters)
          .filter((p) => !defs.includes(p));
        if (unknown.length) {
          throw new Error(
            `job ${args.job} has no parameter ${unknown.join(", ")} (it has: ${
              defs.join(", ") || "none"
            })`,
          );
        }
        const started = await api.postForm(
          url + (defs.length ? "/buildWithParameters" : "/build") +
            // Skips the quiet period, which is there to gather up commits.
            "?delay=0sec",
          new URLSearchParams(
            Object.entries(args.parameters).map(([k, v]) => [k, String(v)]),
          ),
        );
        const id = /\/queue\/item\/(\d+)/.exec(started.location ?? "")?.[1];
        if (!id) {
          throw new Error("Jenkins did not say where the build is queued");
        }

        const data: z.infer<typeof BuildSchema> = {
          url: baseUrl(ctx.globalArgs.url),
          job: args.job,
          parameters: Object.keys(args.parameters),
          queueId: Number(id),
          number: null,
          buildUrl: null,
          status: "queued",
          result: null,
          durationSeconds: null,
          console: [],
          consoleTruncated: null,
          recordedAt: "",
        };
        ctx.logger?.info("{job} queued as item {id}", { job: args.job, id });
        const save = () => {
          data.recordedAt = new Date().toISOString();
          return ctx.writeResource(
            "build",
            buildRecordName(args.job),
            { ...data },
          );
        };
        if (!args.wait) return { dataHandles: [await save()] };

        const deadline = Date.now() + args.timeoutSeconds * 1000;
        const pause = async () => {
          if (Date.now() >= deadline) {
            throw new Error(
              `not finished after ${args.timeoutSeconds} s; the build goes on in Jenkins`,
            );
          }
          await sleep(args.pollSeconds * 1000, ctx.signal);
        };
        // The build does not stop for a network hiccup or a restart of a proxy.
        let misses = 0;
        const look = async (path: string): Promise<Json | null> => {
          for (;;) {
            try {
              const r = await api.json(path);
              misses = 0;
              return r;
            } catch (e) {
              if (
                ctx.signal?.aborted || !isTransient(e) ||
                ++misses >= MAX_MISSES
              ) throw e;
              ctx.logger?.warning("{error}; trying again", {
                error: message(e),
              });
              await pause();
            }
          }
        };
        try {
          while (data.number === null) {
            const q = await look(
              `/queue/item/${id}/api/json?tree=cancelled,why,executable[number]`,
            );
            if (!q) throw new Error("its queue item is gone");
            data.number = num((q.executable as Json | null)?.number);
            if (data.number === null) {
              if (q.cancelled === true) {
                data.status = "cancelled";
                break;
              }
              await pause();
            }
          }
          if (data.number !== null) {
            const b = `${url}/${data.number}`;
            data.buildUrl = `${data.url}${b}/`;
            data.status = "running";
            ctx.logger?.info("{job} #{number} started", {
              job: args.job,
              number: data.number,
            });
            for (;;) {
              const r = await look(
                `${b}/api/json?tree=building,result,duration`,
              );
              if (!r) throw new Error(`build #${data.number} was deleted`);
              if (r.building === false && str(r.result)) {
                data.status = "finished";
                data.result = str(r.result);
                data.durationSeconds = (num(r.duration) ?? 0) / 1000;
                break;
              }
              await pause();
            }
            if (args.consoleLines > 0) {
              try {
                const c = await api.raw(`${b}/consoleText`, CONSOLE_BYTES);
                const lines = (c?.body ?? "").replace(/\n+$/, "")
                  .split(/\r?\n/);
                // The first line is most likely cut in half.
                if (c?.truncated) lines.shift();
                data.console = lines.slice(-args.consoleLines);
                data.consoleTruncated = c?.truncated === true ||
                  lines.length > args.consoleLines;
              } catch (e) {
                // The build is over: its result counts, not its output.
                ctx.logger?.warning("console output not recorded: {error}", {
                  error: message(e),
                });
              }
            }
          }
        } catch (e) {
          await save();
          throw new Error(`${args.job}: ${message(e)}`);
        }
        const h = await save();
        const name = `${args.job}${data.number ? ` #${data.number}` : ""}`;
        if (
          data.result !== "SUCCESS" &&
          !(args.acceptUnstable && data.result === "UNSTABLE")
        ) {
          throw new Error(
            `${name}: ${data.result ?? "cancelled in the queue"}${
              data.buildUrl ? ` (${data.buildUrl}console)` : ""
            }`,
          );
        }
        ctx.logger?.info("{name}: {result} in {seconds} s", {
          name,
          result: data.result,
          seconds: data.durationSeconds,
        });
        return { dataHandles: [h] };
      },
    },
  },
};
