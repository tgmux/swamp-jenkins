# @dodgy-cloud/jenkins

A swamp behavior that manages what is inside a Jenkins controller, through its
HTTP API. You declare folders, credentials and jobs in the behavior definition.
`plan` shows what differs without changing anything, and `apply` makes the
controller match. `build` starts a job and waits for its result.

It does not install Jenkins or change its system configuration. Use your
configuration management and the Configuration as Code plugin for that.

## Methods

| Method     | Changes Jenkins | Writes                                                  |
| ---------- | --------------- | ------------------------------------------------------- |
| `overview` | no              | `overview`: version, nodes, queue, jobs, plugin updates |
| `plan`     | no              | `plan`                                                  |
| `apply`    | yes             | `apply` and `state`                                     |
| `build`    | starts a build  | `build-<job>`, with `--` for each `/` in the path       |

## Usage

Make an API token for the Jenkins user (user page, Security, API Token) and put
it in a vault. A password does not work: Jenkins wants a CSRF crumb with it.

```yaml
type: "@dodgy-cloud/jenkins"
name: ci
globalArguments:
  url: https://jenkins.example.com
  username: swamp
  apiToken: ${{ vault.get(prod, JENKINS_API_TOKEN) }}
  folders:
    - path: team
      displayName: Team
  credentials:
    - kind: sshKey
      id: git-deploy
      folder: team
      username: git
      privateKey: ${{ vault.get(prod, GIT_DEPLOY_KEY) }}
    - kind: secretText
      id: registry-token
      secret: ${{ vault.get(prod, REGISTRY_TOKEN) }}
  jobs:
    - path: team/app
      description: Builds the app
      git:
        url: ssh://git@git.example.com/team/app.git
        credentialsId: git-deploy
      pollScm: H/5 * * * *
      keepBuilds: 30
      parameters:
        - kind: choice
          name: TARGET
          choices: [staging, production]
  absentJobs: [old-job]
```

```sh
swamp behavior run ci plan      # what would change; changes nothing
swamp behavior run ci apply     # make it so
swamp behavior run ci build --input job=team/app --input 'parameters:json={"TARGET":"staging"}'
swamp behavior run ci overview
```

Results are data, for a workflow or a query:

```sh
swamp data query 'behavior("ci") && name == "build-team--app"' --select content
```

A job path with other characters than letters, digits, `_`, `.` and single `-`
gets a short hash at the end of its record name, so that no two jobs share one.

`build` keeps waiting through up to four failed requests in a row. Do not pass
secrets as build parameters: swamp shows them in the output of the run. Make
them credentials.

## Jobs

A job has exactly one of these:

- `git`: a pipeline from a Jenkinsfile in a repository. Needs the Pipeline and
  Git plugins.
- `script`: a pipeline script kept in the job. It runs in the Groovy sandbox.
- `configXml`: the whole `config.xml`, for every other job type (freestyle,
  multibranch and so on). Make the job once in the UI and copy
  `<job URL>/config.xml`. Never put a secret in it.

An `apply` replaces the whole configuration of a job, so a setting someone added
in the UI goes away. `plan` names the places that differ, not the values.

Do not set `cron`, `parameters` and the like both here and in the Jenkinsfile
(`triggers`, `parameters`, `options`): a build then writes the Jenkinsfile's
version into the job, and the next `apply` puts this one back.

## Credentials

Kinds: `usernamePassword`, `secretText` and `sshKey`. They go into the global
store, or into the store of `folder`, where only the jobs in it can use them.

Jenkins never gives a stored secret back, so it cannot be compared. `apply`
keeps a salted scrypt hash of each secret it set, and sets a secret again when
the declared one no longer matches. The hashes are kept in the repository's
default vault, so `apply` needs one, even without credentials. This means:

- A credential that was there before is set once by the first `apply`.
- A secret changed in the Jenkins UI is not noticed. Run `apply` with
  `rewriteSecrets=true` to set them all again.

## What is never touched

- Nothing is deleted unless `absentJobs`, `absentCredentials` or `absentFolders`
  lists it. Deleting a folder deletes everything in it.
- `plan` and `apply` list what is not declared under `unmanaged`: jobs and
  folders everywhere, credentials in the global store and declared folders.
- An update of a folder edits its current configuration, so its credentials,
  views and other properties stay.
- Jenkins cannot change the type of a job or the kind of a credential. That is a
  conflict, and `apply` changes nothing while there is one.

## Builds

`build` fails unless the result is SUCCESS (`acceptUnstable=true` accepts
UNSTABLE too). The record is written first, with the last `consoleLines` lines
of the console. Jenkins masks the credentials it knows, but anything else secret
a build prints is recorded. `consoleLines=0` leaves the console out.

When `timeoutSeconds` is over or the run is cancelled, the build goes on in
Jenkins. A parameter the job does not have is refused; Jenkins would drop it
silently.

## Rights

`plan` and `apply` need Overall/Read, Job/Read, ExtendedRead (or Configure),
Create, Configure and Delete, and the Credentials permissions. `build` needs
Job/Read and Job/Build. With "logged-in users can do anything" every user has
them.

## Development

```sh
~/.swamp/deno/deno test -A --parallel extensions
```

The unit tests use an in-memory fake. `jenkins_live_test.ts` runs against a real
controller when `JENKINS_TEST_URL`, `JENKINS_TEST_USER` and `JENKINS_TEST_TOKEN`
are set. Use a disposable one. Tested with Jenkins 2.580.3.

## License

MIT
