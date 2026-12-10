# How non-root agents get system packages in hosted sandboxes

Research note, 2026-12-10. It describes how other products and drydock's
vendors handle system packages (`apt-get install` and similar) for an agent
that does not run as root. It is not a design and makes no recommendation.

Context: flotilla crews never run as the guest's root user, and drydock drops
`CAP_NET_ADMIN`, so a crew cannot install system packages itself. This note
collects what comparable products do.

Sources are vendor documentation, specifications, vendor source code and
official SDKs, read on 2026-12-10. Source links are pinned to a commit where
the source is a repository. No vendor API was called. Claims marked
**unverified** were not found in a primary source.

## Summary

- Most products run the agent as either root (Claude Code on the web, the
  Codex reference image) or as a named non-root user with passwordless `sudo`
  (Codespaces' default image, OpenHands, Daytona, E2B, Runtime, Tensorlake,
  Docker Sandboxes, Freestyle, Namespace's documented custom-image example).
  With passwordless `sudo`, the uid is a convention, not a security boundary.
  The exceptions found are opt-in: OpenHands' `base-image-minimal` stage
  has no `sudo`, and Daytona's docs describe custom images that switch to a
  non-root user with no stated `sudo`.
- Every product has a setup phase separate from the agent's work: a setup
  script (Claude Code, Codex), a snapshot or blueprint build (Devin), an image
  or template build (devcontainers, Modal, E2B, Daytona, Namespace, Runtime,
  Tensorlake, Sailboxes), or a once-per-create init script (Namespace,
  devcontainer lifecycle commands). The setup phase runs as root or has
  `sudo`.
- Only Devin documents a path for the agent to ask for more setup: it proposes
  a blueprint change, a person approves it, and a new snapshot is built. Later
  sessions use the new snapshot. Elsewhere the agent installs in place with
  root or `sudo`, or a person edits the setup and rebuilds.
- The security boundary is a VM in almost every case: a Firecracker microVM
  (E2B, Runtime, Tensorlake CPU sandboxes), another VM (Claude Code, Codex,
  Devin, Codespaces, Docker Sandboxes, Sailboxes, Freestyle, Namespace),
  gVisor (Modal's default, Tensorlake GPU sandboxes), or Sysbox user
  namespaces (Daytona). Root inside the guest is treated as untrusted.
- Six of drydock's nine vendors take a user per command in their exec API:
  E2B, Runtime, Tensorlake, Docker Sandboxes, Sailboxes and Freestyle. Daytona
  sets the user only at sandbox creation. Modal's and Namespace's exec APIs
  have no user field.

## Per-product table

"Root?" is question 1, "Setup phase" question 2, "More setup mid-task"
question 3, "Boundary" question 4.

| Product | Root? | Setup phase | More setup mid-task | Boundary |
|---|---|---|---|---|
| Codex cloud | Reference image has no `USER`, so root; hosted user unverified | Setup script with internet; secrets removed before the agent phase | Unverified; existing tasks keep installed tools | One VM per task |
| Devin | Unverified; docs' examples use `sudo` | `initialize`/`maintenance` steps build a snapshot | Devin proposes a blueprint change; a person approves; a new snapshot is built | VM |
| OpenHands | No: `openhands` (uid 10001) with passwordless `sudo` in the full image | `.openhands/setup.sh` at start; custom agent-server image | `sudo` in place; otherwise rebuild the image | Docker container (local); Cloud unverified |
| Claude Code on the web | Yes: root | Setup script as root, cached as a filesystem snapshot | Agent installs in place as root; not carried to other sessions | Anthropic-managed VM per session |
| Codespaces / devcontainers | Default image: `codespace` with passwordless `sudo`; can be root | Features' `install.sh` as root at build; lifecycle commands as `remoteUser` | `sudo`, or rebuild the container | Codespaces: dedicated VM; plain devcontainer: container |
| Daytona | Default image: `daytona` with passwordless `sudo`; `user` set at create | Image / declarative builder / snapshot | `sudo` in place | Sysbox user namespaces; runner runs containers privileged (public source, June 2026) |
| E2B | Default `user` with passwordless `sudo` | Template build; `setUser`, per-step `user` | Per-command `user` (`root`) or `sudo` | Firecracker microVM |
| Modal | Unverified | Image build steps | Install in place (user unverified); filesystem snapshot to a new image | gVisor or VM |
| Namespace | Image-dependent; default image privileged; doc example uses `devbox` with `sudo` | Custom image; blueprint init script once per create | `sudo` if the image grants it; exec has no `user` | VM per devbox |
| gVisor / Firecracker in general | Root in the guest is normal | n/a | n/a | gVisor Sentry, or the KVM boundary plus a jailed, seccomp-filtered VMM |

## Codex cloud (OpenAI)

1. **Root.** The Codex docs do not say which user runs commands. The
   published reference image
   [`openai/codex-universal`](https://github.com/openai/codex-universal/blob/47f4f0eb5337083e2f610db0d15558932cb4901d/Dockerfile)
   sets `HOME=/root`, installs `sudo`, and has no `USER` line, so it runs as
   root. Whether the hosted environment matches the reference image is
   **unverified**.
2. **Setup phase.** In the legacy environment docs, Codex runs a setup script,
   and an optional maintenance script when a cached container is resumed.
   "Setup scripts run in a separate Bash session from the agent." "Internet
   access is available during the setup script phase to install
   dependencies. During the agent phase, internet access is off by default",
   and secrets are removed before the agent phase starts. Container state is
   cached for up to 12 hours
   ([legacy cloud environments](https://learn.chatgpt.com/docs/environments/cloud-environment)).
   The current docs describe an "Install script" whose result is captured:
   "Publishing captures the prepared filesystem for new tasks"
   ([cloud environments](https://learn.chatgpt.com/docs/environments/cloud-environments)).
3. **Mid-task.** The docs do not say whether the agent can install system
   packages during a task. An existing task "continues with its own saved
   files, including uncommitted changes and installed tools", and downloads
   follow the environment's network settings
   ([cloud environments](https://learn.chatgpt.com/docs/environments/cloud-environments)).
   **Unverified** beyond that.
4. **Boundary.** "Each cloud task runs in a VM"
   ([cloud environments](https://learn.chatgpt.com/docs/environments/cloud-environments)).
   The legacy page speaks of a container
   ([legacy](https://learn.chatgpt.com/docs/environments/cloud-environment)).
   Egress goes through a proxy with per-environment allowlists
   ([internet access](https://developers.openai.com/codex/cloud/internet-access)).

## Devin

1. **Root.** The docs do not say which user Devin runs as. The environment
   examples run `sudo apt-get install` in build steps
   ([environment YAML examples](https://docs.devin.ai/onboard-devin/environment-yaml-examples)),
   which suggests a non-root user with `sudo`. **Unverified.**
2. **Setup phase.** A blueprint's `initialize` and `maintenance` steps "run
   while building snapshots"; "Build steps are not session startup hooks"
   ([environment YAML examples](https://docs.devin.ai/onboard-devin/environment-yaml-examples)).
   A snapshot is "a frozen, bootable image that every session starts from"
   ([repo setup](https://docs.devin.ai/onboard-devin/repo-setup)).
3. **Mid-task.** Devin can propose a change. The build triggers include "Devin
   suggestion: Devin proposes a blueprint change during a session"; a person
   reviews the proposal and clicks **Approve** to build it. "Each session
   boots a fresh copy of the snapshot" and "When the session ends, all changes
   are discarded"
   ([blueprints](https://docs.devin.ai/onboard-devin/environment/blueprints)).
   So the new setup applies to later sessions. The docs do not say what
   happens to the running session. Whether Devin can also `sudo apt-get`
   inside the session is **unverified**.
4. **Boundary.** Devin's workspace is "a Linux-based virtual machine"
   ([repo setup](https://docs.devin.ai/onboard-devin/repo-setup)).

## OpenHands

1. **Root.** No. The agent-server image (the sandbox) creates a user
   `ARG USERNAME=openhands`, `ARG UID=10001`, and ends with
   `USER ${USERNAME}`. The full `base-image` stage installs `sudo` and writes
   `${USERNAME} ALL=(ALL) NOPASSWD:ALL` to `/etc/sudoers`. The
   `base-image-minimal` stage does not
   ([Dockerfile, lines 7–8, 348, 414, 469, 517, 750](https://github.com/OpenHands/software-agent-sdk/blob/577da02d4a6bb0c7a7d5f1b0e693daa51976c4bb/openhands-agent-server/openhands/agent_server/docker/Dockerfile)).
2. **Setup phase.** `.openhands/setup.sh` "will run every time OpenHands
   begins working with your repository". The documented example uses
   `sudo apt-get update` and `sudo apt-get install -y lsof`
   ([repository customization](https://docs.openhands.dev/openhands/usage/customization/repository.md)).
   For tooling built into the image, "you build a custom agent-server image
   on top of your chosen base image"
   ([custom sandbox guide](https://docs.openhands.dev/openhands/usage/advanced/custom-sandbox-guide.md)).
   The setup script runs as the sandbox user and gets root through `sudo`.
   This is inferred from the image and the example, not stated in the docs.
3. **Mid-task.** With the full image, the agent can run `sudo apt-get` itself,
   which follows from the sudoers line above. There is no documented
   mechanism for the agent to request a rebuilt image.
4. **Boundary.** Locally, "the agent runs them inside a Docker container"
   ([custom sandbox guide](https://docs.openhands.dev/openhands/usage/advanced/custom-sandbox-guide.md)).
   "OpenHands Cloud uses managed sandbox environments"
   ([same](https://docs.openhands.dev/openhands/usage/advanced/custom-sandbox-guide.md)).
   Their isolation is **unverified**.

## Claude Code on the web

1. **Root.** Yes. "Scripts run as root on Ubuntu 24.04, so `apt install` and
   most language package managers work". The docs tell users to confirm that
   `/root/.claude/CLAUDE.md` appears among the session's memory files, which
   puts the session's home at `/root`
   ([cloud environments](https://code.claude.com/docs/en/cloud-environments.md)).
2. **Setup phase.** "A setup script is a Bash script that runs when a new
   cloud session starts, before Claude Code launches." If it finishes within
   about five minutes, "Anthropic snapshots the filesystem and reuses that
   snapshot as the starting point for later sessions"; the snapshot expires
   after about two days. SessionStart hooks run after Claude Code launches, on
   every session
   ([cloud environments](https://code.claude.com/docs/en/cloud-environments.md)).
3. **Mid-task.** "You can also ask Claude to install packages mid-session, but
   those installs don't carry over to other sessions." Replacing the base
   image "isn't supported yet"
   ([cloud environments](https://code.claude.com/docs/en/cloud-environments.md)).
4. **Boundary.** "a cloud session runs its shell commands and file edits in an
   isolated, Anthropic-managed VM", with network access limited by default
   ([Claude Code on the web](https://code.claude.com/docs/en/claude-code-on-the-web)).
   Each session gets "a fresh virtual machine (VM) running Ubuntu 24.04"
   ([cloud environments](https://code.claude.com/docs/en/cloud-environments.md)).

## GitHub Codespaces and devcontainers

1. **Root.** It depends on configuration. `containerUser` "Defaults to either
   `root` or the last `USER` instruction"; `remoteUser` defaults to the
   container's user, "often `root`"
   ([devcontainer.json reference](https://containers.dev/implementors/json_reference/)).
   The Codespaces default image sets `"remoteUser": "codespace"` and
   `"containerUser": "codespace"`, through the `common-utils` feature
   ([universal devcontainer.json, lines 7–9, 101–102](https://github.com/devcontainers/images/blob/c226124883f5d237094eec3ed546b2f270fc588a/src/universal/.devcontainer/devcontainer.json)).
   That feature writes `$USERNAME ALL=(root) NOPASSWD:ALL` to
   `/etc/sudoers.d/`
   ([common-utils/main.sh, line 522](https://github.com/devcontainers/features/blob/38cf69986487bb0bd3585f3c07014ffecaded054/src/common-utils/main.sh#L522)).
   GitHub's docs say "most images allow root access to these directories with
   the `sudo` command"
   ([deep dive](https://docs.github.com/en/codespaces/about-codespaces/deep-dive)).
2. **Setup phase.** There are two kinds.
   - Features: "The `install.sh` script for each Feature should be executed
     as `root` during a container image build." Features receive
     `_REMOTE_USER` and `_CONTAINER_USER`
     ([Features spec](https://containers.dev/implementors/features/)).
   - Lifecycle commands (`onCreateCommand`, `updateContentCommand`,
     `postCreateCommand`, `postStartCommand`, `postAttachCommand`) run inside
     the container; `initializeCommand` runs on the host
     ([reference](https://containers.dev/implementors/json_reference/)). The
     spec does not say which user they run as. In the reference CLI they run
     through `remoteExec`, which is built for
     `remoteUser || containerInfo.Config.User || 'root'`. A separate
     `remoteExecAsRoot` exists for the CLI's own use
     ([cli `utils.ts`, lines 516–521](https://github.com/devcontainers/cli/blob/af189f023cac30437889432799eedf48e010c730/src/spec-node/utils.ts#L516-L521);
     [`injectHeadless.ts` `runRemoteCommand`, line 591](https://github.com/devcontainers/cli/blob/af189f023cac30437889432799eedf48e010c730/src/spec-common/injectHeadless.ts#L591)).
   - Features may declare `privileged`, `capAdd`, `securityOpt` and `init`
     for the container ([Features spec](https://containers.dev/implementors/features/)).
3. **Mid-task.** Use `sudo` where the image grants it, or rebuild. Directories
   outside `/workspaces` "are tied to the lifecycle of the container" and do
   not survive a rebuild
   ([deep dive](https://docs.github.com/en/codespaces/about-codespaces/deep-dive)).
   A full rebuild clears the cache
   ([introduction to dev containers](https://docs.github.com/en/codespaces/setting-up-your-project-for-codespaces/adding-a-dev-container-configuration/introduction-to-dev-containers)).
4. **Boundary.** In Codespaces, each codespace has its own VM: "The VM is both
   dedicated and private to you"; the dev container runs on it
   ([deep dive](https://docs.github.com/en/codespaces/about-codespaces/deep-dive)).
   A plain devcontainer has whatever boundary its container runtime gives.
   `privileged` and `capAdd` widen it
   ([reference](https://containers.dev/implementors/json_reference/)).

## Daytona

Daytona moved development to a private codebase in June 2026. The public
repository is frozen at
[v0.190.0](https://github.com/daytonaio/daytona/tree/v0.190.0), and its docs
source is archived with it. The claims below come from that tag. Whether the
hosted service still behaves this way is **unverified**.

1. **Root.** By default, no. The default sandbox image runs
   `useradd -m daytona && echo "daytona ALL=(ALL) NOPASSWD:ALL"` and
   `USER daytona`
   ([images/sandbox/Dockerfile, lines 78, 96](https://github.com/daytonaio/daytona/blob/v0.190.0/images/sandbox/Dockerfile#L78)).
   Sandbox creation takes `user`, an "Optional os user to use for the Sandbox"
   ([SDK `Daytona.ts`, lines 143, 160](https://github.com/daytonaio/daytona/blob/v0.190.0/libs/sdk-typescript/src/Daytona.ts#L143)).
2. **Setup phase.** Images, the declarative builder, and snapshots. The docs
   advise: "Run all installation steps as `root` first, then create the user
   … After switching to the non-root user, commands that write to system
   locations (such as `apt-get install` …) will fail with permission errors"
   ([declarative-builder.mdx, lines 782–786](https://github.com/daytonaio/daytona/blob/v0.190.0/apps/docs/src/content/docs/en/declarative-builder.mdx)).
3. **Mid-task.** Use `sudo` in the default image. The docs use it themselves
   (`sandbox.process.exec("nohup sudo tailscaled …")`,
   [vpn-connections.mdx](https://github.com/daytonaio/daytona/blob/v0.190.0/apps/docs/src/content/docs/en/vpn-connections.mdx)).
   `process.executeCommand(command, cwd?, env?, timeout?)` has no user
   argument
   ([SDK `Process.ts`, lines 93–98](https://github.com/daytonaio/daytona/blob/v0.190.0/libs/sdk-typescript/src/Process.ts#L93-L98)).
4. **Boundary.** "Daytona uses Sysbox as its container runtime … Sysbox
   enforces Linux user-namespaces on all sandboxes, ensuring that the root
   user inside a sandbox maps to a fully unprivileged user on the host"
   ([security-exhibit.mdx, lines 98–103](https://github.com/daytonaio/daytona/blob/v0.190.0/apps/docs/src/content/docs/en/security-exhibit.mdx)).
   The runner sets `Privileged: gpuIndex == nil`, so non-GPU sandboxes run as
   privileged containers inside that runtime
   ([container_configs.go, line 205](https://github.com/daytonaio/daytona/blob/v0.190.0/apps/runner/pkg/docker/container_configs.go#L205)).

## E2B

1. **Root.** By default, no. "The default user in the template is `user` with
   the `/home/user` (home directory) as the working directory"
   ([user and workdir](https://docs.e2b.dev/template/user-and-workdir)). The
   template finalizer creates `user` and appends
   `user ALL=(ALL:ALL) NOPASSWD: ALL` to `/etc/sudoers`
   ([infra `configure.sh`, lines 17–19, 84–87](https://github.com/e2b-dev/infra/blob/08b89af151af03fd58f215de5f776412a35684e8/packages/orchestrator/pkg/template/build/phases/finalize/configure.sh#L17-L87)).
2. **Setup phase.** A template build. `setUser()` changes the user for later
   steps, and "The last set user and workdir in the template is then persisted
   as a default to the sandbox execution"
   ([user and workdir](https://docs.e2b.dev/template/user-and-workdir)).
3. **Mid-task.** `commands.run` takes `user?: Username`, "User to run the
   command as", defaulting to the template's user
   ([js-sdk `commands/index.ts`, lines 59–64](https://github.com/e2b-dev/E2B/blob/2a6afdcb96a522c57da8598f0e564f348af7cf79/packages/js-sdk/src/sandbox/commands/index.ts#L59-L64);
   `defaultUsername = 'user'`,
   [`connectionConfig.ts`, line 655](https://github.com/e2b-dev/E2B/blob/2a6afdcb96a522c57da8598f0e564f348af7cf79/packages/js-sdk/src/connectionConfig.ts#L655)).
   The in-guest agent's (envd's) API carries a user parameter on its
   operations
   ([envd.yaml](https://github.com/e2b-dev/infra/blob/08b89af151af03fd58f215de5f776412a35684e8/packages/envd/spec/envd.yaml)).
4. **Boundary.** "Firecracker microVMs that resume from a snapshot, run
   untrusted agent code"
   ([e2b-dev/infra README](https://github.com/e2b-dev/infra/blob/08b89af151af03fd58f215de5f776412a35684e8/README.md)).

## Modal

1. **Root.** The sandbox guide does not say which user sandbox processes run
   as ([sandboxes](https://modal.com/docs/guide/sandbox)). **Unverified.**
2. **Setup phase.** An image definition, built before launch; the guide
   recommends named images so they "are never built during Sandbox launch"
   ([sandboxes](https://modal.com/docs/guide/sandbox)).
3. **Mid-task.** Exec has no user field. The exec request carries the command,
   stdio configuration, timeout, workdir, secrets, PTY, env and target
   container
   ([`task_command_router.proto`, `TaskExecStartRequest`, lines 201–232](https://github.com/modal-labs/modal-client/blob/301cbcf689aea87fbd2a15edd610fccb11334044/modal_proto/task_command_router.proto#L201-L232)).
   The JS SDK's `SandboxExecParams` has the same fields
   ([`js/src/sandbox.ts`](https://github.com/modal-labs/modal-client/blob/301cbcf689aea87fbd2a15edd610fccb11334044/js/src/sandbox.ts#L1149-L1166)).
   A running sandbox's filesystem can be snapshotted to an image
   (`snapshotFilesystem`, [same file](https://github.com/modal-labs/modal-client/blob/301cbcf689aea87fbd2a15edd610fccb11334044/js/src/sandbox.ts#L1944)),
   from which a later sandbox can start.
4. **Boundary.** Sandboxes run "as gVisor containers or hardware-virtualized
   microVMs" ([sandboxes](https://modal.com/docs/guide/sandbox)). The create
   request's `runtime` is "`vm` for a virtual machine, or a container runtime
   such as `gvisor`. Leave it unset to let Modal pick"
   ([`api.proto`, lines 4375–4377](https://github.com/modal-labs/modal-client/blob/301cbcf689aea87fbd2a15edd610fccb11334044/modal_proto/api.proto#L4375-L4377)).
   Modal's security page says "Each container runs in its own sandbox,
   isolated from the host, using primitives like gVisor or microVMs"
   ([security](https://modal.com/docs/guide/security)).

## Namespace (devboxes)

1. **Root.** It depends on the image. "By default, Linux Devboxes start from
   `builtin:default`, which runs in privileged mode." The custom-image example
   creates a `devbox` user, writes
   `devbox ALL=(ALL:ALL) NOPASSWD:ALL` to `/etc/sudoers.d/devbox`, and sets
   `USER devbox` ([custom images](https://namespace.so/docs/devbox/images.md)).
   Which user the default image runs commands as is **unverified**.
2. **Setup phase.** A custom image (Dockerfile build), and a blueprint's "Init
   script, run once when a Devbox is first created"
   ([blueprints](https://namespace.so/docs/devbox/blueprint.md)). The SDK's
   image metadata carries `user`, `privileged`, `onCreate` and `onStart`
   ([`@namespacelabs/sdk` 1.6.0, `dist/types/devbox/models.d.ts`, `ImageMetadata`](https://www.npmjs.com/package/@namespacelabs/sdk/v/1.6.0)).
   The init script's user is **unverified**.
3. **Mid-task.** Exec takes `cwd`, `env`, `stdin` and output callbacks, with no
   user field (`ExecOptions`, same file and version). Installs need `sudo` in
   the image. Each stop snapshots the disk
   ([persistence](https://namespace.so/docs/devbox/persistence.md)).
4. **Boundary.** A Devbox is "a cloud VM built for development"; "Agents
   cannot escape the Devbox"
   ([introducing Devboxes](https://namespace.so/blog/introducing-devboxes)).
   The privileged-mode switch implies a container layer inside the VM, but
   the docs do not describe it. **Unverified.**

## gVisor- and Firecracker-based sandboxes in general

- **gVisor.** "the application's direct interactions with the host System API
  are intercepted by the Sentry, which implements the System API instead";
  "Even with appropriate capabilities, a user in a gVisor sandbox will only be
  able to manipulate virtualized system resources"
  ([gVisor security](https://gvisor.dev/docs/architecture_guide/security/)).
  Root and capabilities inside the sandbox act on the Sentry's kernel, not
  the host's.
- **Firecracker.** "The first layer of isolation is provided by the Linux KVM
  and the Firecracker virtualization boundary." Guest vCPU threads "are
  considered to be running malicious code as soon as they have been started."
  The VMM process is seccomp-filtered, and the jailer "drops privileges"
  before exec'ing Firecracker
  ([Firecracker design](https://github.com/firecracker-microvm/firecracker/blob/main/docs/design.md)).
  Guest root is inside that boundary.
- Products built on either (E2B, Runtime, Tensorlake) by default give the
  agent root or passwordless `sudo`. Their isolation claims rest on the
  VM or Sentry, not on the guest uid.

## Fakeroot and user namespaces

These two mechanisms let a non-root process act as root in a limited way. They
are described here for completeness.

- **fakeroot** "runs a command in an environment wherein it appears to have
  root privileges for file manipulation". It works by `LD_PRELOAD` wrappers
  and a daemon. "Only the effects that user joost could do anyway happen for
  real", and every command "needs to be linked to the same version of the C
  library as fakeroot itself"
  ([fakeroot(1)](https://manpages.debian.org/bookworm/fakeroot/fakeroot.1.en.html)).
  It does not let a process write root-owned paths such as `/usr` or
  `/var/lib/dpkg`. Package tools use it to build packages, not to install
  them.
- **User namespaces.** "Since Linux 3.8, unprivileged processes can create
  user namespaces"; the creator "gains a full set of capabilities in that
  namespace". These capabilities apply "only on resources governed by that
  namespace", and unmapped IDs appear as the overflow ID
  ([user_namespaces(7)](https://man7.org/linux/man-pages/man7/user_namespaces.7.html)).
  Root-owned host files therefore stay unwritable. Installing packages this
  way needs a writable root filesystem in a mount namespace (an overlay or a
  copy), which is what rootless container runtimes set up.
  Availability varies by platform:
  - Docker's default seccomp profile denies namespace creation through
    `clone` and `unshare` except `CLONE_NEWUSER` / `unshare --user`
    ([Docker seccomp](https://docs.docker.com/engine/security/seccomp/)).
  - Ubuntu since 23.10 can restrict unprivileged user namespaces through
    AppArmor (`kernel.apparmor_restrict_unprivileged_userns`)
    ([Ubuntu blog](https://ubuntu.com/blog/ubuntu-23-10-restricted-unprivileged-user-namespaces)).
  - Whether each vendor's guest kernel and runtime allow them is
    **unverified**.
- **`no_new_privs`.** When it is set, "the setuid and setgid bits will no
  longer change the uid or gid", and the bit "is inherited across fork, clone,
  and execve and cannot be unset"
  ([kernel docs](https://docs.kernel.org/userspace-api/no_new_privs.html)).
  A process under `no_new_privs` cannot use `sudo`, so passwordless `sudo` in
  an image grants nothing to it.

## Drydock's vendors: per-command user in the exec API

Question: can a sandbox's main process run as a non-root user while the
vendor's own exec or process API still runs a separate command as root?

| Vendor | Per-exec user | Default user | Evidence |
|---|---|---|---|
| E2B | Yes: `user` on `commands.run` | `user` (template default), passwordless `sudo` | [js-sdk](https://github.com/e2b-dev/E2B/blob/2a6afdcb96a522c57da8598f0e564f348af7cf79/packages/js-sdk/src/sandbox/commands/index.ts#L59-L64), [docs](https://docs.e2b.dev/template/user-and-workdir) |
| Runtime | Yes: `user` on `POST /v2/sandboxes/{id}:exec`, also a sandbox-wide default `user` at create | `runtime` (uid 1000), passwordless `sudo` | [OpenAPI v2](https://api.withruntime.com/v2/openapi.json), [sandboxes](https://withruntime.com/docs/sandboxes.md) |
| Tensorlake | Yes: `user` on process start and run | `tl-user` (uid 1000), passwordless `sudo`, on `tensorlake/*` images | [OpenAPI](https://docs.tensorlake.ai/api-reference/openapi.yaml), [images](https://docs.tensorlake.ai/sandboxes/tensorlake-images.md) |
| Docker Sandboxes | Yes in the API: `user` on `ExecRequest`; the CLI's `--user` is "not supported with `--cloud`" | Non-root agent user with `sudo` | [API](https://docs.docker.com/reference/api/sandboxes/api.yaml), [`sbx exec`](https://docs.docker.com/reference/cli/sbx/exec/), [defaults](https://docs.docker.com/ai/sandboxes/security/defaults/) |
| Sailboxes | Yes: `user` on exec | Image's `USER`, else root | [exec API](https://docs.sailresearch.com/api-reference/exec/run-a-command), [SDK](https://docs.sailresearch.com/sailbox-sdk.md) |
| Freestyle | Yes, through a handle: `vm.linuxUser("root").exec(...)` | `ubuntu` on Ubuntu images, passwordless `sudo`; root when uid 1000 is absent | [guide](https://www.freestyle.sh/docs/guides/run-claude-code-in-a-sandbox) |
| Daytona | No: `executeCommand` has no user; `user` only at sandbox create | `daytona`, passwordless `sudo` | [SDK v0.190.0](https://github.com/daytonaio/daytona/blob/v0.190.0/libs/sdk-typescript/src/Process.ts#L93-L98) |
| Modal | No user field in exec | Unverified | [proto](https://github.com/modal-labs/modal-client/blob/301cbcf689aea87fbd2a15edd610fccb11334044/modal_proto/task_command_router.proto#L201-L232) |
| Namespace | No user field in exec (SDK 1.6.0) | Image-dependent | [`@namespacelabs/sdk`](https://www.npmjs.com/package/@namespacelabs/sdk/v/1.6.0) |

Details:

- **Runtime.** The exec request's `user` is "Who it runs as: `runtime` (uid
  1000, with passwordless sudo), `root`, or any user its image holds … the
  machine's `user` when omitted". The create request's `user` is the default
  for "every command, process, terminal and code run in it". The docs say:
  "Root inside the machine controls that machine and nothing else", and "each
  machine is a Firecracker microVM"
  ([security](https://withruntime.com/docs/security.md)). Runtime's egress
  rules run in eBPF outside the machine and "bind root in the machine too"
  ([security](https://withruntime.com/docs/security.md)).
- **Tensorlake.** `SandboxProcessUser` is a "Username, UID string, or uid:gid
  string", or `{name, uid, gid}`, on both `SandboxProcessStartRequest` and
  `SandboxRunProcessRequest`
  ([OpenAPI](https://docs.tensorlake.ai/api-reference/openapi.yaml)). The
  docs show `tl sbx exec <id> --user root -- mkdir -p /opt/tools`. They also
  note that `run()` "always executes as tl-user"
  ([images](https://docs.tensorlake.ai/sandboxes/tensorlake-images.md)), and
  that upstream images run "with the upstream image's user". CPU sandboxes
  are MicroVMs; "GPU sandboxes use gVisor"
  ([introduction](https://docs.tensorlake.ai/sandboxes/introduction.md)).
- **Docker Sandboxes.** The API (`https://connect.docker.com/sandboxes`)
  `ExecRequest` has `user: "user is the user to run as."`
  ([API](https://docs.docker.com/reference/api/sandboxes/api.yaml)). The CLI
  documents `sbx exec -u root my-sandbox apt-get update`, and also "--user
  and --no-progress are not supported with --cloud"
  ([`sbx exec`](https://docs.docker.com/reference/cli/sbx/exec/)). "The agent
  runs as a non-root user with sudo privileges" inside "the sandbox VM"
  ([security defaults](https://docs.docker.com/ai/sandboxes/security/defaults/)).
- **Sailboxes.** Exec's `user` is a "Guest user in the same form as the SDK
  `user` option"
  ([exec API](https://docs.sailresearch.com/api-reference/exec/run-a-command)).
  In the SDK, "When `user` is not given, commands run as the image's `USER`
  if the image sets one, root otherwise". Pass `user="0:0"` to force root,
  because "`root` is a user name like any other, resolved through the
  Sailbox's `/etc/passwd`". "A `Sailbox` is a Linux VM"
  ([SDK](https://docs.sailresearch.com/sailbox-sdk.md)).
- **Freestyle.** "`vm.exec()` runs as the image's default user — `ubuntu` on
  the Ubuntu base image". "To run something as root outright, use
  `vm.linuxUser("root").exec(...)`" ([guide](https://www.freestyle.sh/docs/guides/run-claude-code-in-a-sandbox)).
  The isolation type is not documented beyond "a VM".
- **Daytona, Modal, Namespace.** No per-command user is documented. On
  Daytona and Namespace, a non-root main user can still reach root through
  `sudo` when the image grants it. That route goes through the guest's own
  sudoers file, not the vendor API, and it fails under `no_new_privs`.

On the vendors with a per-exec user, the in-guest agent that serves exec must
itself be able to switch to any user, so it presumably runs as root. Their
docs do not state this. **Unverified.**

## Open or unverified points

- Codex cloud: the hosted user, and whether the agent may `apt-get` mid-task
  when internet access is on.
- Devin: the session user, whether `sudo` works in sessions, and what an
  approved blueprint change does to the running session.
- OpenHands Cloud: its sandbox user and isolation (only the local Docker
  sandbox and the agent-server image were read).
- Daytona: all source claims are from the last public tag (v0.190.0, June
  2026). The current hosted behaviour, including privileged containers under
  Sysbox, is not confirmed.
- Modal: the default user of sandbox processes.
- Namespace: the default image's user, the init script's user, and whether a
  container layer sits inside the devbox VM.
- Docker Sandboxes: the API exposes `user` on exec, but the CLI says `--user`
  is unsupported with `--cloud`. It is not confirmed whether the cloud
  service honours the API field.
- Whether unprivileged user namespaces are permitted in each vendor's guest.
- Whether each vendor's in-guest exec agent runs as root.
