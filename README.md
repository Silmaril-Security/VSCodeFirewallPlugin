# VS Code Firewall Plugin

Silmaril Firewall protection for Local and shared Copilot agent sessions in Visual Studio Code.

Plugin version 0.4.1 uses the Agent Plugins 1.0 package format and exact
`@silmaril-security/sdk` 1.0.0. The single active hook manifest registers the
camelCase events `sessionStart`, `userPromptSubmitted`,
`userPromptTransformed`, `preToolUse`, and `postToolUse`.
`userPromptSubmitted` remains registered because VS Code Local delivers its
`UserPromptSubmit` payload through that alias. A shared Copilot
`userPromptSubmitted` callback records its validated workspace and returns `{}`
without classification; shared
prompt classification occurs only at `userPromptTransformed`, avoiding a
duplicate primary-prompt scan. The launcher calls an explicit dispatcher that
validates and selects exactly one schema. The
exported `runVSCodeHook(PascalEvent, ...)` API and PascalCase CLI remain the
explicit legacy Local interface; `runVSCodeCopilotHook` is the explicit shared
runtime interface.

Copilot transformed-prompt selection requires a nonempty `sessionId`, finite
integer epoch-millisecond `timestamp`, string `cwd`, string `prompt`, and
string `transformedPrompt`. Other Copilot events retain their documented
camelCase validation. Local selection requires a
matching `hook_event_name`, ISO timestamp, and documented native snake_case
event fields; Local `session_id`, `cwd`, and `transcript_path` remain optional.
Missing required fields, mixed schemas, ambiguous inputs, or mismatched events
return `{}` without classification or protection evidence. Event casing,
filenames, selected models, and version strings are not runtime proofs.

Classification metadata keeps agent identity `vscode`, adds
`vscodeHookRuntime` (`local` or `copilot`), and maps a validated Copilot
`sessionId` to `conversationId`. The hook classifies the exact untrimmed
model-facing transformed prompt, stable tool arguments, or documented
successful tool-result text without reading transcripts.

## Requirements

The [v0.4.1 standalone archive](https://github.com/Silmaril-Security/VSCodeFirewallPlugin/releases/tag/v0.4.1)
includes the computer name cache fix. The [v0.4.0 standalone archive](https://github.com/Silmaril-Security/VSCodeFirewallPlugin/releases/tag/v0.4.0)
moves the hook to SDK 1.0.0 decisions. Previous releases are
[v0.3.0](https://github.com/Silmaril-Security/VSCodeFirewallPlugin/releases/tag/v0.3.0),
[v0.3.2](https://github.com/Silmaril-Security/VSCodeFirewallPlugin/releases/tag/v0.3.2)
and [v0.3.3](https://github.com/Silmaril-Security/VSCodeFirewallPlugin/releases/tag/v0.3.3).
Installation remains a managed local macOS operation owned by SilmarilMacOS,
whose separately hashed adapter manifest invokes the signed Silmaril runtime.
That managed adapter must implement the same event contract but is not
byte-identical to this standalone bundle, whose manifest invokes
`scripts/run-hook.sh` and whose archive includes `dist`. The release is not a
VS Code Marketplace or npm distribution, and checking it out does not qualify
direct GUI, remote, or native-host protection.

SilmarilMacOS manages local installation and configuration. Plugin 0.3.0
retains its historical requirements. Version 0.4.1, like 0.3.2 and 0.3.3, requires
macOS and Node.js 22 or newer. Managed installation requires VS Code 1.145.3 or
newer: SilmarilMacOS takes that floor from the exact source-qualified reference
host and rejects every earlier version before installing, without changing the
existing protection state. The standalone source targets VS Code 1.145.2,
the version of the historical native matrix below. Neither version is a
qualified supported floor or a claim about the earliest possible upstream
version. Signed VS Code 1.141.1 lacks the required transformed-prompt and
post-tool replacement contracts and is not qualified.

The exact signed 1.145.2 native matrix ran against the superseded 0.3.1
candidate and **failed**. Its built-in Local route blocked the main malicious
agent prompt and denied pre-tool execution, but a title-generation model
request sent the blocked prompt before `UserPromptSubmit`, and the raw blocked
post-tool result reached the next dummy model request. No native host matrix
has run for 0.3.2, 0.3.3, 0.4.0, or 0.4.1. Standalone releases publish through
customer release acceptance, which is not native matrix qualification. The
shared Agent Host replacement contracts remain source-only and unqualified
until a supported shared route exercises them. No universal
title-confidentiality or native protection claim follows from the current
source checks.

Native QA receipt `pass` is scoped only to the four-case allow, prompt-block,
pre-tool-block, and post-tool-block core. Every receipt separately keeps full
release qualification `incomplete`, batch/resume `unsupported`, and native
Warn/Shadow `unassessed`. The shared route remains `unverified` unless every
required classifier callback has exact `copilot` runtime metadata and its
corresponding `userPromptTransformed`, `preToolUse`, or `postToolUse` event.
Neither source preflight nor a four-case core pass qualifies a candidate for
managed propagation.

The manifest uses the portable `command` field, but `scripts/run-hook.sh`
intentionally supports only the managed macOS installation. On an unsupported
platform or with an unusable runtime it prints `{}` and exits 0. A Remote SSH
macOS host needs the plugin, Node path, and configuration on that host;
installation in local profiles does not prove remote execution.

SilmarilMacOS installs its managed adapter at
`~/.vscode/silmaril-firewall`, writes the private schema-v1 configuration to
`~/.vscode/silmaril-firewall.json`, and registers the adapter through
`chat.pluginLocations` in each local VS Code profile. In this repository's
standalone bundle, `scripts/run-hook.sh` reads the Node binary from
`~/.vscode/silmaril-firewall-node-path`. That path file must be a non-symlink
mode `600` file owned by the current user, and its first line must be an
absolute path to a non-symlink executable owned by root or the user, with mode
`500`, `555`, `700`, `711`, `744`, or `755`. When the runtime file or binary
fails those checks, the standalone launcher prints `{}` and exits 0.

## Protection boundaries

`com.github.copilot/hooks/hooks.json` registers exactly one command for each of
the five camelCase events. Every command runs quoted
`${PLUGIN_ROOT}/scripts/run-hook.sh dispatch <event>` with `timeoutSec: 12`.
Stop, subagent lifecycle, failure, and compaction events are not registered.

Every registered event records a provided, resolvable absolute `cwd` in a bounded workspace registry (256 paths) at `~/Library/Application Support/Silmaril/VSCode/observed-workspaces.json`, or the path in `SILMARIL_VSCODE_WORKSPACE_STATE`. An absent Local `cwd` is accepted and produces no workspace observation. `SessionStart` then returns `{}`. The other three events classify the current payload:

| Boundary | Local field | Copilot field | SDK hook | Evidence `hook` |
| --- | --- | --- | --- | --- |
| Prompt | `prompt` | `transformedPrompt` | `user_input` | `user_input` |
| Before tool | `tool_input` | `toolArgs` | `tool_call` | `pre_tool` |
| Successful tool result | `tool_response` | `toolResult.textResultForLlm` | `tool_response` | `tool_result` |

`sessionStart` only records the bounded workspace observation and returns `{}`.
Local submitted prompts and shared transformed prompts classify exactly once.
A valid shared submitted-prompt callback records its bounded workspace
observation once and returns `{}` without classification.
The transformed prompt is classified byte-for-byte, including leading,
trailing, and empty content; empty non-transformed content is skipped.

### Source-level runtime output contracts

The candidate's Local outputs are unchanged: Warn returns the fixed warning
through Local continuation/context fields. Block stops a prompt, returns
Local's nested tool denial before execution, or returns the legacy post-tool
block response. In the exact signed 1.145.2 built-in Local route,
`PostToolUse` can only append block/context to the original tool result; it
cannot replace that result. The host starts the async append without awaiting
it. Native testing observed the hook start but not finish before the strict
suite failure, and the unredacted result was already present in the next dummy
model request.

The candidate implements the following shared Copilot command-hook source
contract. It remains unqualified until a supported shared Agent Host route
exercises it:

- `userPromptSubmitted` records its validated workspace once and returns `{}`
  without classification. The registration also preserves Local compatibility.
- `userPromptTransformed` Block returns only `modifiedTransformedPrompt` with
  the fixed safe block message. It replaces model-facing content and never
  claims to reject the turn. Warn, Shadow, benign results, and failures return
  `{}`; malicious Warn evidence records unsupported delivery.
- `preToolUse` Block returns top-level `permissionDecision: "deny"` with the
  fixed safe reason. Warn and benign results return `{}` without permission
  overrides or unsupported context.
- `postToolUse` Block returns `modifiedResult` with a successful result
  containing only the fixed safe block message. Warn returns supported
  `additionalContext`. Replacement changes model-facing result text and never
  claims to reverse a completed side effect.

Shadow always returns `{}`. Missing or invalid configuration, an unusable Node
runtime, malformed input, classification failures, and the bounded deadline
fail open with `{}`. Evidence failures never alter an otherwise valid native
output. Command hooks cannot by themselves establish native GUI protection;
verify the intended harness and installation in a disposable session.

## Configuration

A present schema-v1 configuration file is the only configuration source. `SILMARIL_CONFIG_PATH` selects it; otherwise the path is `~/.vscode/silmaril-firewall.json`. The file must declare `schemaVersion` 1, be a regular non-symlink file of at most 64 KiB, be owned by the current user, and have no group or world permission bits. `apiKey` and `apiUrl` are required. Optional fields are `enabled`, `endpointId`, `timeoutMs`, `mode`, legacy `blockMalicious`, and `debug`. File booleans are JSON booleans. `endpointId` is included only when it is a UUID version 4; any other string is ignored. `timeoutMs` defaults to 2500 when omitted and, when present, must represent an integer from 250 through 10000, supplied as either a JSON integer or a numeric string that converts to an integer in that range. The hook caps both the SDK timeout per attempt and the total classification deadline at the smaller of `timeoutMs` and 8000 ms. SDK 1.0.0 can retry HTTP 429 up to five times. All attempts and waits share that deadline. A present field with the wrong type, aside from a numeric `timeoutMs` string that converts to an in-range integer, a `mode` outside `shadow`, `warn`, and `block`, or an out-of-range `timeoutMs` invalidates the file. `enabled: false` skips classification. An invalid file fail-opens.

Environment variables apply only when the file is absent: `SILMARIL_ENABLED`, `SILMARIL_API_KEY`, `SILMARIL_API_URL`, `SILMARIL_ENDPOINT_ID`, `SILMARIL_TIMEOUT_MS`, `SILMARIL_MODE`, `SILMARIL_BLOCK_MALICIOUS`, and `SILMARIL_DEBUG`. Those environment booleans accept `true`/`false`, `1`/`0`, `yes`/`no`, and `on`/`off`. Unrecognized boolean text is treated as an omitted value.

Explicit `mode` (`shadow`, `warn`, or `block`) is sent to the classifier and becomes the effective mode, ahead of a response mode of `shadow`, `warn`, or `block`, and ahead of `blockMalicious`. If `mode` is omitted and `blockMalicious` is true, the effective mode is `block`. If `mode` is omitted and `blockMalicious` is false, the effective mode is `shadow`. A `/v2/classify` response carries no mode, so omitting both selects `shadow`. Only a version 1 response body, as the `/classify` fallback returns, can supply `shadow`, `warn`, or `block`. `@silmaril-security/sdk` 1.0.0 rejects any other mode in that body before evidence is written, and the hook then returns `{}`.

A classify result whose `action` is anything other than `allow` makes the event an enforcement candidate, whether the model or a governance policy decided the block. SDK 1.0.0 calls `/v2/classify` on the configured `apiUrl` and, when that path answers 403, 404, or 405, sends the same request to `/classify`. Configuration does not change. It reports every returned `action` other than `allow` as `block`. A version 1 body, from either path, is a block when its prediction is `MALICIOUS` or its governance `action` is `block`. A result without a string `action`, a version 1 body whose prediction is neither `BENIGN` nor `MALICIOUS`, and a result count other than one are classification errors and return `{}` without evidence. A governance object is accepted only when `action` is `allow` or `block` and `policy_version` is a non-empty string. Any other governance value is a classification error and returns `{}` without evidence. `block` mode returns the runtime-specific enforcement output where supported, `warn` mode returns only the runtime-supported warning output, and `shadow` mode records policy decision `monitor` and returns `{}`.

Prompt governance context is agent `vscode` and resource kind `agent`. Tool
events use resource kind `tool`. A native tool name matching
`mcp__<server>__<tool>` uses the public SDK `mcp_tool` resource with
`parentId: <server>`. No parent or server is invented for other names. The
context is passed through `ClassifyOptions.governance`. SDK 1.0.0 owns
canonical top-level wire serialization, including wire `parent_id`.
`metadata.silmaril.governance` remains compatibility attribution only.

### Classification deadline

The configured timeout bounds the entire classification, including throttling retries and response reads. Classification is capped at 8 seconds to leave time for hook output before the host deadline. Each event uses a new client, so a deployment without `/v2/classify` receives two requests per event inside that deadline. Deadline errors follow the existing hook error behavior.


## Provenance and local evidence

Classify metadata `silmaril.provenance` is schema version 1, harness `vscode`, the configured `endpoint_id` when it is a UUID version 4, and `device_name` when a sanitized Mac ComputerName is available. A failed or invalid ComputerName lookup is omitted and classification continues. The SDK records `sdk_language` `typescript`, `sdk_version` `1.0.0`, and the stable hook request ID next to that provenance. Local evidence stores fingerprints, decision availability, bounded risk metadata, the Firewall's `confidence` and `severity` labels when the result carries a listed value, runtime-native action (`block_returned`, `content_replaced`, warning context, or allowed), and provenance producer `VSCodeFirewallPlugin` at plugin version 0.4.1. This distinguishes a pre-tool native denial from prompt/tool-result model-facing content replacement. Local evidence no longer records `modelScore` or `modelThreshold`. SDK 1.0.0 results carry no score. Provenance `modelVersion` is the result's `modelId` and `policyVersion` is the governance decision's `policyVersion`, each with control and format characters removed and at most 128 UTF-8 bytes, the limits Silmaril for macOS enforces on ingestion; either is omitted when the result has none. Local evidence omits raw prompts, tool arguments, results, responses, credentials, and the computer name. Events are written under `~/Library/Application Support/Silmaril/Evidence/incoming`, or `SILMARIL_LOCAL_EVENT_DIR`, or `SILMARIL_EVIDENCE_ROOT/incoming`. VS Code's own Agent Debug logs remain host-owned behavior.

## Develop

The npm package `@silmaril/vscode-firewall-plugin` is private. `plugin.json`
name is `silmaril-vscode-firewall` at version 0.4.1, the same version as
`package.json` and `PLUGIN_VERSION`. The committed bundle includes SDK 1.0.0.
Its bundled license is reproduced in `THIRD_PARTY_LICENSES.md`.

```sh
npm ci
npm run typecheck
npm test
npm run build
npm run pack:dry
```

`npm test` runs `scripts/build.mjs` (Node 22 bundle) and then the tests. The built `dist/vscode-hook.js` file is committed because VS Code executes the plugin directly from its installed directory. CI rejects a bundle that does not match a rebuild.

Primary contracts used for this implementation:

- [GitHub Copilot hooks reference](https://docs.github.com/en/copilot/reference/hooks-reference)
- [VS Code hooks](https://code.visualstudio.com/docs/agent-customization/hooks)
- [VS Code hook migration guide](https://code.visualstudio.com/docs/agent-customization/migrate-customizations)
- [VS Code Agent Plugins](https://code.visualstudio.com/docs/agent-customization/agent-plugins)
- [Legacy Local hooks reference](https://code.visualstudio.com/docs/agents/reference/hooks-reference)

## Native qualification and managed propagation

Handler, launcher, loopback, and archive checks are not native-host proof.
The exact isolated signed 1.145.2 matrix in
[`docs/NATIVE_QUALIFICATION.md`](docs/NATIVE_QUALIFICATION.md) failed its
strict all-provider-disclosure and post-tool-poison oracles. Retain signed
1.141.1 negative source evidence as boundary evidence, not compatibility
evidence. Fresh `HOME` and user-data directories do not isolate the macOS
Keychain; the synthetic no-account test harness must also use and verify VS
Code's ephemeral in-memory secret storage. No native pass has been recorded.
The public native command is preflight-only by default; its optional human
workflow requires a new owned synthetic root, an explicit one-launch gate, and
three contained markers for normal trust and the source-verified two-phase
Extensions UI setup. Do not propagate a supported-floor claim through managed
installation until a reviewed native matrix passes without weakening the title-request or
post-tool-result oracles. Do not claim byte identity between the standalone
and managed delivery forms. Do not modify or relabel the existing 0.3.0 or
0.3.2 releases or previously signed macOS artifacts.
