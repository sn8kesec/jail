# Network rules

Shared Jail containers run on an internal Podman network with no direct route to the internet, the host, or LAN services. Proxy-aware tools send outbound HTTPS through `agent-proxy:3128` (`HTTP_PROXY`/`HTTPS_PROXY`) to a per-project egress relay; tools that ignore proxy settings have no route out.

| Task | Command |
| --- | --- |
| See what the relay refused | `jail net blocked` |
| Pick from refused hosts to allow | `jail net allow --blocked --for 2h` |
| Allow or deny one destination | `jail net allow api.example.com --for 2h` / `jail net deny registry.npmjs.org` |
| Switch running shared container to open mode and back | `jail net mode open` / `jail net mode relay` |
| Run one command in open mode or offline | `jail exec --network open -- ...` / `jail exec --network none -- ...` |
| Inspect allowed rules or open-mode connection log | `jail net show` / `jail net log` |

Live grants (`jail net allow`) and denies (`jail net deny`) apply to the project's running shared and temporary relays without editing `config.toml`. In `~/.config/jail/config.toml`, setting `network = [...]` on a profile replaces the `"default"` preset (`api.anthropic.com`, `api.openai.com`, GitHub, PyPI, npm), so include `"default"` if you want to keep those defaults (`network = ["default", "github-extended"]`). To add extra hosts without replacing defaults, set `allow_hosts` in `config.toml` or use `jail net allow`.

## Managing project rules

Run network commands on the host from inside the project directory or with `--project PATH`. Rules are stored on the host outside every container mount.

```sh
# Allow a host temporarily or permanently (default port is 443)
jail net allow api.example.com --for 2h
jail net allow api.example.com:8443

# Block a destination (overrides presets and deletes matching allow grants)
jail net deny registry.npmjs.org

# Remove a deny so presets and config.toml allow_hosts apply again
jail net deny --remove registry.npmjs.org

# Show active destinations and denies
jail net show

# Show recent destinations refused by the project's relays
jail net blocked
jail net blocked --json

# Pick from those hosts and allow the picked ones, here for two hours
jail net allow --blocked --for 2h

# Show tunnels admitted in open mode, and the mode each relay reads
jail net log

# Switch the running shared container to open mode, and back, until its next start
jail net mode open
jail net mode relay
jail net mode
```

### Allowing refused hosts

`jail net allow --blocked` lists up to 20 hosts the project's relays refused recently, newest first, and asks once which numbers to allow. Enter allows none. It needs a terminal, and no option allows the whole list. Without `--for`, the grants stay until you deny them.

The agent chose the names on this list, so read each one before you pick it. An agent can ask for many lookalike hosts to place one among them. Each line has the port. Jail also marks a port other than 443, a host that is in no reviewed preset, a preset host where anyone can publish, and an international name in its encoded (`xn--`) form. A missing mark does not make a host safe.

Up to 20 hosts you denied are listed with the deny and cannot be picked. IP addresses and malformed names are left out, as are refusals that no grant changes, such as a name that did not resolve. The profile decides the rest:

- A strict profile refuses the command, as it does every `jail net allow`. A profile with `network_mode = "none"` refuses it too, also when a temporary run with a relay recorded refusals.
- In open mode, port 443 of a public hostname needs no grant. A grant only adds another port there, and it also applies when the project runs in relay mode. The command says so.

### Rule behavior and live revocation

- Targets can be a preset name, an exact hostname, or `hostname:port`. Wildcards and IP literals are refused.
- A deny always wins over presets, configured `allow_hosts` and open mode, and it deletes any matching grants previously added with `jail net allow`. Removing the deny restores presets and configured hosts; rerun `jail net allow` if you also want a deleted grant back.
- `jail net deny` of one exact host works under an allowed suffix and blocks that host alone. Denying a preset denies its suffixes too, with every subdomain, and deletes the grants they cover. A preset's suffix deny is removed with `jail net deny --remove PRESET`, and `jail net drop '*.example.org'` forgets the saved grants and denies of one suffix.
- When a timed grant expires, any preset, configured host, or other grant covering that destination stays active.
- Both shared and temporary relays reload the compiled policy automatically. Existing tunnels to denied or expired destinations close within about one second, and the relay rechecks policy immediately before its first upstream write.

If a running relay still mounts policy from a retired state root or cannot read the updated file, Jail reports an error (the rule is saved for the next start, while the live relay cannot apply it). Stop the project and run `jail doctor`. See [Setup and updates](Setup.md).

## Network modes

A profile's `network_mode` in [Configuration](Configuration.md) and the `--network` flag select the network mode. Jail takes the flag first, then the profile's `network_mode`, then `relay`.

| Mode | `network_mode` | `--network` | Behavior |
| --- | --- | --- | --- |
| `relay` (default) | Yes | Yes | Only the destinations in the project's rules and the profile's presets and hosts, through the relay. |
| `open` | Yes | Yes | Any public hostname on port 443, through the relay. See [Open mode](#open-mode). |
| `none` | Yes | Yes | A temporary run gets loopback only. A shared container has no relay and no route out. See [No network](#no-network). |
| `unrestricted` | No | Yes | Grants direct outbound network access without the relay. Prints a warning on startup. |

A shared container always uses its profile's `network_mode`. Any `--network` value other than `relay` selects a temporary run, and so does `--network relay` when the profile's mode is something else. If the profile's mode changes while such a command waits for another start, Jail refuses it. Changing a profile's mode replaces its shared containers on their next start, under the same rules as other [replacements](Profiles.md#shared-project-containers).

A running relay keeps its mode until `jail net mode` switches it. `jail net allow` and `jail net deny` recompile its policy without changing that mode, also when the profile's setting has changed since. `jail net show` names the mode of each running relay, and for a switched shared container the mode it started in and the one its next start uses.

`jail net mode open` switches the running shared container of a project from relay to open mode, and `jail net mode relay` switches it back. Nothing restarts: the relay reads the new mode from its policy within a second, and sessions keep running. Tunnels that relay mode does not allow close when it switches back. `jail net mode` alone prints the mode the container started in, the mode it runs in now, and the mode of its next start. The switch lasts until the container stops; the next start uses the profile's `network_mode` again, and `config.toml` is not changed. A profile is shared by several projects, so changing its `network_mode` would make all their containers due for replacement.

The switch has these limits:

- Only a container that started in relay mode switches, to open and back. One that started in open or `none` mode, or a strict one, is refused.
- It acts on the shared container only. For a single run in open mode, use `--network open --temp`.
- A relay started before this version is refused until you stop and start the project once.
- When the project's relay was also started on another Podman engine and not stopped there, the switch is refused in both directions: that relay reads the same policy and would switch too.
- The command waits up to 5 seconds for the relay to log that it reads the new mode. If it does not, the command says the policy is published but unconfirmed, and exits with an error.

Codex's inner workspace sandbox also enforces its own network restriction, bounded by the container's network. On startup, Jail verifies that Codex's inner sandbox can block network access before starting the session.

## Open mode

Set `network_mode = "open"` in a profile, or create one with `jail profile new NAME --template open`. The relay then accepts any public DNS name on port 443 that is not denied. The address, TLS and SNI checks below still apply, and the relay applies the name rules of `jail net allow` itself: it refuses IP literals, single-label names and names with a trailing dot. A port other than 443 needs its own `allow_hosts` entry or grant.

The relay refuses loopback, link-local, private, unique-local, reserved and other non-global addresses, whatever name resolves to them. A host or LAN device that has a globally routable address is outside that filter, so the container can reach its port 443 by name.

To open a running shared container for a while, run `jail net mode open` (see [Network modes](#network-modes)). It asks first at a terminal, and `--yes` is the only way to skip the question. Before it asks, it lists what runs in the container now, Remote Control and desktop app state, what open mode allows, where the log is, and the `config.toml` line that keeps open mode for every project of the profile. Every process already running gets open mode at once, including Remote Control and desktop app sessions nobody is watching. An agent cannot switch the mode: the policy folder is on the host and mounted read-only into the relay alone.

Open mode has these limits:

- Only clients that use the proxy and speak TLS first work. Git over SSH, plain HTTP, UDP, QUIC and tools that ignore `HTTPS_PROXY` fail. Jail sets `NODE_USE_ENV_PROXY=1` in every session that has a relay, in relay mode too, so that Node's built-in `fetch` uses the proxy also after a switch. In relay mode it then gets a 403 from the relay for a host that is not allowed.
- The relay checks the first ClientHello and then forwards bytes. It does not confirm that the rest of the stream is HTTPS.
- A deny covers one exact hostname and port, unless it comes from a preset with a suffix. A service with several names stays reachable under the others.
- An agent can upload anything it can read to any public host.

### Connection log

Every shared relay, and each temporary relay in open mode, has a log in `~/.local/share/jail/net-logs/` on the host. A tunnel is logged when the relay admits it in open mode. It has an `open` row, then a `close` row with the bytes received and sent; both have the tunnel's ID. Rows hold that ID, the time, host and port, never paths, headers or bodies. A tunnel admitted in open mode gets its `close` row also after a switch back to relay mode, including when the switch closes it. A tunnel admitted in relay mode is never logged, also when it lasts into open mode: relay rules allowed it. A tunnel that is still open when its relay is stopped has only the `open` row.

The relay also writes a `mode` row when it starts, each time it reads a new policy file (a switch, a refresh such as `jail net allow`, or a new session in a running container), so rows can repeat the same mode, and again after the log rotates, with the SHA-256 of that policy file. `jail net mode` waits for that row. A switch to open and back within a second can leave no row. Tunnels are logged from the moment the relay sees a switch to open. `jail net log` (or `--json`) shows the rows of every relay of the project, including relays that `jail stop` or the end of a temporary run has removed.

Each relay keeps two files of 5 MB at most and drops the oldest rows. An agent that opens enough connections can push earlier rows out. Each shared start with a relay, and each temporary start in open mode, keeps the logs of the project's 20 newest finished temporary runs and deletes older ones. The shared container's log and those of running sessions are always kept. If the relay cannot write the log, it reports that in its container output and keeps forwarding.

## No network

Set `network_mode = "none"` in a profile, or create one with `jail profile new NAME --template offline`. It is for `jail shell` and `jail exec` on code or tests you do not trust with a network. Claude Code and Codex start but cannot reach a model, and Jail says so.

A temporary run keeps `--network=none`. A shared container cannot use that, because the SSH bridge needs the container's address. It keeps the internal network, which has no route out, and the bridge, which forwards only to its own SSH server. It differs from a shared container in `relay` mode in these ways:

| Part | With `network_mode = "none"` |
| --- | --- |
| Relay | Not started. The policy an earlier relay read is removed. |
| GitHub App broker | A bound project does not start. Run `jail github off` or use another profile. |
| Proxy variables | Jail sets none in any session, and the proxy it recorded as its own in the profile's Claude settings is taken out. A home from before Jail kept that record keeps its values, and the start says so. |
| `jail codex --login` and Remote Control (`--remote`, `jail remote on`) | Refused. A Remote Control switch that is already on stays saved, and nothing starts until a relay is back. |
| `--apps` | Connects the apps over SSH, with a warning: the CLIs they start have no model. The setup steps that need a network are left out. |
| `jail net allow <target>` | Saves an explicit grant unless the profile is strict. Refreshes the project's running relays, including those of temporary runs and a shared container still using its earlier mode. The shared container has no relay after it is replaced in `none` mode. |
| `jail net allow --blocked` | Refused, including when a temporary relay recorded refusals. |
| `jail net deny` | Saves the deny and refreshes the project's active shared and temporary relays. |
| `jail net blocked` and `jail net log` | A shared container in `none` mode produces no relay records. Other running relays can still report refusals. `jail net log` shows tunnels admitted in open mode and the relays' mode rows, including retained records from finished runs. |

Switching a profile to or from `none` replaces its shared containers on their next start. The old relay and broker are removed first; if one cannot be removed, nothing starts. Until then a running container keeps the relay it has. The rule commands can still refresh that relay. Their message about only temporary relays using the rules describes what happens after replacement. If a relay of the project was also started on another Podman engine and not stopped there, removing the policy makes that relay refuse everything, and a `jail rollback` that has to stop relays still names that engine. `jail rollback` leaves a container that has no relay running, also when it refuses. An older version's `jail doctor` then reports its relay as missing until you run `jail stop`.

A profile's home and settings are shared by its projects, so a container of the same profile that still runs in another mode can lose or regain the proxy in its Claude settings. Its sessions keep their own variables.

## Strict profiles

`network_strict = true` limits a profile to its own `network` presets and `allow_hosts`.

| Source or option | With `network_strict` |
| --- | --- |
| Project `allow_hosts`, extra hosts from an earlier start, saved `jail net allow` grants | Left out of the relay's policy |
| `jail net allow` | Refused for a project whose profile is strict, with nothing saved |
| `jail net deny` | Applies |
| `--network` wider than the profile's `network_mode` | Refused (`relay` on a `none` profile, `open`, `unrestricted`) |
| `network_mode = "open"` | An error in `config.toml` |
| `network = []` | Valid when `allow_hosts` lists a host (also without `network_strict`) |
| GitHub App broker | A bound project does not start, also with `--temp` or `--fresh-home` |
| `network` left unset | Still the default presets (GitHub, PyPI, npm and the rest), so list presets to narrow it |

`jail net mode` refuses to switch a strict profile's container, or a relay that became strict since it started.

Turning `network_strict` on or off replaces the shared container on its next start, under the usual rules for running sessions. Before that, the next start, connection or `jail net` change narrows a running relay of that profile to the profile's list, an open relay included, and closes its other tunnels. Two cases do not narrow: a project that you move from another profile keeps that profile's network, which the refusal says; end its sessions or use `--restart`. A project bound to the GitHub App broker is refused before anything is narrowed. Narrowing the relay leaves the running container's CLI settings in place. A relay that became strict stays strict until its container is replaced, also when the profile no longer is. If the profile is gone or lists no presets any more, the relay keeps the presets it has. On a new start, strict profiles mount files that deny CLI web tools. Claude Code uses an organization's server-managed policy by default when one is supplied, so its web tools can still be available. See [Strict profiles](Security.md#strict-profiles) for the scope of the denials.

## Presets and default allowlist

The default allowlist comes from the reviewed presets in [containers/presets.json](https://github.com/sn8kesec/jail/blob/main/containers/presets.json). Out of the box, it permits the endpoints needed for Claude Code, Codex, GitHub (`github.com`, `api.github.com`), PyPI, npm, and OpenAI docs.

Three more presets are opt-in. `research` has language and vendor documentation, standards, package pages, Stack Exchange and Wikipedia. `registries` has crates.io, the Go module proxy, RubyGems, Maven Central, and image pulls from Docker Hub and GHCR. For Docker Hub it has the two pull hosts and the token host of Docker's [allow-list](https://docs.docker.com/desktop/setup/allow-list/) (read 2026-11-30); a layer that Docker redirects anywhere else fails. The Go module proxy can also redirect a module file to a storage host that is not listed, and that download fails; no real module download has been tried. The `research` [template](Profiles.md#starting-from-a-template) adds both to the default set.

These presets reduce which hosts a container can reach to a reviewed list. They do not prevent downloads of attacker-written content or uploads of data, since GitHub, package registries and user-content sites are on the list. `jail net show` marks a destination with `user content` when anyone can publish there.

A few preset rows are suffixes, shown as `*.readthedocs.io`. A suffix allows the name itself and every subdomain of it, on whole labels: `*.example.com` covers `a.example.com` and does not cover `badexample.com`. Only reviewed presets can have a suffix. Jail refuses a top-level domain and the common country second-level names such as `co.uk` in one. It does not know every public suffix, so each shipped suffix is checked against the [public suffix list](https://publicsuffix.org/) in review. `stackexchange.com` and `wikipedia.org` are not on that list; `readthedocs.io` is in its private section, since each of its subdomains belongs to another project. `config.toml` and `jail net allow HOST` take exact hosts.

Add the `github-extended` preset when a project needs GitHub release assets, raw files, or uploads. To restrict a profile to a smaller preset list, set `network` in [Configuration](Configuration.md). A profile can also list exact destinations in `allow_hosts`.

### Hosts for Grok Build

No preset includes Grok Build's hosts. Add only the ones your sign-in needs, in a profile's `allow_hosts` or with `jail net allow`. This list follows [xAI's network requirements](https://docs.x.ai/build/enterprise) and has not been checked with a live session.

| Purpose | Host | Needed |
| --- | --- | --- |
| Sign-in and token refresh | `auth.x.ai` | For account sign-in |
| Inference with an account | `cli-chat-proxy.grok.com` | For account sign-in |
| Inference with `XAI_API_KEY` | `api.x.ai` | For an API key |
| Session sync and share links | `code.grok.com` | No; sessions stay local without it |
| Profile pictures | `assets.grok.com` | No |
| Installer and `grok update` | `x.ai`, `storage.googleapis.com` | No; the image pins the version |

### Hosts for other harnesses

Vendors list hosts for [OpenCode's providers](https://opencode.ai/docs/network/), [Antigravity](https://antigravity.google/docs/ssh), [Cursor](https://cursor.com/docs/enterprise/network-configuration) and [GitHub Copilot](https://docs.github.com/en/copilot/reference/copilot-allowlist-reference). Several lists use wildcards, which Jail refuses. Start the harness, and run `jail net blocked` from a second terminal in the same folder while the harness runs, since a temporary container's log goes away with it. Open the harness first and sign in from there if a sign-in command exits too soon. Allow each exact host that sign-in or inference needs. Leave hosts for updates, telemetry, remote sessions and sharing blocked. Programs that ignore the proxy variables cannot connect. Cursor documents that its CLI also needs `NODE_USE_ENV_PROXY=1`, which Jail sets for `jail cursor`.

Toad needs no hosts of its own beyond those of the agent it runs.

## How the egress relay works

When a tool inside the container opens an HTTPS connection, it sends an HTTP `CONNECT` request to the relay on the internal network. The relay performs four checks before forwarding traffic:

1. Verifies that the requested `(hostname, port)` pair is allowed by the project's compiled policy. A deny is checked before anything that could allow the pair.
2. Resolves the hostname and rejects loopback, link-local, multicast, unspecified, private, reserved, site-local IPv6, and special-use ranges such as 6to4 anycast, 6bone, and documentation prefixes (compiled policy always forbids private addresses; there is no operator switch to allow them).
3. Connects directly to the validated IP address (avoiding a second DNS lookup).
4. Reads the unencrypted TLS ClientHello and verifies that the SNI matches the approved `CONNECT` hostname. Encrypted Client Hello (ECH) is rejected because it hides the server name.

The relay does not perform TLS interception. It cannot inspect URL paths, headers, or request bodies, and it cannot stop an agent from uploading data to an allowlisted host. A remote server that hosts multiple domains behind one TLS certificate can also route requests over the same encrypted tunnel without the relay seeing the inner HTTP host header. See [Security model](Security.md).

## Search broker (experimental)

`jail search` is a prototype of an approved, query-only web search. It returns fixed results from a fake provider; it has no real one and accepts no API key. It is off unless you turn it on for a project, and no launch, image or template uses it.

```sh
jail search on      # allow it for this project; off removes that, status shows it
jail search serve   # answer the running shared container until Ctrl-C
jail search log     # what was asked when, and the outcome, without the text
```

While `jail search serve` runs, the agent posts a query to `http://127.0.0.1:8098/search` in its container. Jail shows you the exact text, with anything outside ASCII escaped, and sends it when you type exactly `y` within 60 seconds. The reply has at most five titles, `https` URLs and snippets.

```sh
curl -s --noproxy '*' --data-binary 'QUERY' http://127.0.0.1:8098/search
```

This `curl` does not work from a command that Codex runs in its default sandbox, which refuses sockets, loopback included. Codex has no supported way to use the broker yet. Leave the sandbox as it is.

| Limit | Value |
| --- | --- |
| Profiles | Refused when `network_strict` is set or `network_mode` is `none`, for the profile, the running container or its relay, or when any of their settings cannot be read. Checked again for each query |
| Containers | The shared container only; a temporary run has no search |
| Query | 256 characters, without control, format, private-use, unassigned, line separator or default-ignorable characters |
| Requests | 20 for each `serve`, 100 a day (UTC) for each project, counting every request that reaches the broker, refused and declined ones included. A request that the part in the container rejects (wrong path, over 1 KB, not UTF-8) is not counted |
| Results | Titles and snippets as plain text, marked as untrusted, 16 KB in all |
| Log | Time, outcome, provider, profile and length of each query you were asked about, and only time and outcome for other requests that reach the broker. Two files of 1 MB at most in `~/.local/share/jail/search/` on the host |

These limits are fixed; there are no settings for them. The log never holds a query's text or a result. `jail search off` waits for a query that is being sent, and none is sent after it returns. A result's URL grants nothing: Jail never fetches it, and the agent's own fetch goes through the relay's rules.

A query can carry project data, secrets included, to the search provider. The limits above bound how much and make you look at each query. They cannot tell a search from a leak, and text that looks harmless can encode data. The broker leaves the web search built into Claude Code and Codex as it is set. That search runs on the model provider's side, where the broker does not see or limit it. Built-in search has to be turned off before the broker gets a real provider.

The broker runs on the host, in your terminal. The GitHub App broker is a sidecar, with a network of its own, that answers while nobody watches. The search broker needs your approval for each query, so its approval, budgets and log stay where no container reaches them. It connects to the project's container with `podman exec` and opens no port on the host, and the container gains no network. A real provider would need a separate connector with the search key as its only credential and a gateway that lets it reach that service alone. Neither exists yet.

The broker has not been tried on macOS.

## IPv6 translation and relay updates

The relay skips resolved addresses in standard NAT64, 6to4, and Teredo translation ranges. Dual-stack hosts still connect over valid public IPv4 or IPv6 addresses, while an IPv6-only network that returns only standard NAT64 answers for an IPv4 service cannot reach that service through the relay. If your network uses a custom NAT64 prefix, the relay cannot distinguish it from a normal IPv6 address, so the network itself must enforce private-range egress filtering on translated routes.

After running `jail update`, already-running relays keep their previous code until replaced. Stop and restart a shared container to pick up new relay code; a running temporary relay updates on the next temporary launch. A shared relay started in relay mode before `jail net mode` existed has no log and cannot report a switch, so the command refuses it until the project is stopped and started once.

A relay that was already running before network modes existed stays an allowlist relay. `jail net allow` and `jail net deny` keep updating it in the form it reads, with denied hosts left out. It never becomes an open relay, even when its profile now sets `network_mode = "open"`.

A relay that was already running before suffix rows existed gets the exact hosts of a preset and none of its suffixes, so it reaches less until it is replaced. A denied suffix still removes every host it covers from such an allowlist relay. An open relay of that age cannot deny a suffix. It refuses all traffic instead, and `jail net` commands say so until you remove the deny or stop the project and start it again.

`jail rollback` leaves running containers alone, also on another engine, when the previous version can refresh their relays without losing a rule. Each relay's folder records the newest form of policy it was given, and rollback compares that with what the previous version says it keeps. Otherwise it stops every project container and temporary run whose relay has a policy that version may not read, and removes that policy file. It does this before it switches versions, and it refuses to switch when one of them cannot be stopped. Sessions running in those containers end. Jail records which Podman engine each relay was started on. When rollback has to stop relays and one was started on an engine other than the one rollback uses, and was not stopped there since, rollback refuses, names the connection and leaves that relay's policy in place. Run `jail stop` on that connection first. An engine Jail cannot identify, or one whose address changed (a recreated Podman machine), also counts as another engine; stop every copy on every connection, including unnamed or retired connections, then run `jail stop --confirm-all-engines-stopped PROJECT`. Because older versions do not know `network_mode` or `network_strict`, rollback also refuses until you remove those keys from `config.toml`. Stop the projects that use them first: without the keys, their next start, also by a desktop app, uses the profile's `network` or the default presets, with saved grants and project hosts. The same goes for a `network` list with presets the older version does not have. If a project's saved rules name a suffix, rollback to a version without suffix rows refuses. It prints a `jail net drop` command for each of those rules, which removes that rule alone. Dropping a deny lets through what something else allows there. Use `jail rollback` to go back, since installing an older checkout with `jail setup --from` does not stop running relays. A container switched to open mode with `jail net mode` can return to relay mode after a rollback: the older version republishes the mode the container started with when it next connects. It never widens one, since only containers that started in relay mode switch.

[Back to Wiki Home](Home.md)
