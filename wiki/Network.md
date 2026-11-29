# Network rules

Shared Jail containers run on an internal Podman network with no direct route to the internet, the host, or local LAN services. Proxy-aware tools send outbound HTTPS requests to `agent-proxy:3128` via `HTTP_PROXY` and `HTTPS_PROXY`, where a per-project egress relay container enforces an explicit allowlist. Clients that ignore proxy settings have no route off the internal network.

## Table of contents

- [How the egress relay works](#how-the-egress-relay-works)
- [Presets and default allowlist](#presets-and-default-allowlist)
- [Managing project rules](#managing-project-rules)
- [Network modes](#network-modes)
- [IPv6 translation and relay updates](#ipv6-translation-and-relay-updates)

## How the egress relay works

When a tool inside the container opens an HTTPS connection, it sends an HTTP `CONNECT` request to the relay on the internal network. The relay performs four checks before forwarding traffic:

1. Verifies that the requested `(hostname, port)` pair is allowed by the project's compiled policy.
2. Resolves the hostname and rejects loopback, link-local, multicast, unspecified, private, reserved, site-local IPv6, and special-use ranges such as 6to4 anycast, 6bone, and documentation prefixes (compiled policy always forbids private addresses; there is no operator switch to allow them).
3. Connects directly to the validated IP address (avoiding a second DNS lookup).
4. Reads the unencrypted TLS ClientHello and verifies that the SNI matches the approved `CONNECT` hostname. Encrypted Client Hello (ECH) is rejected because it hides the server name.

The relay does not perform TLS interception. It cannot inspect URL paths, headers, or request bodies, and it cannot stop an agent from uploading data to an allowlisted host. A remote server that hosts multiple domains behind one TLS certificate can also route requests over the same encrypted tunnel without the relay seeing the inner HTTP host header. See [Security model](Security.md).

## Presets and default allowlist

The default allowlist comes from the reviewed presets in [containers/presets.json](https://github.com/sn8kesec/jail/blob/main/containers/presets.json). Out of the box, it permits the endpoints needed for Claude Code, Codex, GitHub (`github.com`, `api.github.com`), PyPI, npm, and OpenAI docs.

Add the `github-extended` preset when a project needs GitHub release assets, raw files, or uploads. To restrict a profile to a smaller preset list, set `network` in [Configuration](Configuration.md).

## Managing project rules

Run network commands on the host, either from inside the project directory or by passing `--project PATH`. Rules are stored on the host outside every container mount.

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
```

### Rule behavior and live revocation

- Targets can be a preset name, an exact hostname, or `hostname:port`. Wildcards and IP literals are refused.
- A deny always wins over presets and configured `allow_hosts`, and it deletes any matching grants previously added with `jail net allow`. Removing the deny restores presets and configured hosts; rerun `jail net allow` if you also want a deleted grant back.
- When a timed grant expires, any other grant or preset covering that destination stays active.
- Both shared and temporary relays reload the compiled policy automatically. Existing tunnels to denied or expired destinations close within about one second, and the relay rechecks policy immediately before its first upstream write.

If a running relay still mounts policy from a retired state root or cannot read the updated file, Jail reports an error (the rule is saved for the next start, while the live relay cannot apply it). Stop the project and run `jail doctor`. See [Setup and updates](Setup.md).

## Network modes

Shared containers always use the egress relay. Temporary runs (`--temp`) accept `--network` to override the mode:

| Mode | Behavior |
| --- | --- |
| `relay` (default) | Routes traffic through a dedicated temporary egress relay using the project's rules and profile presets. |
| `none` | Disables networking completely (loopback only). |
| `unrestricted` | Grants direct outbound network access without the relay. Prints a warning on startup. |

Codex's inner workspace sandbox also enforces its own network restriction, bounded by the container's network. On startup, Jail verifies that Codex's inner sandbox can block network access before starting the session.

## IPv6 translation and relay updates

The relay skips resolved addresses in standard NAT64, 6to4, and Teredo translation ranges. Dual-stack hosts still connect over valid public IPv4 or IPv6 addresses, while an IPv6-only network that returns only standard NAT64 answers for an IPv4 service cannot reach that service through the relay. If your network uses a custom NAT64 prefix, the relay cannot distinguish it from a normal IPv6 address, so the network itself must enforce private-range egress filtering on translated routes.

After running `jail update`, already-running relays keep their previous code until replaced. Stop and restart a shared container to pick up new relay code; a running temporary relay updates on the next temporary launch.

[Back to Wiki Home](Home.md)
