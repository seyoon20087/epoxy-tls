# `epoxy-server`
Performant server implementation of the Wisp protocol in Rust, made for epoxy-client.

You can view a recent flamegraph of the server under load [here](flamegraph.svg?raw=true).

## Building

```bash
cargo b -r
```
Building needs a C compiler; some targets may also need CMake.

The executable will be placed at `target/release/epoxy-server`.
You can optionally add the environment variable `RUSTFLAGS="-C target-cpu=native"` to optimize for the current CPU.

## Configuration
`epoxy-server` is configured through a configuration file in either TOML, JSON, or YAML. Pass the configuration file's path as an argument to `epoxy-server`.

The defaults can be printed with the command line option `--default-config` and the configuration file format can be changed from the default of TOML with the command line option `--format`. Documentation for the available configuration options is in [`src/config.rs`](src/config.rs).

### Upstream proxy
Outbound TCP streams can go through a SOCKS or HTTP proxy by setting `stream.proxy`:
```toml
[stream]
proxy = "socks5h://user:pass@127.0.0.1:9050"
```
Supported schemes are `socks4`, `socks4a`, `socks5`, `socks5h` and `http` (CONNECT). With `socks4a` and `socks5h` the proxy resolves hostnames, so the loopback/global/non-global/multicast checks only apply to IP-literal hosts (a proxy on the same machine will let `localhost` through); host regexes and port rules still apply. UDP streams are refused while a proxy is set. Credentials are redacted in the stats endpoint.
