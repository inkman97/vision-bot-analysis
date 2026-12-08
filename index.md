---
layout: default
title: "Vision/bot — A Stripped ARM32 Go Botnet, Decrypted Without Running It"
---

# Vision/bot — A Stripped ARM32 Go Botnet, Decrypted Without Running It

I got handed a 6 MB ELF with a hash for a name and nothing else. No packer, no crypter, no .NET. Just an ARM32 Linux binary that turned out to be a Go botnet: a DDoS engine, a SOCKS proxy, a remote shell, a file transfer channel and a config encrypted with a key that is assembled one byte at a time in the middle of the code.

This writeup is static from beginning to end. I never executed the sample. The only thing I ran was my own Python, re-implementing each decode until the plaintext fell out — and, at the very end, a client I wrote from the decompiler output, just to confirm the handshake against the endpoint from a lab VPN egress.

The funny part is that the binary is not obfuscated at all. It is a normal Go build that still carries its function table, and the author named everything after Pokémon and APT groups. `dialga`, `venusaur`, `charizard`, `blastoise`, `hafnium`, `blackEnergy`, `anonymousSudan`. The call graph reads like a joke until you realise what it actually does.

## Triage

```
$ file ddfd0ff8...50310f.elf
ELF 32-bit LSB executable, ARM, EABI5 version 1 (SYSV), statically linked, stripped

$ sha256sum ddfd0ff8...50310f.elf
ddfd0ff841a67229e5e6afbc413a7fac6041b15b4aac516f67cea7d7dc50310f
```

A 32-bit ARM binary, statically linked and stripped. That usually means a long afternoon with `main` and a lot of unnamed functions. Here it doesn't, because the binary is written in Go and Go leaves a gift behind: the `pclntab`, the table the runtime uses for stack traces and reflection. Stripping removes the ELF symbol table, not the Go one.

```
$ go version -m ddfd0ff8...50310f.elf
ddfd0ff8...50310f.elf: go1.24.0
    path    Vision/bot
    mod     Vision  v0.0.0-20260421144106-5da14f1f8885+dirty
    build   -buildmode=exe
    build   -compiler=gc
    build   -tags=netgo,osusergo,withattacks,withsocks
    build   -trimpath=true
    build   CGO_ENABLED=0
    build   GOARCH=arm
    build   GOOS=linux
    build   GOARM=7
    build   vcs=git
    build   vcs.revision=5da14f1f8885ccb2e975896778515d9ae37a9a03
    build   vcs.time=2026-04-21T14:41:06Z
    build   vcs.modified=true
```

So: Go 1.24.0, main package `Vision/bot` inside module `Vision`, built with `-trimpath`, CGO off, from a **dirty git tree** (`vcs.modified=true`, hence the `+dirty` suffix) on 2026-04-21. The four build tags already tell a story. `netgo` and `osusergo` are standard static-build choices. `withattacks` and `withsocks` are the author's own: the attacks and the SOCKS proxy are optional features compiled in on purpose.

I fed the binary to GoReSym, which walks the `pclntab` and recovers the function names and boundaries. It came back with **6,538 functions**, fully named. That is the whole game: instead of `FUN_002872dc`, the decompiler shows `main.hafnium`.

![The Go function table before anything else — main.init is already named](screenshots/fig-01-main-init-pre-disasm.png)
*GoReSym has renamed the function table, so the first thing Ghidra shows is not a wall of `FUN_` addresses but `main.init`, `main.main`, and the rest.*

## The names

The naming convention is consistent: Pokémon for the machinery, APT group names for the nasty parts. A few of the ones that matter later:

- `main.init` / `main.initRuntimeConfig` — load and decrypt the config.
- `main.garuda` — the AES routine that decrypts the config blobs.
- `main.relocate` — copies the binary somewhere else and re-executes it.
- `main.dialga` — resolves the C2.
- `main.venusaur`, `main.charizard`, `main.blastoise` — the layers that hide the C2 string.
- `main.gamaredon` — the TLS connection to the C2.
- `main.anonymousSudan` — the command loop.
- `main.hafnium` — the authentication hash.
- `main.blackEnergy` — the command dispatcher.
- `main.winnti` — the sandbox and anti-analysis checks.

None of this is a real malware family name; it's just the author's sense of humour. The only real identifier in the binary is the package path, `Vision/bot`, inside module `Vision`.

## The boot sequence

`main.main` is a straight line of calls, and reading it top to bottom is basically the table of contents for the rest of this writeup:

```
initRuntimeConfig → relocate → stuxnet → winnti → revilSingleInstance
→ killRivals → installPersistence → zombieGuard → blockPortsOnce
→ mustangPanda → charmingKitten → revilMem → revilUplinkCached
→ dialga → scarcruft → gamaredon → anonymousSudan
```

![main.main, the whole life of the bot in one function](screenshots/fig-04-main-main-decompile.png)
*The top-level flow: decrypt the config, move itself, check for sandboxes, install persistence, resolve the C2, connect, and enter the command loop.*

The order matters. The bot does not talk to its C2 until it has moved itself, installed persistence and checked that it isn't sitting in a sandbox. Only then does it resolve the C2 and start the loop.

## First move: moving itself

`main.relocate` is the first thing that actually touches the filesystem. It reads its own executable, writes a copy to `/var/lib/.httpd_cache`, makes it executable, deletes the original and then replaces the current process with the copy.

![relocate reads its own binary](screenshots/fig-07-relocate-decompile-start.png)
*`relocate` starts by reading its own executable into memory.*

![The read loop: chunk by chunk into a buffer](screenshots/fig-08-relocate-readfile-loop.png)
*The self-read is a plain `Read` loop — no cleverness, just `os.ReadFile`-style code inlined.*

![The strings relocate works with](screenshots/fig-09-relocate-rodata-strings.png)
*The destination path and the worker name come straight out of the config, not from string literals in the code.*

![Writing the copy and chmodding it](screenshots/fig-11-relocate-writefile-chmod.png)
*Write `/var/lib/.httpd_cache`, `chmod 0755`, remove the original, then `syscall.Exec` the copy so the process image is replaced.*

![The tail of relocate: remove the original and exec the new path](screenshots/fig-10-relocate-decompile.png)
*The last step is `syscall.Exec(path, argv, envp)` — the original file is gone and the running process is now the hidden copy.*

This is a classic "move to a dotfile and re-exec" trick, and it has a side effect that is very useful for an analyst: the path it moves to is also the path the persistence code uses, so one string identifies the whole installation.

## The config is a pile of encrypted hex

The config doesn't live in a struct. It lives in **57 blobs** in `.rodata`, each one stored as an ASCII hex string. `main.init` walks them, calls `encoding/hex.DecodeString`, and stores the resulting `[]byte` in a global. Then `main.initRuntimeConfig` calls `main.garuda` on each one and turns the plaintext into a Go string.

![main.init: one hex blob after another](screenshots/fig-02-main-init-hex-loader.png)
*`main.init` is a long sequence of `hex.DecodeString` calls, each one feeding a different global slice.*

![A blob in .rodata: hex, not plaintext](screenshots/fig-03-hex-literal-rodata.png)
*A config blob as it appears in the file — printable hex, which is exactly why it doesn't look like a secret.*

![initRuntimeConfig: garuda on every blob](screenshots/fig-05-initruntimeconfig-decompile.png)
*After the hex decode, `initRuntimeConfig` runs each blob through `main.garuda` and stores the result as a string.*

### garuda: AES-256-CTR with the key built in place

`main.garuda` is short and blunt. The first 16 bytes of the blob are the IV, the rest is ciphertext, and the cipher is AES-256-CTR. The key is not a pointer to a string — it is assembled one byte at a time with `mov`/`mvn` immediates and then handed to `crypto/aes.NewCipher` with a length of 32:

![garuda builds the 32-byte key byte by byte](screenshots/fig-06-garuda-listing-decompile.png)
*Thirty-two `strb` instructions, each writing one byte of the key to the stack, then `aes.NewCipher(key, 32)`. The key never exists as a contiguous literal in the file.*

The key that comes out of that sequence is:

```
865bf2d3f6109822be98ca89c8836c7e97f10c572624f07416b5b4e101fe86c5
```

And the decrypt is exactly what you'd expect. Go's CTR mode uses the IV as a 128-bit big-endian counter, so a stock AES-CTR implementation with `initial_value = iv` matches:

```python
from Crypto.Cipher import AES

KEY = bytes.fromhex("865bf2d3f6109822be98ca89c8836c7e97f10c572624f07416b5b4e101fe86c5")

def garuda(blob: bytes) -> bytes:
    iv, ct = blob[:16], blob[16:]
    return AES.new(KEY, AES.MODE_CTR, nonce=b"", initial_value=iv).decrypt(ct)
```

That one function decrypts everything. Running it over the 57 blobs gives a config that is much more interesting than the usual "C2 and a mutex".

### What's inside

The plaintext is a mix of single strings and NUL-separated lists. Grouped by purpose:

| Purpose | Contents |
|---|---|
| Sandbox / VM | `vmware`, `vbox`, `virtualbox`, `firejail`, `bubblewrap`, `gvisor`, `kata`, `cuckoo`, `joesandbox`, `cape`, `any.run`, `hybrid-analysis` |
| Anti-rootkit | `/usr/bin/chkrootkit`, `/usr/sbin/chkrootkit`, `/usr/bin/rkhunter` |
| Debug tools | `gdb`, `strace`, `frida` |
| Persistence | `/var/lib/.httpd_cache`, `/etc/systemd/system/httpd-cache.service`, `httpd-cache.service`, `/etc/rc.local`, `* * * * *` |
| Resolvers | `1.1.1.1:53`, `8.8.8.8:53`, `9.9.9.9:53`, `208.67.222.222:53`, `1.0.0.1:53` |
| DoH endpoints | `https://cloudflare-dns.com/dns-query`, `https://dns.google/dns-query`, `https://dns.quad9.net/dns-query`, `https://1.1.1.1/dns-query` |
| C2 protocol | `AUTH_CHALLENGE:`, `AUTH_SUCCESS`, `REGISTER:%s:%s:%s:%d:%d:%s:%.2f`, `PING`, `PONG`, `OUTPUT_B64: %s`, `STDOUT: %s`, `STDERR: %s`, `EXIT`, `INFO` |
| Masquerade names | `update`, `syncd`, `logger`, `system`, `crond`, `netd` |
| Traffic helpers | `http://speed.cloudflare.com/__down?bytes=100000`, `application/dns-json`, `__cf_bm`, `GET / HTTP/1.1\r\n\r\n`, `h2`, `sh`, `-c`, `/proc/`, `/cmdline`, `pgrep`, `-f`, `/dev/null`, `systemctl`, `crontab`, `bash` |

There are also two lists of target domains and URI paths — `youtube.com`, `google.com`, `spotify.com`, `netflix.com`, `bing.com`, `facebook.com`, `amazon.com` and paths like `/`, `/index.html`, `/wp-login.php`, `/cdn-cgi/trace` — which look like material for the HTTP attack modes rather than real C2 infrastructure.

One thing that is *not* in there: any country or geo check. The only "don't run here" logic is the sandbox, rootkit and debugger list. If you were hoping for a "don't attack the CIS" switch, there isn't one in this build.

## The C2 string has its own little onion

The domain is not one of the AES blobs. It is one layer deeper, and it has a dedicated decoder called `main.venusaur`.

The first blob decrypts to a base64 string:

```
fBrLIrlNApXBTJ1lt0tBUwBeoYClIw/LH5rcYA==
```

`main.dialga` reads that string, calls `venusaur`, and gets a host:port back. The chain inside `venusaur` is:

1. base64-decode the string (28 bytes);
2. XOR every byte with a 16-byte key, `key[i % 16]`;
3. run the result through RC4 (`main.blastoise`);
4. rotate every byte left by 3 and XOR with `0xAA`;
5. the last 4 bytes are a checksum: they must equal the first 4 bytes of `MD5(plaintext)`.

![venusaur calls charizard for the XOR key](screenshots/fig-17-venusaur-charizard-call.png)
*The 16-byte XOR key comes from `charizard`; `venusaur` calls it once, before the XOR loop.*

![venusaur: base64 decode first](screenshots/fig-14-venusaur-base64-decode.png)
*The first step is a plain `encoding/base64` decode.*

![venusaur calls blastoise for the RC4 step](screenshots/fig-15-venusaur-blastoise-call.png)
*The decoded bytes are then passed through `main.blastoise`, which is `crypto/rc4`.*

![The MD5 trailer check](screenshots/fig-16-venusaur-md5-checksum.png)
*Before returning, `venusaur` hashes the plaintext and compares its first four bytes with the trailer. It's a sanity check, not a key derivation.*

The 16-byte XOR key comes from `main.charizard`, and this is where the design gets cute: it is an MD5 over a hardcoded prefix, the first 16 bytes of the AES key, and an obfuscated `deadbeefcafebabe`.

![venusaur calls charizard to get the XOR key](screenshots/fig-22-venusaur-charizard-key-callsite.png)
*`charizard` is called once, at the start of the decode, and its 16-byte result becomes the XOR key.*

![charizard: the prefix, the 16-byte constant and the deadbeef block](screenshots/fig-23-charizard-md5-const16-deadbeef.png)
*The MD5 input is `"d5a04136"` followed by the 16-byte constant and the transformed `deadbeefcafebabe`.*

![The eight-byte constant is XORed before hashing](screenshots/fig-24-charizard-md5-const8-xor-loop.png)
*Each byte of `deadbeefcafebabe` is XORed with `17*i + 8` before going into the hash.*

The result is `99f9b8cdcfb52591cb08d7b619d1f139`. Put the whole chain together and the blob decodes to:

```
lolololololpopop.com:443
```

The trailer check passes too (`2c76dbbe` matches the first four bytes of the plaintext MD5), which is a good sign that the reimplementation is right. If the decode ever fails, `dialga` doesn't crash: it logs the failure and falls back to a hardcoded `103.47.145.224:443`.

![dialga's fallback path and the decoded config string](screenshots/fig-12-dialga-default-c2.png)
*`dialga` reads the base64 blob, calls `venusaur`, and falls back to a literal IP if the decode fails.*

## Resolving it

Once `dialga` has a host:port, it splits it, tries `net.parseIP`, and otherwise goes through `resolveExtra`. The resolution code is unusually thorough for a botnet: it has a DNS path and a DoH path.

![dialga splits host and port and parses the IP](screenshots/fig-13-dialga-parse-net-parseip.png)
*`net.SplitHostPort` and `net.parseIP` — if the C2 is already an IP, no resolver is needed.*

![resolveExtra and the rayquaza fallback](screenshots/fig-18-dialga-resolveextra-rayquaza.png)
*If the name doesn't parse as an IP, `dialga` calls `resolveExtra` and then `rayquaza`.*

![rayquaza: lookupHost and DoH](screenshots/fig-19-rayquaza-lookuphost.png)
*The normal resolver path is `net.LookupHost`.*

![rawHTTPGet: a hand-written DNS-over-HTTPS request](screenshots/fig-20-rayquaza-rawhttpget-doh.png)
*When the normal resolver fails, `rayquaza` builds an HTTP request by hand and sends it to a DoH endpoint from the config.*

The DoH endpoints are the ones you'd expect — Cloudflare, Google, Quad9 — and the plain DNS fallback uses the five resolver addresses from the config. `palkia` and `lucario` handle the other DoH request shapes. It's a lot of code for a botnet whose C2 is a single domain, but it means the implant keeps working on networks that block direct DNS.

## Talking to the C2

The transport is TLS. `main.gamaredon` dials the endpoint and wraps the socket:

![gamaredon: TLS dial to the resolved endpoint](screenshots/fig-21-gamaredon-tls-handshake.png)
*`gamaredon` is the TLS client — the command channel runs inside it, so everything below is plaintext once you are past the handshake.*

`main.anonymousSudan` is the loop that owns the connection. It reads one line at a time with `bufio.Reader.ReadString('\n')`, trims it, and then does one of three things: authenticate, answer a keepalive, or hand the line to `main.blackEnergy`.

The authentication is a challenge-response, and it is the first thing the server sends — the bot never initiates:

```
S -> C   AUTH_CHALLENGE:<challenge>
C -> S   base64(MD5(challenge || "PbcUlMFUc9GZyTYf" || challenge))
S -> C   AUTH_SUCCESS
C -> S   REGISTER:<version>:<BotID>:<Arch>:<RAM>:<CPU>:<Proc>:<Uplink>:<Caps>
```

The hash function is `main.hafnium`, and the 16-byte secret is a literal in `.rodata` at `0x38851e`:

![hafnium's decompiled body: the secret arrives as an argument](screenshots/fig-31-hafnium-decompile-secret-arg.png)
*`local_f0` is `in_stack_0000000c` — the second string argument, i.e. the secret pointer. `hafnium` doesn't load the secret itself; the caller passes `0x38851e` and a length of 16.*

The interesting detail is that the hash input is the challenge **twice**, with the secret in the middle: `challenge || secret || challenge`. That's not a typo — `hafnium` calls `runtime.concatbyte3(a0, a1, a0)` and then feeds the result to MD5. The last step is standard base64.

The registration line is built from seven fields, and the log string in the config spells them out:

```
anonymousSudan: Registering - BotID: %s, Arch: %s, RAM: %d MB,
CPU: %d cores, Proc: %s, Uplink: %.2f Mbps, Caps: %s
```

| Field | Where it comes from |
|---|---|
| version | the literal `v2.2` |
| BotID | `mustangPanda` — a five-part `%s\|%s\|%s\|%s\|%x` fingerprint |
| Arch | `charmingKitten` — maps `GOOS`/`GOARCH` to display names (`Linux`, `ARM32`, …) |
| RAM | `revilMem` — `syscall.Sysinfo` total RAM in MB |
| CPU | `runtime.ncpu` |
| Proc | `filepath.Base(os.Args[0])` |
| Uplink | `revilUplinkCached` — a download test against `speed.cloudflare.com`; forced to `0.0` when `VC2_FAST=1` |
| Caps | `AS` — `A` for `withattacks`, `S` for `withsocks` |

The `Caps` field is appended after the format string is trimmed, which is why the wire line has an eighth field that the `REGISTER:%s:%s:%s:%d:%d:%s:%.2f` format doesn't mention.

To make sure the reconstruction wasn't wishful thinking, I implemented the client side from the decompiler output and ran it once from a lab VPN egress:

![The reconstructed client against the live endpoint](screenshots/fig-33-live-c2-handshake.png)
*Challenge in, `base64(MD5(challenge || secret || challenge))` out, `AUTH_SUCCESS`, then the `REGISTER` line. The server accepted both.*

After registration the loop is simple. A line equal to `PING` gets `PONG\n`; anything else goes to `blackEnergy`. The read has a five-minute deadline (`now + 0x45d964b800 ns`), and on a timeout the bot logs `anonymousSudan: Connecting...` and closes the connection.

## The command set

`main.blackEnergy` is a string dispatcher. It splits the line with `strings.Fields`, switches on the number of fields, and then compares the first field against a long list of literals. The handlers are all short wrappers around `os`, `net` and `syscall`:

![blackEnergy's entry: strings.Fields and the length switch](screenshots/fig-25-blackenergy-entry-strings-fields.png)
*The command is split into fields, then dispatched by field count and a chain of byte comparisons.*

| Command | What it does |
|---|---|
| `!exec <cmd>` | runs a command through `sidewinder` |
| `!shell <cmd>` | joins the remaining fields and runs them through `sidewinder` |
| `!upload <path> <b64>` | base64-decodes and writes a file |
| `!download <path>` | reads a file and sends it back base64-encoded |
| `!persist` | installs persistence |
| `!reinstall` | re-runs the installation |
| `!detach` | detaches the process (`oceanLotus`) |
| `!stream` | spawns a streaming worker |
| `!bg` | runs a command in the background |
| `!mv <src> <dst>` | `os.Rename` |
| `!rm <path>` | `os.Remove` |
| `!chmod <mode> <path>` | `os.Chmod` |
| `!info` | hostname plus the `charmingKitten`/`mustangPanda` strings |
| `!socks <port>` | starts a SOCKS5 listener (`turmoil` → `trickbot`) |
| `!socks <relay:port>` | backconnects to a relay (`muddywater` → `cozyBear` → `fancyBear`) |
| `!socksauth <user> <pass>` | sets the SOCKS credentials |
| `!stopsocks` | stops the SOCKS service (`emotet`) |
| `!ack`, `!dns`, `!gre`, `!syn`, `!tls` | attack modes |
| `!https`, `!cfbypass` | HTTP attack modes |
| `!tcpflood`, `!udpflood`, `!rapidreset` | floods |

![The persistence branch](screenshots/fig-26-blackenergy-persist-compare.png)
*`!persist` is reached through the same byte-by-byte comparison chain as every other command.*

![The persistence and detach branches](screenshots/fig-27-blackenergy-detach-mv-handlers.png)
*`!detach` and `!mv` sit next to each other in the dispatcher; both are thin wrappers.*

![oceanLotus: the exec path](screenshots/fig-28-oceanlotus-func1-exec-command.png)
*`!exec` and `!shell` end up in `sidewinder`/`oceanLotus`, which is the usual `sh -c` pattern.*

The commands are plaintext lines inside TLS. There is no per-command signature: the only authentication is the initial challenge-response, and after `AUTH_SUCCESS` the server can send anything.

## The attack side

`main.dispatchAttack` is the entry point for every `!ack`, `!syn`, `!https` and flood command. It parses the arguments, and if the line contains `-pu <url>` it fetches a proxy list first:

![dispatchAttack and the -pu proxy list](screenshots/fig-29-dispatchattack-pu-fetchproxylist.png)
*`-pu` is parsed by hand; when present, the bot calls `fetchProxyList`.*

![fetchProxyList: a plain HTTP GET, one proxy per line](screenshots/fig-30-fetchproxylist-http-get-200.png)
*`net/http.Client.Get`, a status check, then a scanner that skips `#` comments and trims each line.*

The proxy variants are four near-duplicates — `alakazamProxy`, `machampProxy`, `gyaradosProxy`, `darkraiProxy` — each with a direct and a proxied goroutine. They build HTTP requests by hand (`GET`, `POST`, `HEAD`, `CONNECT`, `Host:`, `Referer:`, `User-Agent:`) instead of using `net/http`, which is the usual way to keep the traffic shape under control.

There are also static proxy lists in the binary (`0x5e3150`, `0x5e3160`, `0x5e3170`, `0x5e3180`, `0x5e3190`, `0x5e31a0`), but in this build they are empty: the backing blobs live in `.bss` and are never written, so the lists stay at length zero. The only way to get proxies here is `-pu`, or to go direct.

## The SOCKS side

The SOCKS server is separate from the attack proxies, and it is the part that makes the bot useful to an operator.

`!socks <port>` calls `main.turmoil`, which does `net.Listen("tcp", "0.0.0.0:<port>")` and spawns an accept loop:

![turmoil: the SOCKS5 listener](screenshots/fig-32-turmoil-socks-listen.png)
*`net.Listen` on `0.0.0.0`, a guard against double-start, and a `guardedGo("socks-accept")`.*

The accepted connections go to `main.trickbot`, which is a SOCKS5 server: it does the RFC 1929 username/password handshake (credentials set with `!socksauth`, protected by an `RWMutex`), dials the requested target with `net.DialTimeout`, and pumps bytes in both directions.

`!socks <relay:port>` is the other mode. `main.muddywater` takes a relay address, shuffles the relay list from `main.scarcruft` (which understands `tcp://`, `http://` and `https://`), and calls `main.cozyBear`. `cozyBear` opens a TLS connection with `gamaredon`, sends `RELAY_AUTH:<user>:<pass>`, waits for `RELAY_OK`, and then hands the session to `main.fancyBear`. `fancyBear` handles the `RELAY_NEW:res binder` / `res master` messages and opens the `RELAY_DATA:<session>` channel that `trickbot` then pumps.

That is the difference between the two "proxy" features in this binary. The attack proxies are outbound laundering for noisy HTTP traffic; the SOCKS listener is an authenticated way in for the operator, either direct or through a relay when the bot is behind NAT. `!stopsocks` calls `main.emotet`, which closes the channel and stops the listener.

## Persistence and staying hidden

`main.installPersistence` writes the same story in three places: a systemd unit at `/etc/systemd/system/httpd-cache.service`, a line in `/etc/rc.local`, and a cron entry (`* * * * *`) that re-runs the hidden copy. The service name and the cron schedule are both in the encrypted config, which is why the strings are not visible in `strings` output.

The anti-analysis code (`main.winnti`) checks the sandbox list, looks for `chkrootkit`/`rkhunter`, and looks for `gdb`, `strace` and `frida`. There is no country check and no "don't run in this region" logic — just "don't run in a lab".

The rest of the boot sequence is housekeeping: `revilSingleInstance` keeps one copy running, `killRivals` removes competing implants, and `blockPortsOnce` closes the ports other families use. None of it is subtle, but it explains why the bot is still alive after the first cleanup attempt.

## IOCs

| Type | Value |
|---|---|
| SHA256 | `ddfd0ff841a67229e5e6afbc413a7fac6041b15b4aac516f67cea7d7dc50310f` |
| Family | Vision/bot (Go, ARM32) |
| Build | Go 1.24.0, `GOARM=7`, tags `netgo,osusergo,withattacks,withsocks`, built 2026-04-21 from a dirty tree |
| C2 | `lolololololpopop[.]com:443` |
| C2 fallback | `103[.]47[.]145[.]224:443` |
| C2 secret | `PbcUlMFUc9GZyTYf` |
| AES key (config) | `865bf2d3f6109822be98ca89c8836c7e97f10c572624f07416b5b4e101fe86c5` |
| XOR key (C2 string) | `99f9b8cdcfb52591cb08d7b619d1f139` |
| Install path | `/var/lib/.httpd_cache` |
| Service | `/etc/systemd/system/httpd-cache.service` (`httpd-cache.service`) |
| Cron | `* * * * *` |
| Env markers | `__SSHD_DAEMON`, `VC2_FAST` |
| Drop paths | `/tmp/.ICE-unix/.ICEauth`, `/tmp/.font-unix/.font0-lock` |
| DNS | `1.1.1.1:53`, `8.8.8.8:53`, `9.9.9.9:53`, `208.67.222.222:53`, `1.0.0.1:53` |
| DoH | `cloudflare-dns.com/dns-query`, `dns.google/dns-query`, `dns.quad9.net/dns-query`, `1.1.1.1/dns-query` |
| Protocol | `AUTH_CHALLENGE:`, `AUTH_SUCCESS`, `REGISTER:`, `PING`, `PONG` |
| Commands | `!exec`, `!shell`, `!upload`, `!download`, `!persist`, `!reinstall`, `!detach`, `!stream`, `!bg`, `!mv`, `!rm`, `!chmod`, `!info`, `!socks`, `!socksauth`, `!stopsocks`, `!ack`, `!dns`, `!gre`, `!syn`, `!tls`, `!https`, `!cfbypass`, `!tcpflood`, `!udpflood`, `!rapidreset` |
| Sandbox strings | `vmware`, `vbox`, `virtualbox`, `firejail`, `bubblewrap`, `gvisor`, `kata`, `cuckoo`, `joesandbox`, `cape`, `any.run`, `hybrid-analysis` |

## MITRE ATT&CK

| Technique | ID | Evidence |
|---|---|---|
| Obfuscated/Encoded Files or Information | T1027 | 57 hex-encoded AES-CTR blobs; byte-by-byte key |
| Deobfuscate/Decode Files or Information | T1140 | `garuda`, `venusaur`, `charizard` |
| Application Layer Protocol | T1071 | TLS C2 on 443 |
| Encrypted Channel: Symmetric Cryptography | T1573.001 | AES-256-CTR config; RC4/XOR C2 string |
| Command and Scripting Interpreter: Unix Shell | T1059.004 | `!exec` / `!shell` → `sh -c` |
| Ingress Tool Transfer | T1105 | `!upload` / `!download` |
| Scheduled Task/Job: Cron | T1053.003 | `* * * * *` |
| Create or Modify System Process: Systemd Service | T1543.002 | `httpd-cache.service` |
| Boot or Logon Initialization Scripts: RC | T1037.004 | `/etc/rc.local` |
| Masquerading: Match Legitimate Name or Location | T1036.005 | `httpd-cache`, `update`, `syncd`, `logger`, `crond` |
| Virtualization/Sandbox Evasion | T1497 | sandbox/VM string list |
| Debugger Evasion | T1622 | `gdb`, `strace`, `frida` checks |
| Impair Defenses | T1562 | `killRivals`, `blockPortsOnce`, rootkit checks |
| Network Denial of Service | T1498 | `!ack`, `!syn`, `!tcpflood`, `!udpflood`, `!rapidreset` |
| Proxy: Multi-hop Proxy | T1090.003 | SOCKS5 listener and relay backconnect |
| System Information Discovery | T1082 | `!info`, `Sysinfo`, `runtime.ncpu` |
| Process Discovery | T1057 | `pgrep -f` helpers |

## Conclusion

`Vision/bot` is a competent little Go botnet with an unusually tidy structure, builded from repo https://github.com/Syn2Much/VisionC2. The config is 57 AES-CTR blobs, the C2 string is a second, handmade cipher, and the command channel is a TLS line protocol with a challenge-response at the front. None of it is hard to break, because every layer has to carry its key: the AES key is assembled in `garuda`, the XOR key is derived by `charizard` from constants that are themselves in the binary, and the auth secret is a 16-byte literal at `0x38851e`.

The parts that make it more than a toy are the SOCKS proxy, the relay backconnect and the attack engine — and those are also the parts that are easiest to describe from the code, because they are just `net.Listen`, `net.Dial` and hand-written HTTP. The only thing I didn't do is run the attacks; the static proxy lists are empty in this build, and the attack paths are gated behind `-pu` and the `withattacks` tag.

The whole analysis was static. The one exception is the handshake in the "Talking to the C2" section: I wrote the client from the decompiler output and confirmed that the server accepts the reconstructed response and the `REGISTER` line. That's a validation of the protocol, not a detonation of the sample.

### Limitations

The attack modules (`dispatchAttack` and the four proxy variants) were read far enough to map the arguments and the proxy flow, but I didn't audit every flood implementation. The relay protocol (`RELAY_AUTH`, `RELAY_OK`, `RELAY_NEW`, `RELAY_DATA`) is reconstructed from `cozyBear` and `fancyBear`; I didn't exercise it against a relay. Some handlers (`sidewinder`, `oceanLotus`) were only partially reversed — enough to see the `sh -c` pattern and the output framing, not enough to enumerate every edge case. And the config key derivation was validated by decrypting all 57 blobs to coherent plaintext, not by re-encrypting them.

---

*Tools used: Ghidra 12, GoReSym 3.4.1, Python (capstone, pycryptodome), readelf, strings.*
