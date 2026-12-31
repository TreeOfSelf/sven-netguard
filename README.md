# sven-netguard

Fixes four memory disclosure bugs in the Sven Co-op 5.26 Linux dedicated server (`engine_i686.so`, engine build 10269). It is an `LD_PRELOAD` library that redirects five calls inside the engine in memory. No game files are modified.

## Is my server being targeted?

Look in the console log for one SteamID reconnecting every few seconds under different names, with lines like these:

```
SV_ReadClientMessage: unknown command char (104)
Dropped <name> from server
Reason: Bad command character in client command
"<name><20><STEAM_...><player>" say "Aress "203.0.113.5:62929"
```

The chat text is the tail of the server's own `connected, address "ip:port"` log line. The player did not type it; it is server memory being read back.

## The bugs

| # | Function (offset) | Problem | Effect |
|---|---|---|---|
| 1 | `Netchan_CopyNormalFragments` (`0x400a0`) | The result of `BZ2_bzBuffToBuffDecompress` is ignored. On failure the output size is still the full buffer size. | 256 KB of uninitialised stack is parsed as the client's message. This is the one seen in the logs above. |
| 2 | `SV_ParseVoiceData` (`0x75a40`) | The result of `MSG_ReadBuf` is ignored when the packet is shorter than its declared length. | Up to 4 KB of stack is sent to players as voice data. |
| 3 | `Netchan_CopyFileFragments` (`0x40230`) | The client chooses the allocation size, the buffer is not cleared, and the decompression result is ignored. | Uninitialised heap is kept as an upload, or a NULL buffer is recorded with a non-zero size. |
| 4 | `Netchan_Process` (`0x3d4f0`) | Fragment offset and length are not checked against the size of the packet. | Bytes left over from earlier packets are read as part of the fragment. |

All four expose memory. None of them was found to write out of bounds, so they are not code execution by themselves, but leaked addresses make other bugs easier to exploit.

Function names come from the public GoldSrc lineage; the binary has no symbols for them.

## The fix

| Call site | Guard |
|---|---|
| `0x40192` | If decompression fails, the message becomes a single invalid command byte, so the engine drops the client. |
| `0x75ac3` | If the read is short, the buffer is zeroed. |
| `0x407cc` | Upload buffers are zeroed and limited to 16 MB. |
| `0x4081f` | If decompression fails, the upload size becomes 0. |
| `0x3e123` | Fragments that reach outside the packet are marked overflowed, which the engine already handles by dropping the client. |

If you have the source, the equivalent change is to check those return values and bounds where they are produced.

Each patched function is hashed first. If a game update changes any of them, nothing is patched and the console says `netguard: NOT ACTIVE`. Check for that after every update.

## Build and test

Needs a 32-bit toolchain (`gcc-multilib` on Debian/Ubuntu) and Python 3.

```
make netguard.so
make demo  SVEN=/path/to/SvenCoop
make check SVEN=/path/to/SvenCoop
```

`make demo` runs the unmodified engine functions in a local process and shows the leaks. `make check` runs the same cases with the guard on. Nothing is sent over the network.

| | Stock | Guarded |
|---|---|---|
| Legitimate messages, uploads, voice, fragments (6 cases) | pass | pass |
| Corrupt compressed message | 262144 bytes exposed | 0 |
| Truncated voice | 4096 bytes exposed | 0 |
| Corrupt upload | 19984 bytes exposed | 0 |
| Upload claiming size -1 | NULL buffer, size -1 | size 0 |
| Fragment outside packet | 1000 bytes exposed | 0 |

## Install

Download `netguard.so` from the releases page, or build it as above. The release binary needs glibc 2.34 or newer (Debian 12, Ubuntu 22.04 or later). On older systems, build it yourself.

```
LD_PRELOAD=/path/to/netguard.so ./svends_run -console -port 27015 +map osprey
```

The console should print `netguard: active, 5 engine calls guarded`. The `wrong ELF class` messages from 64-bit helper programs are harmless. Set `NETGUARD_DISABLE=1` to turn it off.

If you already preload a library that hooks `dlopen`, compile `src/netguard.c` into it with `-DNETGUARD_EMBEDDED` and call `netguard_install(handle)` after `engine_i686.so` is loaded.

Blocked attempts are logged as `netguard: blocked ...`, at most once per second.

## Limits

- Only the 32-bit Linux engine `engine_i686.so` with SHA-256 `ce7f5a36f7de11bfbe89707180ae4984e2de5a7b047c962c3ae1fc3e93354e3d` has been tested.
- This is not a full audit. The code was read by hand from the disassembly, not fuzzed.

Read, with no further problems found: packet receive and queueing, split packets (the server refuses them), the `connect` and `rcon` handlers, and the checks on string, resource list, file consistency and movement messages.

Not reviewed: the game library (`server.so`), including its server query replies, the Steam libraries, and the delta decoder internals.

## License

CC0 1.0, public domain. See `LICENSE`.
