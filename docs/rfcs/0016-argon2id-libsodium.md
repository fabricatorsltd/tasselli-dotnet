# RFC 0016: Argon2id through libsodium

- Status: Implemented
- Target version: 0.38.0
- Created: 2026-12-21
- Discussion: [#43](https://github.com/fabricatorsltd/tasselli-dotnet/discussions/43)
- Tracking issue: [#44](https://github.com/fabricatorsltd/tasselli-dotnet/issues/44)
- Supersedes: None
- Superseded by: None

## Summary

`Argon2idPasswordHasher` keeps its name, its parameters and its stored format,
and computes Argon2 with [libsodium](https://libsodium.org) instead of the
managed library Isopoh. A password check then takes about half the CPU or less
and almost no managed memory. The change applies to every host that uses the
hasher and needs no new package or call. `Tasselli.Infrastructure` gains a
native dependency, so a host on a platform without the native file must
register its own `IPasswordHasher`. The default cap on concurrent checks now
also follows the memory of the process. Every hash Tasselli wrote stays valid,
in both directions.

## Motivation

One verification at today's parameters (m=19456 KiB, t=2, p=1) needs 19.9 MB of
work memory. The current library allocates five times that on the managed heap.

| Implementation | CPU per verification, median | Managed memory |
| --- | --- | --- |
| Isopoh 2.0.0 (today) | 37.0 and 36.8 ms | 104.4 MB |
| libsodium 1.0.22 | 12.7 and 17.8 ms | under 1 KB |

Measured on 2026-12-21 on an Apple M5 laptop (macOS 27.2, osx-arm64, .NET
10.0.16) shared with other builds: two runs of 40 verifications after 8 warm-up
calls. The spreads are wide (31 to 74 ms and 12 to 23 ms), so read the CPU gain
as "about 2 to 3 times". The libsodium memory figure is the 384 bytes of the
unoptimized spike of this RFC.

On linux-x64 (Ryzen 9 3900X, Ubuntu 26.04, .NET 10.0.15, server GC, 12 logical
processors of a machine shared with other work; median of three rounds of 40
verifications per thread, 2026-12-21):

| Threads | Isopoh, median time and rate | libsodium, median time and rate |
| --- | --- | --- |
| 1 | 64 ms, 15/s | 19 ms, 53/s |
| 6 | 163 ms, 36/s | 63 ms, 94/s |
| 12 | 287 ms, 41/s | 104 ms, 103/s |

CPU per verification fell from 64 to 20 ms on one thread and from 234 to 33 ms
on twelve, and managed memory from 121 MB to nothing. Both stop scaling at about
six threads: there the memory bandwidth is the limit, not the processor.

On linux-musl-arm64 (Alpine 3.24 container with 6 processors on an Apple M4 Mac
mini, .NET 10.0.16, server GC; median of three rounds of 20 verifications per
thread, 2026-12-21):

| Threads | Isopoh, median time and rate | libsodium, median time and rate |
| --- | --- | --- |
| 1 | 31 ms, 32/s | 12 ms, 83/s |
| 6 | 96 ms, 60/s | 22 ms, 257/s |
| 12 | 185 ms, 62/s | 45 ms, 254/s |

Windows and linux-arm64 with glibc are not timed.

- **Each verification forces a full garbage collection.** 20 verifications
  under workstation GC caused 20 gen2 collections, about 2 ms of pause each. A
  burst of logins slows every other request of the process.
- **It can get worse.** When the operating system refuses to lock the memory,
  Isopoh allocates the matrix twice: 124.5 MB.
- **We cannot fix it from outside.** 84 of the 104 MB are small arrays that
  Isopoh creates for each block. It accepts no buffer from the caller, and its
  last release is from 2023.

## Guide-level explanation

Most hosts change nothing. Registrations, options, stored rows and answers stay
the same.

```csharp
services.AddSingleton<IPasswordHasher, Argon2idPasswordHasher>();
```

A host that uses `AddTasselliPasswords` on a platform without the library stops
at start:

```text
Argon2idPasswordHasher could not load the native library libsodium on
linux-s390x. The libsodium package has no file for this platform, or the file
or one of its dependencies is missing from the deployment. On Windows, install
the Microsoft Visual C++ Redistributable. To run without libsodium, register
your own IPasswordHasher instead of Argon2idPasswordHasher.
```

There is no fallback to a managed implementation. The way out is the one that
exists today, because Tasselli registers its hasher with `TryAdd`:

```csharp
services.AddSingleton<IPasswordHasher, MyPasswordHasher>();
```

A host that uses `Tasselli.Infrastructure` without passwords ships the native
file and never loads it.

**Containers.** The work memory is native, so the .NET heap limit does not count
it. By default Tasselli allows as many checks at a time as fit in an eighth of
the memory .NET reports, at 19 MiB each or at the memory of your `DummyHash`
when that is larger, and never more than the processors. A value you set
yourself is kept, with a warning at start when it does not fit.

## Reference-level explanation

Not implemented. "Proven" marks what the spike ran on osx-arm64 with libsodium
1.0.22 and Isopoh 2.0.0; "source" marks what was read in the
[1.0.22 source](https://github.com/jedisct1/libsodium/tree/1.0.22-RELEASE).
The changes are in
`src/Tasselli.Infrastructure/Security/Argon2idPasswordHasher.cs` (the engine)
and `src/Tasselli.Authentication/PasswordCredentialOptions.cs` (the default of
the gate, its warning and a counter). The start probe and the dummy hash stay as
they are.

### Decisions

1. **Same parameters and strings.** argon2id, version 19, m=19456, t=2, p=1, a
   16-byte salt and a 32-byte hash.
2. **One implementation.** Every shape `IsSupportedHash` accepts runs in
   libsodium. Isopoh leaves `src` and stays in the tests as a second opinion.
3. **A fault is never a wrong password.** It throws, as today.
4. **No silent fallback.** A missing library stops the host that needs it.
5. **Loaded on first use**, never by a constructor or a registration.
6. **`Verify` refuses what `IsSupportedHash` refuses**, before any native call.
7. **A string with `data=` is not supported** any more.
8. **The default gate fits the memory**, not only the processors.

### Public surface

No type or member is added, removed or renamed.

```csharp
// Tasselli.Infrastructure.Security
public sealed class Argon2idPasswordHasher : IPasswordHasher
{
    public string Hash(string password);
    public PasswordVerification Verify(string password, string expectedHash);
    public bool IsSupportedHash(string storedHash);
}
```

`Hash` and `Verify` can throw `InvalidOperationException` when the library
cannot be used and `OutOfMemoryException` when it cannot get its work memory.
The binding and the string parser are internal.

`PasswordCredentialOptions.MaximumConcurrentVerifications` keeps its type and
its range of 1 to 64; its default changes (see Memory and the gate).

### Which libsodium function

| Function | Accepts |
| --- | --- |
| `crypto_pwhash_str_alg` | Creates our exact shape; p is always 1 |
| `crypto_pwhash` | p=1 and 16-byte salts only; argon2i only from t=3 |
| `crypto_pwhash_str_verify` | Every shape below |

Proven: `crypto_pwhash_str_verify` accepted the right password and refused a
wrong one for all 640 combinations of argon2id and argon2i, p 1 to 4, t 1 to 4,
salts of 8, 9, 16, 17 and 48 bytes and hashes of 16, 20, 32 and 64 bytes, with
hashes made by Isopoh. The memory was 4096, 4097 or 5000 KiB, in turn; with p=3
none of them is a multiple of 4p, so the rounding of the block count is covered.
The same holds at the ceilings (m=77824, t=4, p=4) and for the longest accepted
string (512 characters). The passwords included an empty one, one with NUL,
non-ASCII text and 1024 characters.

Both verification functions run the same Argon2 core. They differ in how they
report a fault, and that decides the route:

| Stored hash | Route | A return of -1 means |
| --- | --- | --- |
| p=1, 16-byte salt, and argon2id or argon2i with t of 3 or more | `crypto_pwhash`, then `CryptographicOperations.FixedTimeEquals` | Always a fault |
| Any other accepted shape (imports only) | `crypto_pwhash_str_verify` | Wrong password or fault: see below |

Every hash this class ever wrote, and the default dummy hash, take the first
route.

### Hash

`Hash` encodes the password as UTF-8 and calls `crypto_pwhash_str_alg` with
argon2id, an operations limit of 2 and a memory limit of 19456 KiB. libsodium
draws the salt from the operating system. Any result but 0 is a fault. Proven:
the string has today's prefix and length, and today's hasher verifies it.

### IsSupportedHash

A managed parser replaces Isopoh's decoder and needs no native library. The
limits do not change. It accepts exactly this:

```text
hash    = "$" type "$v=" number "$m=" number ",t=" number ",p=" number
          "$" base64 "$" base64
type    = "argon2id" / "argon2i"          ; lower case
number  = 1*DIGIT                         ; ASCII 0 to 9, leading zeros allowed
base64  = 1*(ALPHA / DIGIT / "+" / "/") *"="
```

- The whole string has at most 512 characters and nothing before or after.
- The order is fixed and each parameter appears once. No sign, space or other
  parameter is allowed.
- A number that does not fit a signed 32-bit integer is refused, not wrapped.
- v is 19, m from 4096 to 77824, t and p from 1 to 4.
- The first base64 value is the salt, at least 8 bytes; the second is the hash,
  16 to 64 bytes. The unused bits of the last character must be zero.
- `=` is accepted only at the end of a base64 value, in any number, and
  ignored. That is what the current decoder does.

With two exceptions, `data=` and non-ASCII characters, this is what
`IsSupportedHash` does today on the written forms the spike tried (proven).
libsodium is stricter:

| Written as | Today | libsodium | New parser |
| --- | --- | --- | --- |
| Padded base64 (`...==`) | Accepted, verifies | Refused | Accepted |
| Leading zeros (`m=04096`) | Accepted, verifies | Refused | Accepted |
| `data=` after p | Accepted | Refused | Refused |
| A character from U+0100 up inside base64 | Accepted as data | Not tried | Refused |

So the parser reads the numbers and bytes, and builds the string for
`crypto_pwhash_str_verify` again in canonical form. A stored string never
reaches native code. This also closes a gap: libsodium reads a C string and
stops at NUL, so it accepted a hash followed by NUL and other text, which
today's decoder refuses.

**`data=`** carries associated data. Today `IsSupportedHash` accepts it and
`Verify` ignores it, so a hash really made with associated data is accepted and
then fails for every password (proven). Refusing it makes an import report
`UnsupportedHash` instead of storing a password that cannot work. A string that
carries `data=` without using it stops verifying; we know of no tool that writes
one.

**Non-ASCII characters.** Isopoh's base64 decoder takes every character of the
basic plane from U+0100 up, surrogates not tried, as if it were data (proven).
Such a string is a damaged value, and refusing it is right.

### Verify and rehash

`Verify` parses, returns `Failed` for a value `IsSupportedHash` refuses, runs
the route above and compares in fixed time. `SuccessRehashNeeded` keeps its
rules: another type, or lower m, t, hash length or salt length than today's.

This breaks code that calls `Verify` directly on other values. Today it computes
some hashes that `IsSupportedHash` refuses, such as m=1024, m=80000, t=5,
argon2d or version 16 (proven). They become `Failed`: the memory is no longer
under the heap limit, so an unchecked value costs more than before. Tasselli's
own services always ask `IsSupportedHash` first and see no change.

**A stored row that is refused must be visible.** `PasswordVerifier` answers
`Failed` for it, which looks like a wrong password. It now also adds one to
`tasselli.password_login.unsupported_hashes` on the `Tasselli.Authentication`
meter when an account has a stored hash that `IsSupportedHash` refuses. The
counter has no tags and there is no log line, so neither the account nor the
hash appears, and the answer and its one dummy verification do not change.

### Faults

libsodium returns -1 and sets the C `errno`. Proven on macOS, with an allocation
made to fail on purpose: a wrong password sets `EINVAL`, a failed allocation
`ENOMEM`. The source has the same logic for every platform.

- **First route:** the arguments are checked before the call, so -1 is a fault.
- **Second route:** `errno` is cleared before the call. `EINVAL` is a wrong
  password. Any other value is a fault.
- **Reading `errno`:** on Linux and macOS `SetLastError` on the import does it.
  On Windows that reads `GetLastError`, which is another value. The Windows
  files use the shared C runtime, so the binding calls `_set_errno` and
  `_get_errno` of `ucrtbase.dll` on the same thread. This is not verified.
- The value is read right after the call: other .NET code in between can
  overwrite it.
- Proven on macOS: each of the 7 small allocations of the second route, made to
  fail in turn, also gives -1 with `ENOMEM`.

`ENOMEM` becomes `OutOfMemoryException`, anything else
`InvalidOperationException` with the code. Neither carries the password or the
hash. The gate is released as today.

**On Linux a memory shortage often gives no error at all.** The kernel grants
the mapping and, when the container passes its limit, kills the process. Today
the same shortage is usually a managed `OutOfMemoryException`. The default gate
below exists for this reason.

### Loading and start checks

The first `Hash` or `Verify` of the process loads the library once, under a
lock:

1. Load it. `DllNotFoundException`, `EntryPointNotFoundException` and
   `BadImageFormatException` become an `InvalidOperationException` with the
   message above, the runtime identifier and the original as inner exception.
2. `sodium_init`. It is thread-safe and may run twice; a negative result is a
   fault. It is required: it selects the fast code for the CPU, and without it
   x64 stays on the slow one.
3. Check that the version is at least the one Tasselli was built with. A host
   can bring another file or resolver.
4. Verify known hashes with the right and a wrong password on both routes, at
   m=256 KiB. The second route uses vectors of the Argon2 reference code; those
   have 8-byte salts, so the first uses a constant checked with Isopoh.
5. Call `crypto_pwhash_str_verify` for argon2id and for argon2i with a password
   length of 2^32 and require -1 with `EFBIG`. The source returns before it
   reads the password, so one byte is enough (proven on macOS). A wrong password
   gives `EINVAL` in step 4 and this gives another value: together they prove
   on the running machine that the second route does not read a fault as a wrong
   password.

**What is kept.** Success is kept, and so are three failures that cannot heal in
the process: the library does not load, is too old, or gives a wrong answer to a
known hash. Everything else throws and is not kept, so the next use runs the
checks again: `OutOfMemoryException` for a failed allocation, and
`InvalidOperationException` with the code for any other unexpected `errno`, such
as `EAGAIN`. Otherwise a short shortage at the first login would refuse every
password until a restart.

`AddTasselliPasswords` already hashes a random value at start, so its hosts get
the failure there with no new check. The exception must not derive from
`NotSupportedException`, as `PlatformNotSupportedException` does: the start
probe catches that type and would replace the message with a generic one.

**Hosts that call the hasher without `AddTasselliPasswords`** learn of a missing
library at the first login. `AddTasselliUserSessions` registers the hasher too,
but does not show that the host uses passwords, and a check there would stop
hosts that have none. The guide gives them one line to run at start:

```csharp
app.Services.GetRequiredService<IPasswordHasher>().Hash("start check");
```

### Password bytes

The UTF-8 bytes go into a pinned array of the exact size, passed with their
length, so NUL is an ordinary byte (proven). That array and the computed hash
are cleared in `finally`, after a match, a mismatch and a fault. Today they are
not. The `string` itself cannot be
cleared. Text that is not valid UTF-16 encodes as today.

### Timing

| Case | Effect |
| --- | --- |
| Rows written by the old hasher | Same parameters, route and time as new rows and the default dummy; the implementation leaves no mark on a row |
| Unknown login, no password, unsupported hash | One verification of the dummy, as today |
| Imported rows with other parameters | Still differ from the default dummy, as today; `DummyHash` stays the answer |
| `DummyHash` set to an imported shape | Takes the route of that shape, like the rows it stands for |

- The two routes do the same Argon2 work. The remaining difference is parsing
  and a few small allocations. The timing tests compare them before release.
- An import with p above 1 runs its lanes one after the other in one thread.
- No shape falls back to slower code, so the time does not reveal which
  accounts were imported beyond what their parameters reveal today.
- During a rolling upgrade old and new nodes answer at different speeds. That
  tells a caller which node answered, not anything about the account.

### Memory and the gate

libsodium allocates the work memory for each call and returns it to the system
at the end. `PasswordVerifier` holds one slot of the gate for the whole call, so
the gate bounds the native memory: 76 MiB for 4 slots, 1.2 GiB for 64.

**Why the default must change.** Today it is `Environment.ProcessorCount`, 1 to
64. A container with a memory limit and no CPU limit on a node with 64
processors gets 64 slots. A burst of logins, even with unknown names, then asks
for 1.2 GiB, and the kernel kills the process.

**The new default** is the smaller of two numbers, and at least 1:

```text
slot       = max(19 MiB, m of DummyHash when it is an Argon2 string)
share      = GC.GetGCMemoryInfo().TotalAvailableMemoryBytes / 8
processors = clamp(Environment.ProcessorCount, 1, 64)
default    = share is 0 ? processors : max(1, min(processors, share / slot))
```

**`DummyHash` counts** because an unknown login costs one verification of it.
The guide tells hosts with imported hashes to set it to their parameters; at the
import ceiling a slot then takes 76 MiB, and a burst of unknown names would need
four times what 19 MiB per slot allows.

The property stays an `int`. It computes the default each time it is read while
the host has not set it, so the order in which a host sets the two options does
not matter. Copying the options (`CopyTo`, used by `TasselliIdentityOptions`)
copies "not set" and not the number.

`TotalAvailableMemoryBytes` is the heap limit when there is one, and else the
physical memory (.NET 10 source). It is set before the first collection and
follows a configured limit (proven on macOS). In a 64-bit process in a container
with a memory limit and no heap setting, the heap limit is 75% of the container
(source).

**Why an eighth.** The budget is what the managed heap may take, so hashing has
to fit in what is left outside it: a quarter of the container, which is a third
of the budget. That quarter also holds the runtime, compiled code, thread
stacks and the buffers of other native libraries. An eighth of the budget is 9%
of the container, a bit over a third of the free part. A quarter of the budget
would take three quarters of it, too much for small containers.

| Container | Budget | Outside the heap | Default slots at most | Their memory |
| --- | --- | --- | --- | --- |
| 256 MiB | 192 MiB | 64 MiB | 1 | 19 MiB |
| 512 MiB | 384 MiB | 128 MiB | 2 | 38 MiB |
| 1 GiB | 768 MiB | 256 MiB | 5 | 95 MiB |
| 4 GiB | 3 GiB | 1 GiB | 20 | 380 MiB |

The table is for slots of 19 MiB. With `DummyHash` at the ceiling, 1 GiB gives 1
slot of 76 MiB and 4 GiB gives 5. Without it, the default changes only where the
budget is under 152 MiB per processor. These numbers are computed; the test plan
runs the case.

- **Heap limit set by the host.** A lower limit also lowers the default,
  although it leaves more room outside. A higher one raises it, and above about
  89% of the container the share is more than what is left.
- **32-bit processes** get no heap limit from the container (source), so the
  budget is the whole container and the share 12.5% of it.

**A value set by the host is kept.** At start Tasselli compares the gate with
the same share and slot, and logs one warning when it does not fit. The host
still starts. The warning has two forms:

- The value is too high: it names the setting, the value and the largest value
  that fits.
- Not even one check fits, which can also happen with the default of 1: it says
  that one check does not fit in the share and that the container needs more
  memory. It does not print 0 as a value to set.

The warning is written by a validation step of `PasswordCredentialOptions` that
always passes, which `ValidateOnStart` in `AddTasselliPasswords` runs.
`PasswordVerifier` is no place for it: it is created at the first login. The
options can be validated again later, so a flag in the container keeps the
warning to one. The logger is optional: without an `ILoggerFactory` nothing is
written. `Tasselli.Authentication` needs a reference to
`Microsoft.Extensions.Logging.Abstractions`, which the repository already pins.

What the default does not cover, and the guide must say:

- Imported rows cost their own memory, up to 76 MiB each. The default counts it
  only when `DummyHash` is set to their parameters, so set it while they remain.
- Other processes in the container leave less room.
- Another `IPasswordHasher` may need more or less than 19 MiB.
- Code that calls the hasher directly has no gate, as today.

**What a waiting login gets** does not change. It waits up to 5 seconds without
holding a thread. Then login answers 429 `Authentication.AttemptsExceeded` with
`Retry-After: 1`, and the other operations throw the same error. The attempt was
already counted by the login limits, as today.

**Is it easier to slow logins down?** Yes, where the default drops. Each unknown
name costs a full verification, so whoever keeps the slots busy makes others
wait and then get 429. With 2 slots and 15 to 20 ms per check that takes about
100 to 130 attempts a second, against about 3,000 with 64 slots on 64 free
processors (computed from the laptop figures). A slower server, or a larger
`DummyHash`, needs proportionally fewer.

The limit of 300 attempts per 15 minutes and network then means some 300 to 400
addresses, or fewer in the same proportion. That holds only when the host passes
`NetworkPartition`: without it the network limit does not apply, and one address
is enough. The Tasselli login route passes it; a host that calls
`VerifyLoginAsync` itself must do so.

Only password work waits; signed-in users are not affected. The alternative on
the same container is a killed process, which stops everyone. A host that
expects such attacks gives the container more memory, or sets the gate itself.

### Binding

`LibraryImport` against `libsodium`, internal to `Tasselli.Infrastructure`. The
project sets `AllowUnsafeBlocks`, which the generator requires. There is no
`SetDllImportResolver`, so a host can still use its own. The call to
`crypto_pwhash` does not hold up the garbage collector while it runs.

Every import has `DefaultDllImportSearchPaths`: `AssemblyDirectory` for
`libsodium` and `System32` for `ucrtbase.dll`. .NET then looks in the
application's own folders and not in the system's. Proven on macOS: with
`AssemblyDirectory` the plain name is never tried, while adding
`SafeDirectories` tries it; a normal build and a self-extracting single file
still load. On
Windows the CI must show that the C runtime files are still found.

### Effect on every host

**Platforms.** The package has native files for these server and desktop
platforms:

| System | Architectures | Needs |
| --- | --- | --- |
| Linux, glibc | x64, arm64, arm | glibc 2.14 (x64), 2.17 (arm64) |
| Linux, musl | x64, arm64, arm | Nothing else |
| macOS | arm64, x64 | macOS 11 |
| Windows | x64, x86, arm64 | Visual C++ Redistributable (`VCRUNTIME140.dll`) |

- **Gained:** none; a managed library runs wherever .NET runs.
- **Lost:** everything else, for example linux-s390x, linux-ppc64le,
  linux-riscv64, FreeBSD and browser WebAssembly. Hosts there register their
  own hasher.
- **Windows:** the redistributable comes with Visual Studio and the .NET SDK,
  and may be missing on a clean server or in a small container image. A CI
  runner with the SDK has it, so a normal test run does not notice its absence.

**Size.** A publish for one platform adds one file: 583 KB on linux-x64, 581 KB
on linux-musl-x64, 423 KB on linux-arm64, 463 KB on win-x64, 1.7 MB on macOS. A
portable publish adds the files of all platforms, 17.1 MB, mobile included.
Isopoh's three assemblies, 87 KB, go away.

**Publishing** (proven on osx-arm64):

| Form | Result |
| --- | --- |
| Trimmed single file | Works while the native file stays beside the executable; copying only the executable fails at first use |
| The same with `IncludeNativeLibrariesForSelfExtract` | Works alone; extracts the library to disk at start |

**Other users of libsodium.** The host gets one version. With NSec 25.4.0, which
allows only 1.0.20.x, restore reports NU1608, an error where warnings are errors
(proven as a warning). NSec 26.4.0 uses 1.0.22.

### Packaging, licence and supply chain

- `Directory.Packages.props` pins `libsodium` 1.0.22, from nuget.org.
  `packages.lock.json` records the hash of the whole package, native files
  included, and CI restores in locked mode.
- `Tasselli.Infrastructure` declares the version as a minimum. A host can then
  take a fixed libsodium without waiting for a Tasselli release, and the start
  check tests what it took.
- The package is published by libsodium's author. It carries the repository
  signature of nuget.org and no author signature; the macOS file is signed
  ad hoc.
- Its description reads "Internal implementation package not meant for direct
  consumption. Please do not reference directly". Its author says a direct
  reference is fine (question 2).
- libsodium is under the ISC licence, which asks for its notice in copies. Our
  packages do not contain the files, so the duty falls on whoever ships the
  application; the guide says so. Isopoh is CC0 and asks for nothing. The
  package also sets `requireLicenseAcceptance`, so Visual Studio shows a prompt.

**The release scan does not cover it.** `publish.yaml` runs EUProvGuard on each
lock file and matches package names with the OSV database. On 2026-12-21 OSV had
no advisory at all for the NuGet package `libsodium`, although CVE-2025-69277
exists for the library. The scan lists the package and would stay silent about a
flaw in it. Audits that rely on NuGet advisories have the same gap. A scan at
publish would also be late: a flaw becomes known between releases. So:

- The repository keeps a short list of affected libsodium versions, by hand,
  each with its CVE.
- A new workflow runs every week. It compares the pinned version with the latest
  upstream release and the latest package on nuget.org, which can get a fourth
  number for a fix (1.0.20.2), and checks the pin against the list. When the pin
  is behind or listed, or the check itself fails, it opens an issue in the
  repository, or adds a comment that mentions both people to the one already
  open when the result differs from the last one there; only that job gets the
  permission to write issues. The issue is assigned to @pietrodicaprio and
  @mirkobrombin, so GitHub notifies both: a failed scheduled run may notify one
  person only.
- The `supply-chain` job of `publish.yaml` checks the list too, and stops the
  release when the pin is on it.

The two assignees answer the issue and keep the list; either can act alone.

### Upgrade and rollback

- **Upgrade:** no migration, no rehash, no forced sign-in.
- **Rollback:** the previous version verifies every row the new one writes
  (proven for today's hasher).
- **Old and new nodes together:** both read and write the same strings, in any
  order. A rehash by one is `Success` on the other.

The `CHANGELOG.md` entries, one per action:

```text
- `Argon2idPasswordHasher` computes Argon2id with libsodium instead of a managed
  library. A password check takes less CPU and almost no managed memory.
  Parameters and the hashes it writes do not change, and a rollback needs
  nothing (RFC 0016).
- Breaking: `Argon2idPasswordHasher` runs only on Linux (glibc or musl; x64,
  arm64, arm), macOS (x64, arm64) and Windows (x64, x86, arm64). On any other
  platform register your own `IPasswordHasher` instead of
  `Argon2idPasswordHasher` (RFC 0016).
- Breaking: `Argon2idPasswordHasher.Verify` answers `Failed` for every value
  `IsSupportedHash` refuses. It accepts argon2id and argon2i at version 19, m
  from 4096 to 77824 KiB, t and p from 1 to 4, a salt of at least 8 bytes, a
  hash of 16 to 64 bytes and at most 512 characters. Hashes such as m=1024,
  m=80000 or t=5 verified before when a host called `Verify` itself. If you do,
  run `IsSupportedHash` over your stored values before upgrading, and reset or
  verify the refused ones by other means (RFC 0016).
- Breaking: `IsSupportedHash` refuses an Argon2 string with a `data=` parameter,
  which the version before accepts, and one with non-ASCII characters. If you
  keep hashes in your own table, look for `,data=` in it before upgrading. The
  rows of Tasselli are encrypted and cannot be searched: after the upgrade the
  counter `tasselli.password_login.unsupported_hashes` shows logins to accounts
  with such a hash, which need a password reset (RFC 0016).
- Behavior change: `MaximumConcurrentVerifications` defaults to the smaller of
  the processor count and what fits in an eighth of the memory .NET reports, at
  19 MiB per check or the memory of `DummyHash` when that is larger. A small
  container with many processors runs fewer checks at a time. A value you set is
  kept, with a warning at start when it does not fit (RFC 0016).
- Upgrade note: password checks use native memory, which the .NET heap limit
  does not count. Leave `MaximumConcurrentVerifications` times 19 MiB of the
  container outside the heap, or 76 MiB each while imported hashes at the memory
  ceiling remain (RFC 0016).
- Upgrade note: on Windows, install the Microsoft Visual C++ Redistributable, or
  the hasher cannot load libsodium (RFC 0016).
- Upgrade note: a single-file publish leaves libsodium beside the executable.
  Ship both, or set `IncludeNativeLibrariesForSelfExtract` (RFC 0016).
- Upgrade note: a host that also uses NSec 25.4 gets the restore warning NU1608,
  an error where warnings are errors, because NSec 25.4 allows only libsodium
  1.0.20.x. Move to NSec 26.4 or later (RFC 0016).
- Upgrade note: a host that uses `Argon2idPasswordHasher` without
  `AddTasselliPasswords` learns that libsodium is missing at the first login,
  not at start. Call `Hash` once at start to find out earlier (RFC 0016).
```

### Test plan

- **Vectors.** The Argon2 vectors of RFC 9106 use a secret and associated data,
  and libsodium's public functions accept neither. So they run on Isopoh, which
  passes both the argon2id and the argon2i one (proven) and is then a checked
  reference. The hasher itself runs the vectors of the Argon2 reference
  implementation at version 19 within the ceilings. Those at m=256, below the
  hasher's minimum, run on the binding.
- **Both directions.** The 640-shape grid from Isopoh to the hasher, right and
  wrong password, and new hashes to Isopoh. Both routes agree wherever both
  apply.
- **Strings.** A table compares the parser with Isopoh's decoder: padding,
  zeros, signs, spaces, order, missing and repeated parameters, `data=`,
  `keyid=`, NUL, trailing text, stray base64 bits, digits of other scripts,
  overflow, length limits. `data=` and non-ASCII characters must be the only
  differences.
- **Passwords.** Empty, NUL, non-ASCII, unpaired surrogates, 1024 characters.
- **Memory sizes.** m not a multiple of 4p, such as m=4097 with p=3, on both
  routes and in both directions.
- **Faults.** On Linux and macOS a preloaded shim fails the matrix, and then
  each small allocation of the second route in turn. On Windows a job object
  with a memory limit fails the matrix. Each time `Hash` and both routes throw,
  the gate is released, and login never answers a wrong password. The 2^32
  length gives `EFBIG` on every CI platform.
- **Recovery.** A shortage during the first load throws; the next call, with
  memory back, succeeds. A missing or wrong library stays failed.
- **Buffers.** A test hook in the binding sees the password and hash buffers
  after the call: all zero after a match, a mismatch and a fault.
- **Loading.** File removed, wrong file and old version: the start message for
  a password host; a normal start without a load for a host with
  `AddTasselliUserSessions` only; many first calls at once. A library in a
  system folder is not used.
- **Gate.** The default for given processors, budgets and `DummyHash` values,
  set in either order; a budget of 0; "not set" survives `CopyTo` and
  configuration binding. The warning: a value that does not fit, not even one
  check, once per host, at start and not at the first login, no logger, none
  when it fits.
- **Container.** Linux containers with a memory limit and no CPU limit, on a
  runner with more processors than slots, and the gate not set: 512 MiB, and
  1 GiB with `DummyHash` at m=77824. A burst of unknown logins that fills the
  gate gives only refusals and 429, and the process survives. The same run with
  a gate of 64 shows what the default prevents.
- **Counter.** An unsupported stored hash adds one, an unknown login and a wrong
  password add none, and no tag, log or trace carries the hash or the account.
- **Timing.** The existing timing tests, plus the first route against the
  second and stored rows against the dummy.
- **Packages.** The independent package consumer hashes and verifies; one
  single-file and one trimmed publish run.

| CI platform | State |
| --- | --- |
| linux-x64, win-x64, osx-arm64 | In the matrix today |
| linux-musl-x64 (Alpine container) | New |
| linux-arm64 | New |
| Windows image without the redistributable, for the message | New |
| linux-arm, linux-musl-arm, linux-musl-arm64, osx-x64, win-x86, win-arm64 | Not tested; the guide says so |

### Not measured yet

- Any time on linux-arm64 with glibc, linux-musl-x64 or Windows.
- Loading on any platform but osx-arm64, linux-x64 and linux-musl-arm64.
- `errno` on Linux, musl and Windows, and a real memory shortage in a container.
- The default gate in a real container: the budget it reads, and the native
  memory the rest of the process needs.
- Login throughput and latency under load.
- The time difference between the two routes.

### Delivery plan

1. The binding, the parser and the hasher, with the CI platforms, the weekly
   workflow and the list. It merges only when Windows, musl and arm64 pass.
2. The default gate, its warning and the counter. It ships in the same release
   as slice 1, never after it.
3. The guides (`passwords.md`, `packages.md`, `troubleshooting.md`), their
   Italian copies, `docs/dependency-baseline.md` and the changelog.

Test projects that use Isopoh today get it through `Tasselli.Infrastructure`
and need their own reference.

## Security considerations

| Threat | Scenario | Control |
| --- | --- | --- |
| Fault read as a wrong password | Memory runs out during a login | First route has no ambiguity; second accepts only `EINVAL`; the `EFBIG` check at start |
| Fault read as success | The output of a failed call is compared | The result code is checked first; the output then holds random bytes, which libsodium writes before it starts |
| A short shortage locks everyone out | The first check of the process fails | Only lasting failures are kept |
| Account discovery by time | Old, new or imported rows answer at another speed | One implementation; the dummy takes the same route |
| Hostile stored value | An import with a huge cost or odd text | Ceilings before every native call; only a rebuilt string reaches C code |
| Memory exhaustion | Many logins at once, also with unknown names | The default gate fits the memory; a warning when a host's own value does not |
| Slowing down logins | Unknown names keep a small gate full | Limits per network and login, a 5 second wait, then 429; see Memory and the gate |
| Refused rows that look like wrong passwords | Stored hashes outside the ceilings | The `unsupported_hashes` counter |
| Compromised or flawed native file | A bad release, or an advisory nobody sees | Version and hash pin, weekly check, list of affected versions |
| Wrong library loaded | An old system library, or one planted beside the application | System folders are not searched; version and known hashes at start; who can write beside the application can already replace our assemblies |
| Work memory read by an attacker | Swap, hibernation, a core dump or a container checkpoint during a check | Not addressed: see below |

**libsodium does not lock or wipe the Argon2 work memory.** Its flags leave the
wipe off, and nothing in its Argon2 code calls `mlock` (source). Proven on
macOS: the whole matrix was still filled when it was released, with no lock
call. A refused `mlock` is therefore not a case here. libsodium does wipe the
initial hash and the final block.

Someone who reads that memory can test password guesses without paying the
memory cost. For a core dump or a container checkpoint the window is the 13 to
18 ms of a check, and it is longer if the page went to swap. On Linux the matrix
is in both: libsodium asks to keep it out of dumps only where the system has a
mapping flag for that, and Linux has none (source). After release the kernel
clears a page before it gives it to another process.

Isopoh locks and wipes the matrix, so this is a step back; but it also leaves
the small per-block arrays and the password bytes on the managed heap, unwiped,
until they are overwritten. The guide asks for encrypted or disabled swap and
for protected dumps and checkpoints, which the password `string` needs already.

libsodium calls `abort()` and ends the process in two cases. One is a misuse,
and the binding passes only constants where that can happen. The other is a
failure of the system's random source, which every hash and verification reads
(source). .NET would throw there. A system without randomness cannot create
sessions either, so we accept it.

Cheaper checks do not help an attacker who has stolen hashes: they use native
code already, and the parameters stay the same.

An unauthenticated caller reaches nothing new. Audit entries do not change.

## Drawbacks

- Every host that references `Tasselli.Infrastructure` ships a native file, with
  or without passwords.
- Platforms are lost, and Windows gains a prerequisite.
- Memory the runtime does not see must be planned, and the default gate can only
  estimate what is free.
- A small container with many processors runs fewer checks at a time.
- We depend on a C library and must follow its advisories ourselves.
- The work memory is not wiped.

## Rationale and alternatives

- **Why the default changes.** Tasselli features are opt-in because a host that
  does not ask for a behavior must not get it. This is no new behavior: same
  interface, parameters, strings and answers. It replaces the engine of a class
  the host already uses. What does change is where it runs, so that part gets a
  start check, a clear message and an upgrade note.
- **A separate opt-in package** (`Tasselli.Security.Libsodium`), the first
  proposal. Dropped: every host that does not hear about it would keep the slow
  hasher with its garbage collections, and we would maintain, test and secure
  two implementations of the most sensitive code we have. It would have kept
  all platforms and spared hosts without passwords the native file.
- **NSec.** A good library over the same native file, so it saves no supply
  chain work. It offers argon2id with p=1 only, and returns raw bytes. Imports
  with p 2 to 4, other salts or argon2i would need a second implementation,
  slower and with other timing. NSec 25.4.0 took 15 to 17 ms on the laptop
  above, no better than libsodium called directly.
- **`crypto_pwhash_str_verify` for every shape.** One route less, but then every
  login depends on `errno`, and on Windows on a read we have not proven.
- **The Argon2 functions inside libsodium**, which take any p and salt and
  return a precise error. The macOS file does not export them (proven).
- **`crypto_pwhash` for every shape** is not possible: it fixes p=1 and the salt
  length.
- **The processor count as the gate, with a note in the guide.** Hosts that do
  not read the note lose the process, and an unauthenticated caller can cause
  it.
- **A quarter or half of the budget for the gate.** Faster in small containers,
  but it leaves too little beside the heap, or nothing.
- **Our own managed core.** A prototype matched Isopoh on 288 shapes at 12 ms
  on the same laptop, with almost no managed memory, on every platform and with
  wiping in our hands.
  We would own cryptographic code, its review and its speed on each CPU.
- **Bindings to the reference C code** (Argon2.Bindings 1.21.0): files for
  osx-arm64 and win-x64 only.
- **BouncyCastle, Konscious.** Managed, and not faster than Isopoh.
- **Staying on Isopoh.** No risk and no gain; the cost is in its design.

## Prior art

- [NSec](https://nsec.rocks/docs/install) ships the same package to .NET hosts
  and documents the same platforms and the Windows prerequisite.
- [RFC 9106](https://www.rfc-editor.org/rfc/rfc9106) defines Argon2.
- The Password Storage Cheat Sheet of
  [OWASP](https://cheatsheetseries.owasp.org) gives the minimum parameters used
  here.

## Unresolved questions

Accepted on 2026-12-21 with the recommendation of each question below. On the
same day the author of the package
[answered](https://github.com/jedisct1/libsodium/discussions/1547#discussioncomment-20606352)
question 2: a direct reference is fine.

1. **Can we accept that the work memory is not locked or wiped?** Isopoh does
   both for that memory and libsodium does neither, so a dump or swap taken
   during a check can help someone guess that password. Recommendation: accept
   it, document it, and ask libsodium for a way to turn the wipe on. The
   alternative is to own the Argon2 code.
2. **Do we reference a package whose description asks us not to?** NSec
   references the same package, and going through NSec or packaging the official
   builds ourselves would ship the same files. Recommendation: reference it, and
   ask its author before acceptance, in the
   [discussion](https://github.com/jedisct1/libsodium/discussions/1547) that is
   already open about that text.
3. **What if `errno` cannot be read reliably on Windows?** Only imported hashes
   with p above 1, another salt length or argon2i with t below 3 depend on it.
   Recommendation: slice 1 does not merge until Windows CI proves it, and this
   RFC is reopened if it fails.

## Future possibilities

- EUProvGuard could match upstream advisories that no package database lists.
- Stronger parameters, paid with the CPU saved. That needs its own decision.
- An asynchronous hasher that does not hold a request thread.
