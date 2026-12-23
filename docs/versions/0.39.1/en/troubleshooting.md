# Diagnose an integration failure

Follow the failing boundary before changing dependencies or disabling checks.

## Restore cannot authenticate

A successful git credential does not prove NuGet package-read access. Verify the
feed name, source mapping and runtime credential scope. Never paste a token into
an issue or build log. A 401/403 is not fixed by changing package versions.

## The SDK is missing

Source verification requires the SDK in global.json. Install/select that SDK and
set DOTNET_HOST_PATH when the verification runner should launch a specific dotnet
executable. Do not silently downgrade global.json to match a workstation.

Run dotnet --version from the checkout as well as the editor's terminal. The
CLI host selected by PATH determines which SDK installations it can discover;
a newer SDK installed elsewhere does not repair a different host automatically.
Use a persistent installation directory, not a temporary test SDK. For a
user-level macOS/Linux installation, set DOTNET_ROOT to $HOME/.dotnet and prepend
that directory to PATH in the login shell.

For Zed/Roslyn, merge the matching DOTNET_ROOT, DOTNET_HOST_PATH and PATH into
lsp.roslyn.binary.env in personal settings, then restart the language server.
Keep machine-specific absolute paths outside repository settings. Confirm the
Roslyn logs show the expected build host and successful solution loading. See
[Zed language-server configuration](https://zed.dev/docs/configuring-languages).

## Imports look unused in the editor

Check the actual IDE0005 diagnostic rather than inferring it from syntax colors.
Run the repository verification gate; it checks unused imports with documentation
parsing enabled and includes a negative package-consumer fixture. If an editor
disagrees, inspect project-load diagnostics, SDK selection and generated global
imports before removing directives. An import is required when removing it from
the same compilation leaves referenced types or extension methods unresolved.

## Documentation export rejects the version

Build the selected configuration after changing the source version. The manifest
version must match every compiled package's informational version. Do not publish
a development API catalog under a stable release route.

## Documentation export rejects a link

Use doc:stable-page-id or doc:stable-page-id#heading-anchor. The target page and
anchor must exist. External links use absolute HTTPS URLs. Export refuses invalid
paths, symlink inputs and undeclared package references rather than scanning the
filesystem for something that looks plausible.

## OpenAPI or timing is absent in production

This is the default when no production disclosure/authorization policy is supplied.
Configure the actual policy and authenticate the caller; do not bypass it for a
documentation widget. The same protection must cover the OpenAPI document itself.

## A host with passwords does not start

`AddTasselliPasswords` tries the hasher at start. When `Argon2idPasswordHasher`
cannot use libsodium, start fails with an `InvalidOperationException`:

| Message | Meaning and fix |
| --- | --- |
| `Argon2idPasswordHasher could not load the native library libsodium on ...` | The [platform](/tasselli-dotnet/0.39.1/en/passwords#run-the-hasher-on-your-platform) has no file, the file did not reach the deployment, or on Windows the Visual C++ Redistributable is missing. After a [single-file publish](/tasselli-dotnet/0.39.1/en/packages#ship-the-native-library), copy the library too. The inner exception has the error of the loader |
| `Argon2idPasswordHasher needs libsodium ... or later and found ...` | The deployment or a resolver of the host supplies an older file. Deploy the one of the package Tasselli references |
| `libsodium ... gave a wrong answer to a known Argon2 hash on ...` | The file is damaged or is not a correct build. Deploy the one of the package |

A host that uses the hasher without `AddTasselliPasswords` gets the same
messages at the first login. Restart the process after the fix: it does not try
again. A copy of libsodium installed in the system is never used.

## A password check fails with an exception

These are faults, not wrong passwords, and the next check tries again:

- `libsodium could not allocate the work memory of Argon2.`, an
  `OutOfMemoryException`: the process has no native memory left. Size the
  [container memory](/tasselli-dotnet/0.39.1/en/production#container-memory).
- `libsodium could not compute Argon2 (errno ...).`, an
  `InvalidOperationException`: any other error of the library, with its code.

A Linux container that is killed during a burst of logins has the first problem
without the exception.

## Logins answer 429 under load

A 429 with `Retry-After: 1` usually comes from the verification gate and not
from an attempt limit. The default of the gate follows the memory of the
process, so a small container runs few checks at a time. Give it more memory or
set `MaximumConcurrentVerifications`, and check for the
[warning at start](/tasselli-dotnet/0.39.1/en/production#container-memory). Unknown logins fill the
gate too, so also check that the host passes the
[client network](/tasselli-dotnet/0.39.1/en/passwords#limits-and-the-client-ip).

## A correct password is refused after an upgrade

If `tasselli.password_login.unsupported_hashes` grows, the hasher refuses the
stored hash of some accounts and answers as for a wrong password. Those accounts
need a password reset. See
[check hashes before an upgrade](/tasselli-dotnet/0.39.1/en/passwords#check-hashes-before-an-upgrade).

## A scheduled task ran twice

Cron calculation is not a durable scheduler. Verify product-owned occurrence IDs,
leases, transaction boundaries and idempotency. SMTP acceptance cannot be rolled
back with the database; preserve uncertain outcomes for recovery.

## Upgrading a consumer

Pin a published version, regenerate lock files deliberately, then restore in locked
mode and run the consumer's build, database tests and runtime smoke checks. Packages
version together while MAJOR is zero, but introducing an adapter still requires host
configuration. Preserve applied migration history and keep product-owned tables.
