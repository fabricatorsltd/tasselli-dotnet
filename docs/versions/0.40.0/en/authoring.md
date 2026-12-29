# Apply the same rules to every app

Our own packages and third-party integrations need readable source, explicit
dependencies and reproducible verification.

## Source layout

Place fields/properties first, constructors next, visible behavior after them,
private helpers afterwards and nested types last. Separate members with blank
lines. Target 80 columns and split long conditions, argument lists and object
initializers rather than compressing them into unreadable lines.

Tasselli.Authoring provides the selected StyleCop profile and copied formatter
templates. Tasselli.Authoring.Tool provides the Roslyn-based source-layout
checker. Tools use the .NET SDK; verification has Windows cmd and Linux/macOS shell
entrypoints without requiring Python or Node.

## Audited records

Tasselli.Authoring also ships the analyzer `TAS0101`. It warns when
`ExecuteUpdate`, `ExecuteUpdateAsync`, `ExecuteDelete` or `ExecuteDeleteAsync`
runs on a set of a type marked `[AuditedRecord]`, because those writes skip the
change tracker and leave no audit entry. It loads in the compiler only: no
Roslyn assembly reaches your dependencies. See
[bulk writes in the audit trail](/tasselli-dotnet/0.40.0/en/audit-trail#what-is-not-captured) to
record the change another way.

## Explicit integration

Declare approved package/assembly dependencies. Do not scan every loaded assembly
for implementations. Validation registration uses the host-selected assemblies;
domain invariants and transactional constraints remain with their owner.

## Verify a contribution

Run locked restore, formatting/analyzers, member-layout checks, Release build and
tests. Pack the artifact and consume it from outside the checkout to expose missing
files or dependency leaks that project-reference tests can hide.

Verification also checks unused imports across the whole solution and build
runner with IDE0005 at info severity. Run the format mode to remove them and the
normal verification mode to reject regressions. IDE0005 needs documentation
parsing, so the runner enables it for the projects that do not have it. The
library projects under `src/` always write their XML documentation file, which
ships in the package: a public member without a comment is allowed (CS1591 is
off), while a malformed comment fails the build.
An independent installed-authoring consumer must reject an unused-using fixture.

Documentation is part of the contract: add an objective-driven guide, prerequisites,
configuration, expected result, meaningful failure/recovery paths and links to the
actual API. Label examples according to their verification evidence.

Continue with [documentation contribution rules](/tasselli-dotnet/0.40.0/en/documentation).
