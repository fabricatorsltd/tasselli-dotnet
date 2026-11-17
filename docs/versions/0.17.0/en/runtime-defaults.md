# UTC instants and invariant technical culture

Status: supplied in **0.15.0**. Version 0.14.0 does not supply these
configuration methods. This contract is independent of machine locale/TZ.

Call `FoundationRuntime.UseInvariantCulture()` from `Fabricators.Kernel.Common`
at executable entry, before constructing the host, parsing technical settings
or starting workers. It sets current/default thread cultures and UI cultures to
InvariantCulture. Foundation libraries do not mutate global process culture as
a side effect of registering unrelated services. Deliberately localize human
presentation using a requested culture; do not reuse it for hashes or storage.

Configure owned serializers with `FoundationRuntime.ConfigureJson(options)`;
for ASP.NET Minimal APIs use `ConfigureHttpJsonOptions` and for MVC configure
its separate JSON options. Configure persistence/event serializers explicitly
as well; Foundation does not rewrite existing stored payloads or fingerprints.

The configuration requires numeric JSON tokens, normalizes DateTimeOffset to
UTC and requires ISO timestamps containing Z or a numeric offset. DateTime
reads become UTC; non-UTC DateTime writes are rejected rather than interpreting
the server's local timezone. Nullable timestamps follow the same converters.
Localized strings such as `"1.234,56"` are not monetary JSON numbers. Use
`decimal`, explicit currency/minor-unit rules and explicit rounding; never
binary floating point for ledger amounts. CSV/imports must declare their own
culture and ambiguity rules; they are not technical JSON protocols.

Compare DateTimeOffset instants directly, normalize with ToUniversalTime when
persisting/transmitting and derive Unix timestamps from those instants. Never
compare DateTime.Unspecified with UTC or infer a missing timezone from the
deployment machine. TimeProvider.GetUtcNow is the source for current instants.
Clock-skew policy bounds actual instants, not wall-clock text.

Business dates (invoice date, fiscal period, due date) remain DateOnly; turning
them into midnight UTC changes their meaning. Recurrence uses the explicitly
configured business timezone and DST rules; Cronos already converts its result
to a UTC instant. Formatting/parsing technical strings must pass
CultureInfo.InvariantCulture and identifier comparisons use Ordinal. JSON's
built-in numeric representation is culture-independent even if a caller selects
a local presentation culture.

No `TZ` mutation or invariant-globalization switch disables the platform's
timezone/culture databases. Configuration must work on Windows, Linux and macOS
without selecting the local machine timezone. Consumer adoption, schema/data
migration and product frontend localization remain explicit operations.
