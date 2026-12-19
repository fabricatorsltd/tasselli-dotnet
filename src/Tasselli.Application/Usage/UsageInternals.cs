namespace Tasselli.Application.Usage;

// The counter the service and a route refusal both add to: one name and one
// description wherever it is created.
internal static class UsageInstruments
{
    public const string Refusals = "tasselli.usage.refusals";

    public const string RefusalsDescription =
        "Refused requests by reason: invalid, forbidden, impersonated or unavailable.";
}
