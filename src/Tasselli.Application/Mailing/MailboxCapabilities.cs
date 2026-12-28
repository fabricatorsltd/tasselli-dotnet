namespace Tasselli.Application.Mailing;

// What a consent can cover, in one place for the request, the scopes, the
// stored grant and what is asked of it later.
internal static class MailboxCapabilities
{
    internal static bool AreSupported(MailCapability capabilities) =>
        capabilities
            is MailCapability.Send
                or MailCapability.Read
                or (MailCapability.Send | MailCapability.Read)
                or (MailCapability.Read | MailCapability.ListFolders)
                or (
                    MailCapability.Send
                    | MailCapability.Read
                    | MailCapability.ListFolders
                )
                or MailCapability.ListFolders;

    // The names of the folders need the same permission as the messages.
    internal static bool NeedReading(MailCapability capabilities) =>
        (capabilities & (MailCapability.Read | MailCapability.ListFolders))
        != MailCapability.None;

    internal static bool Cover(
        MailCapability consented,
        MailCapability capability
    ) =>
        (
            consented.HasFlag(MailCapability.Read)
                ? consented | MailCapability.ListFolders
                : consented
        ).HasFlag(capability);

    // To ask an authority about a mailbox that nobody uses at the moment. One
    // that looks at the capability returns nothing for one it does not have,
    // or that the host has turned off.
    internal static IEnumerable<MailCapability> Each(
        MailCapability consented
    ) =>
        new[]
        {
            MailCapability.Send,
            MailCapability.Read,
            MailCapability.ListFolders,
        }.Where(capability => consented.HasFlag(capability));
}
