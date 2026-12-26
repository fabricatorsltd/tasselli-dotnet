using System.Collections.Immutable;
using System.Reflection;
using Tasselli.Application.Mailing;
using Tasselli.Mailing;

namespace Tasselli.Integrations.Tests;

public sealed class MailboxContractTypesTests
{
    private const string Canary = "canary-of-the-mailbox";

    private static readonly MailboxItemKey Graph = new(
        MailProvider.MicrosoftGraph,
        "mailbox",
        "folder",
        "AAMk=",
        null,
        null
    );
    private static readonly MailboxItemKey Imap = new(
        MailProvider.Imap,
        "mailbox",
        "Entw\u00FCrfe",
        "42",
        "7",
        "account"
    );

    // Computed outside .NET: hosts store the value, so it may never change.
    [Fact]
    public void TheIdentityIsTheSameInEveryVersion()
    {
        Assert.Equal(
            "190305fa2f19e9132459fb9e6e21947166b87f7f5e2c06465be48d2f67e2d1df",
            Graph.Identity
        );
        Assert.Equal(
            "c633d5a945ac60e4a6a4477a0ea27e29e33d682db79cd0dea7274d655b0d420f",
            Imap.Identity
        );
    }

    [Fact]
    public void TheIdentityOfGraphIgnoresTheFolderAndKeepsTheCase()
    {
        Assert.Equal(
            Graph.Identity,
            (Graph with { FolderId = "another" }).Identity
        );
        AssertDistinct(
            Graph,
            Graph with
            {
                ItemId = "aamk=",
            },
            Graph with
            {
                MailboxId = "another",
            },
            // The parts are joined with their lengths.
            Graph with
            {
                MailboxId = "mailboxA",
                ItemId = "AMk=",
            }
        );
    }

    [Fact]
    public void TheIdentityOfImapHoldsEveryPart() =>
        AssertDistinct(
            Imap,
            Imap with
            {
                MailboxId = "another",
            },
            Imap with
            {
                Account = "another",
            },
            Imap with
            {
                Account = null,
            },
            Imap with
            {
                Account = "",
            },
            Imap with
            {
                FolderId = "another",
            },
            Imap with
            {
                Epoch = "8",
            },
            Imap with
            {
                ItemId = "43",
            },
            Imap with
            {
                Epoch = "74",
                ItemId = "2",
            }
        );

    [Fact]
    public void NothingOfAMailboxIsInTheTextOfAType()
    {
        Type[] types =
        [
            .. typeof(IMailboxReader)
                .Assembly.GetExportedTypes()
                .Where(type =>
                    type.Namespace == typeof(IMailboxReader).Namespace
                    && type.Name.StartsWith("Mailbox", StringComparison.Ordinal)
                    && type.GetMethod("<Clone>$") is not null
                ),
        ];
        Assert.True(types.Length >= 14);
        foreach (Type type in types)
        {
            object value = Filled(
                type.IsGenericTypeDefinition
                    ? type.MakeGenericType(typeof(string))
                    : type
            )!;
            string text = value.ToString()!;
            Assert.StartsWith("[mailbox", text, StringComparison.Ordinal);
            Assert.DoesNotContain(
                Canary,
                text,
                StringComparison.OrdinalIgnoreCase
            );
        }
        Assert.DoesNotContain(
            Canary,
            new MailboxReadState(null, Canary).ToString(),
            StringComparison.Ordinal
        );
    }

    [Fact]
    public void ASnapshotCheckAcceptsListFoldersOnlyWhenItIsGranted()
    {
        var connection = new MailConnection(
            "fixture",
            1,
            MailProvider.Imap,
            MailboxOwnership.Service,
            MailAuthentication.Password,
            "mailbox",
            MailCapability.ListFolders,
            []
        );
        MailMessageComposer.RequireConnectionSnapshot(
            connection,
            MailProvider.Imap,
            MailCapability.ListFolders
        );
        foreach (
            MailCapability capability in new[]
            {
                MailCapability.Read,
                MailCapability.ListFolders | MailCapability.Read,
                (MailCapability)16,
            }
        )
        {
            Assert.Throws<MailSubmissionException>(() =>
                MailMessageComposer.RequireConnectionSnapshot(
                    connection with
                    {
                        Capabilities =
                            capability == (MailCapability)16
                                ? capability
                                : connection.Capabilities,
                    },
                    MailProvider.Imap,
                    capability
                )
            );
        }
    }

    [Fact]
    public void EveryFolderIsNoFolderId()
    {
        Assert.False(MailboxText.IsId(MailConnection.EveryFolder));
        MailConnection connection = new(
            "fixture",
            1,
            MailProvider.Imap,
            MailboxOwnership.Service,
            MailAuthentication.Password,
            "mailbox",
            MailCapability.Read,
            []
        );
        // A host that only sends compares its snapshots as before.
        Assert.Equal(connection, connection with { ReadableFolders = [] });
        Assert.False(MailboxAccess.MayRead(connection, "INBOX"));
    }

    private static void AssertDistinct(params MailboxItemKey[] keys) =>
        Assert.Equal(
            keys.Length,
            keys.Select(key => key.Identity)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .Count()
        );

    // The canary in every text, also in those of nested types.
    private static object? Filled(Type type)
    {
        if (type == typeof(string))
        {
            return Canary;
        }
        if (type.IsValueType)
        {
            return
                type.IsGenericType
                && type.GetGenericTypeDefinition() == typeof(ImmutableArray<>)
                ? typeof(MailboxContractTypesTests)
                    .GetMethod(
                        nameof(One),
                        BindingFlags.NonPublic | BindingFlags.Static
                    )!
                    .MakeGenericMethod(type.GenericTypeArguments[0])
                    .Invoke(null, null)
                : Activator.CreateInstance(type);
        }
        ConstructorInfo constructor = type.GetConstructors()
            .MaxBy(candidate => candidate.GetParameters().Length)!;
        return constructor.Invoke([
            .. constructor
                .GetParameters()
                .Select(parameter => Filled(parameter.ParameterType)),
        ]);
    }

    private static ImmutableArray<T> One<T>() => [(T)Filled(typeof(T))!];
}
