using System.Reflection;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Authentication.AspNetCore;

namespace Tasselli.Integrations.Tests;

// RFC 0027: the preview carries the values of OidcExternalIdentity without
// its two times, under the same names, and the end of the handle.
public sealed class OidcRegistrationPreviewTests
{
    private static readonly DateTimeOffset ExpiresAt = new(
        2027,
        1,
        2,
        3,
        4,
        5,
        TimeSpan.Zero
    );

    private static readonly OidcExternalIdentity Identity = new(
        "test-provider",
        "https://issuer.example.test",
        "external-subject",
        "owner@example.test",
        true,
        ExpiresAt.AddMinutes(-10),
        ExpiresAt.AddMinutes(-11)
    )
    {
        DisplayName = "Owner Example",
        PictureUrl = new Uri("https://images.example.test/owner.png"),
        EmailDomainOwnerVerified = true,
        IsPrivateEmail = false,
        ExternalAccount = new(
            ExternalLoginProtocol.OpenIdConnect,
            "oidc",
            "tenant-a",
            "same",
            "client-tenant-a"
        ),
    };

    // A new property of the identity fails here until the preview has it, or
    // until it joins the two times on purpose.
    [Fact]
    public void ThePreviewHasEveryValueOfTheIdentityExceptItsTimes()
    {
        OidcRegistrationPreview preview = Preview();
        PropertyInfo[] expected =
        [
            .. typeof(OidcExternalIdentity)
                .GetProperties()
                .Where(property =>
                    property.Name
                        is not (
                            nameof(OidcExternalIdentity.VerifiedAt)
                            or nameof(
                                OidcExternalIdentity.ProviderAuthenticatedAt
                            )
                        )
                ),
        ];

        Assert.Equal(
            expected
                .Select(property => property.Name)
                .Append(nameof(OidcRegistrationPreview.ExpiresAt))
                .Order(StringComparer.Ordinal),
            typeof(OidcRegistrationPreview)
                .GetProperties()
                .Select(property => property.Name)
                .Order(StringComparer.Ordinal)
        );
        Assert.All(expected, property =>
        {
            PropertyInfo copy = typeof(OidcRegistrationPreview).GetProperty(
                property.Name
            )!;
            object? value = property.GetValue(Identity);
            // Set above, so that a value nobody copies cannot pass as null.
            Assert.NotNull(value);
            Assert.Equal(property.PropertyType, copy.PropertyType);
            Assert.Null(copy.SetMethod);
            Assert.Equal(value, copy.GetValue(preview));
        });
        Assert.Equal(ExpiresAt, preview.ExpiresAt);
    }

    [Fact]
    public void OnlyTasselliCreatesAPreviewAndItsTextHasNoValue()
    {
        Assert.Empty(typeof(OidcRegistrationPreview).GetConstructors());
        Assert.Equal("[OIDC registration preview]", Preview().ToString());
    }

    private static OidcRegistrationPreview Preview() =>
        (OidcRegistrationPreview)
            Activator.CreateInstance(
                typeof(OidcRegistrationPreview),
                BindingFlags.Instance | BindingFlags.NonPublic,
                null,
                [Identity, ExpiresAt],
                null
            )!;
}
