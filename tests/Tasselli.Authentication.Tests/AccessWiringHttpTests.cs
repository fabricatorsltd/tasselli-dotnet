using System.Reflection;
using System.Runtime.CompilerServices;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Authentication.Access;
using Tasselli.Authentication.AspNetCore;
using static Tasselli.Integrations.Tests.RememberedFactorHttpTests;

namespace Tasselli.Integrations.Tests;

// RFC 0002: what AddTasselliAccess registers and validates for the
// relaxations, the CORS preflight of the identity routes and the text of the
// request bodies that must never print their content.
public sealed class AccessWiringHttpTests
{
    [Fact]
    public void AddTasselliAccessRegistersTheServicesOfTheRelaxationsByItself()
    {
        ServiceCollection services = new();

        services.AddTasselliAccess();

        Assert.Contains(services, descriptor =>
            descriptor.ServiceType == typeof(RememberedFactorAccess)
        );
        Assert.Contains(services, descriptor =>
            descriptor.ServiceType == typeof(RelaxedAssurance)
        );
    }

    [Theory]
    [InlineData(true, true)]
    [InlineData(true, false)]
    [InlineData(false, false)]
    public async Task TheSnapshotKnowsWhetherARememberedFactorWorksOnAnyNetwork(
        bool remembered,
        bool anyNetwork
    )
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartAsync(
            peer,
            remembered: remembered,
            access: options =>
            {
                if (options.RememberedFactor is { } option && anyNetwork)
                {
                    option.AnyNetwork = true;
                    option.AcknowledgeAnyNetworkLogin = true;
                }
            }
        );

        Assert.Equal(
            anyNetwork,
            host.App.Services.GetRequiredService<AccessPolicySnapshot>().RelaxationAnyNetwork
        );
    }

    [Fact]
    public async Task TheOptionsOfAWorkingHostValidateAsSucceeded()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartAsync(peer);
        IValidateOptions<TasselliAccessOptions> validator = host
            .App.Services.GetServices<IValidateOptions<TasselliAccessOptions>>()
            .Single();
        TasselliAccessOptions options = host
            .App.Services.GetRequiredService<IOptions<TasselliAccessOptions>>()
            .Value;

        ValidateOptionsResult valid = validator.Validate(null, options);
        options.RememberedFactor!.MaximumPerSubject = 0;
        ValidateOptionsResult invalid = validator.Validate(null, options);

        Assert.True(valid.Succeeded);
        Assert.False(valid.Failed);
        Assert.True(invalid.Failed);
        Assert.NotEmpty(invalid.Failures!);
    }

    [Fact]
    public async Task TheCorsPreflightAllowsTheContentTypeHeader()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartAsync(peer);

        using var request = new HttpRequestMessage(
            HttpMethod.Options,
            LoginHost.Origin + Identity + "/state"
        );
        request.Headers.Add("Origin", LoginHost.Origin);
        request.Headers.Add("Access-Control-Request-Method", "GET");
        request.Headers.Add("Access-Control-Request-Headers", "content-type");
        using HttpResponseMessage response = await host.Client.SendAsync(
            request
        );

        string headers = string.Join(
            ',',
            response.Headers.GetValues("Access-Control-Allow-Headers")
        );
        Assert.Contains(
            "content-type",
            headers,
            StringComparison.OrdinalIgnoreCase
        );
    }

    [Theory]
    [InlineData("PasswordLoginInput", "[password login input]")]
    [InlineData("SecondFactorInput", "[second factor input]")]
    [InlineData("EmailLinkCompleteInput", "[email link input]")]
    [InlineData("ActionVerifyInput", "[action verification input]")]
    public void ARequestBodyThatCarriesASecretPrintsOnlyItsKind(
        string name,
        string text
    )
    {
        Type input = typeof(IdentityEndpoints).GetNestedType(
            name,
            BindingFlags.NonPublic
        )!;

        object body = RuntimeHelpers.GetUninitializedObject(input);

        Assert.Equal(text, body.ToString());
    }
}
