using Fabricators.Kernel.Security.Authorization;

namespace Fabricators.Integrations.Tests;

public sealed class PermissionAuthorizationTests
{
    [Theory]
    [InlineData("")]
    [InlineData("Foundation.diagnostics.read")]
    [InlineData("foundation.*")]
    [InlineData("foundation..read")]
    [InlineData(" foundation.read")]
    [InlineData("foundation.read\n")]
    public void InvalidPermissionIdentifiersAreRejected(string id) =>
        Assert.ThrowsAny<ArgumentException>(() =>
            new PermissionDefinition(id, "owner", "description")
        );

    [Fact]
    public void CatalogIsImmutableExactAndRejectsConflictingOwners()
    {
        PermissionDefinition original =
            FoundationPermissions.Definitions.Single();
        PermissionDefinition[] input = [original];
        var catalog = new PermissionCatalog(input);
        input[0] = new("other.read", "other", "Other operation");
        Assert.Same(
            original,
            catalog.Find(FoundationPermissions.DiagnosticsRead)
        );
        Assert.Null(catalog.Find("example.diagnostics.read"));
        Assert.Null(catalog.Find("FOUNDATION.DIAGNOSTICS.READ"));
        Assert.Null(catalog.Find("foundation.*"));
        Assert.Throws<ArgumentException>(() =>
            new PermissionCatalog([
                original,
                new(original.Id, "other", "Conflicting definition"),
            ])
        );
    }

    [Fact]
    public async Task MissingAuthorizerAndUnknownOperationsDenyWithoutCallingTheProduct()
    {
        var catalog = new PermissionCatalog(FoundationPermissions.Definitions);
        var actor = new PermissionActor(
            "cloud",
            "subject",
            PermissionActorKind.Human
        );
        Assert.False(
            await new PermissionChecker(catalog).IsGrantedAsync(
                actor,
                FoundationPermissions.DiagnosticsRead
            )
        );
        var authority = new Authority();
        var checker = new PermissionChecker(catalog, authority);
        Assert.False(await checker.IsGrantedAsync(actor, "unknown.read"));
        Assert.False(await checker.IsGrantedAsync(actor, "foundation.*"));
        Assert.Equal(0, authority.Calls);
    }

    [Theory]
    [InlineData("", "subject", PermissionActorKind.Human)]
    [InlineData("cloud", "", PermissionActorKind.Human)]
    [InlineData("cloud\n", "subject", PermissionActorKind.Human)]
    [InlineData("cloud", "subject", (PermissionActorKind)99)]
    [InlineData("cloud", "subject", PermissionActorKind.None)]
    public async Task InvalidActorsNeverReachTheProduct(
        string authority,
        string subject,
        PermissionActorKind kind
    )
    {
        var evaluator = new Authority();
        var checker = new PermissionChecker(
            new PermissionCatalog(FoundationPermissions.Definitions),
            evaluator
        );
        Assert.False(
            await checker.IsGrantedAsync(
                new(authority, subject, kind),
                FoundationPermissions.DiagnosticsRead
            )
        );
        Assert.Equal(0, evaluator.Calls);
    }

    [Fact]
    public async Task EveryCallCarriesExactAuthorityKindResourceAndCancellationWithoutCaching()
    {
        var evaluator = new Authority();
        var checker = new PermissionChecker(
            new PermissionCatalog(FoundationPermissions.Definitions),
            evaluator
        );
        var actor = new PermissionActor(
            "cloud",
            "worker-1",
            PermissionActorKind.Workload
        );
        var resource = new PermissionResource("mailbox", "support", "tenant-2");
        using var cancellation = new CancellationTokenSource();
        Assert.True(
            await checker.IsGrantedAsync(
                actor,
                FoundationPermissions.DiagnosticsRead,
                resource,
                cancellation.Token
            )
        );
        Assert.Same(actor, evaluator.Last!.Actor);
        Assert.Same(resource, evaluator.Last.Resource);
        Assert.Equal(cancellation.Token, evaluator.Token);
        evaluator.Allowed = false;
        Assert.False(
            await checker.IsGrantedAsync(
                actor,
                FoundationPermissions.DiagnosticsRead,
                resource
            )
        );
        Assert.Equal(2, evaluator.Calls);
        Assert.False(
            await checker.IsGrantedAsync(
                actor,
                FoundationPermissions.DiagnosticsRead,
                new("mailbox", "", "tenant")
            )
        );
        await cancellation.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            checker.IsGrantedAsync(
                actor,
                FoundationPermissions.DiagnosticsRead,
                cancellationToken: cancellation.Token
            )
        );
        Assert.Equal(2, evaluator.Calls);
    }

    [Fact]
    public async Task ProductFailureCannotTurnIntoAnAllowDecision()
    {
        var checker = new PermissionChecker(
            new PermissionCatalog(FoundationPermissions.Definitions),
            new FailingAuthority()
        );
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            checker.IsGrantedAsync(
                new("cloud", "subject", PermissionActorKind.Human),
                FoundationPermissions.DiagnosticsRead
            )
        );
    }

    [Fact]
    public void ContractsHaveNoAspNetEfOrDependencyInjectionReference()
    {
        Assert.DoesNotContain(
            typeof(PermissionDefinition).Assembly.GetReferencedAssemblies(),
            assembly =>
                assembly.Name!.StartsWith(
                    "Microsoft.AspNetCore",
                    StringComparison.Ordinal
                )
                || assembly.Name.StartsWith(
                    "Microsoft.EntityFrameworkCore",
                    StringComparison.Ordinal
                )
                || assembly.Name.StartsWith(
                    "Microsoft.Extensions.DependencyInjection",
                    StringComparison.Ordinal
                )
        );
    }

    private sealed class Authority : IPermissionAuthorizer
    {
        public bool Allowed { get; set; } = true;
        public int Calls { get; private set; }
        public PermissionRequest? Last { get; private set; }
        public CancellationToken Token { get; private set; }

        public Task<bool> IsGrantedAsync(
            PermissionRequest request,
            CancellationToken cancellationToken = default
        )
        {
            Calls++;
            Last = request;
            Token = cancellationToken;
            return Task.FromResult(Allowed);
        }
    }

    private sealed class FailingAuthority : IPermissionAuthorizer
    {
        public Task<bool> IsGrantedAsync(
            PermissionRequest request,
            CancellationToken cancellationToken = default
        ) =>
            throw new InvalidOperationException(
                "Authorization store unavailable."
            );
    }
}
