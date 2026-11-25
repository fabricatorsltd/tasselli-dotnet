using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Tasselli.Application.Security;
using Xunit;

namespace Tasselli.Tests;

public sealed class RefreshSessionTests
{
    private static readonly DateTimeOffset Now = new(
        2026,
        9,
        3,
        12,
        0,
        0,
        TimeSpan.Zero
    );
    private static readonly Guid Family = Guid.Parse(
        "8f1b6d1e-0d6d-4a3a-9a1f-1c2d3e4f5a6b"
    );

    [Fact]
    public void Record_only_accepts_a_lowercase_sha256_digest_as_the_stored_token()
    {
        Assert.Throws<ArgumentException>(() => Create("not-a-digest"));
        Assert.Throws<ArgumentException>(() => Create(new string('A', 64)));
        Assert.Throws<ArgumentException>(() =>
            Create(Digest('a'), family: Guid.Empty)
        );
    }

    [Fact]
    public void Record_cannot_tell_a_structured_token_from_an_opaque_one()
    {
        const string Jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiI0MiJ9.c2lnbmF0dXJl";
        string digest = Convert.ToHexStringLower(
            SHA256.HashData(Encoding.UTF8.GetBytes(Jwt))
        );

        // Pins the real boundary rather than a wish: the guard constrains the
        // stored digest, and the digest of a JWT is a valid digest. Opacity is
        // IRefreshTokenGenerator's guarantee, and this test exists so nobody
        // re-adds the claim that the constructor enforces it.
        RefreshSessionRecord stored = Create(digest);

        Assert.Equal(digest, stored.TokenHash);
    }

    [Fact]
    public void Rotation_consumes_the_row_once_and_reports_the_replay()
    {
        RefreshSessionRecord session = Create(Digest('a'));

        Assert.True(session.IsRedeemable(Now));
        Assert.True(session.TryMarkUsed(Now));
        Assert.False(session.TryMarkUsed(Now.AddMinutes(1)));
        Assert.Equal(Now, session.UsedUtc);
        Assert.False(session.IsRedeemable(Now.AddMinutes(1)));
    }

    [Fact]
    public void Expired_and_revoked_rows_are_rejected_without_being_marked_used()
    {
        RefreshSessionRecord expired = Create(Digest('b'));
        Assert.False(expired.IsRedeemable(Now.AddDays(15)));
        Assert.False(expired.TryMarkUsed(Now.AddDays(15)));
        Assert.Null(expired.UsedUtc);

        RefreshSessionRecord revoked = Create(Digest('c'));
        revoked.Revoke(Now);
        Assert.False(revoked.IsRedeemable(Now));
        Assert.False(revoked.TryMarkUsed(Now));
        Assert.Null(revoked.UsedUtc);
    }

    [Fact]
    public void Stored_token_hash_stays_out_of_serialized_output()
    {
        RefreshSessionRecord session = Create(Digest('d'));

        string json = JsonSerializer.Serialize(session);

        Assert.DoesNotContain(
            session.TokenHash,
            json,
            StringComparison.Ordinal
        );
        Assert.Contains(session.Id, json, StringComparison.Ordinal);
    }

    [Fact]
    public void Revocation_raises_a_stamp_that_predates_the_row_to_its_creation_instant()
    {
        // One revocation stamp fans across rows created at different instants,
        // so a row newer than the stamp must still end up revoked. Throwing
        // here would let a clock artifact fail a logout open.
        RefreshSessionRecord later = Create(
            Digest('e'),
            createdUtc: Now.AddDays(3)
        );

        later.Revoke(Now.AddDays(1));

        Assert.Equal(Now.AddDays(3), later.RevokedUtc);
    }

    [Fact]
    public void A_clock_trailing_the_row_makes_it_unredeemable_without_throwing()
    {
        RefreshSessionRecord session = Create(Digest('a'));

        // Replica skew must give the same answer as a set-based adapter, and a
        // millisecond of it must not become a server error on one replica and a
        // rotation on another.
        Assert.False(session.IsRedeemable(Now.AddMilliseconds(-1)));
        Assert.False(session.TryMarkUsed(Now.AddMilliseconds(-1)));
        Assert.Null(session.UsedUtc);
        Assert.True(session.TryMarkUsed(Now));
    }

    private static string Digest(char fill) => new(fill, 64);

    private static RefreshSessionRecord Create(
        string tokenHash,
        Guid? family = null,
        DateTimeOffset? createdUtc = null
    ) =>
        new(
            "s1",
            new Guid("00000000-0000-4000-8000-000000000042"),
            tokenHash,
            family ?? Family,
            createdUtc ?? Now,
            (createdUtc ?? Now).AddDays(14)
        );
}
