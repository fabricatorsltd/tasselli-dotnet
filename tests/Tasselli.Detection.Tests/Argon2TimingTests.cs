using System.Diagnostics;
using System.Security.Cryptography;
using Isopoh.Cryptography.Argon2;
using Tasselli.Application.Security;
using Tasselli.Infrastructure.Security;
using Xunit.Abstractions;

namespace Tasselli.Integrations.Tests;

// A wrong password against a new hash, a hash of the previous hasher and the
// second route of libsodium costs what the default dummy costs (RFC 0016).
[Collection(DetectionTimingCollection.Name)]
[Trait("Category", "Timing")]
public sealed class Argon2TimingTests(ITestOutputHelper output)
{
    private const int WarmUp = 10;

    // Three percent of one check, well under the spread of a check.
    private const double Tolerance = 0.03;

    [TimingFact]
    public void StoredHashesAndBothRoutesTakeTheTimeOfTheDummy()
    {
        double[] medians = Measure(500);

        Assert.All(medians[1..], median =>
            Assert.InRange(
                median,
                medians[0] * (1 - Tolerance),
                medians[0] * (1 + Tolerance)
            )
        );
    }

    [Fact]
    public void EveryTimedHashAnswersAlike() => Measure(2);

    // One check of each arm per round, so a busy machine slows them alike.
    private double[] Measure(int rounds)
    {
        Argon2idPasswordHasher hasher = new();
        string[] arms =
        [
            hasher.Hash("dummy"),
            hasher.Hash("stored"),
            FromIsopoh(16),
            // 17 bytes of salt take the second route.
            FromIsopoh(17),
        ];
        double[][] times = [.. arms.Select(_ => new double[rounds])];
        for (int round = -WarmUp; round < rounds; round++)
        {
            for (int step = 0; step < arms.Length; step++)
            {
                int arm = (round + WarmUp + step) % arms.Length;
                long start = Stopwatch.GetTimestamp();
                PasswordVerification result = hasher.Verify("wrong", arms[arm]);
                TimeSpan elapsed = Stopwatch.GetElapsedTime(start);
                Assert.Equal(PasswordVerification.Failed, result);
                if (round >= 0)
                {
                    times[arm][round] = elapsed.TotalMicroseconds;
                }
            }
        }
        double[] medians =
        [
            .. times.Select(arm => arm.Order().ElementAt(rounds / 2)),
        ];
        output.WriteLine(
            $"medians in us: dummy {medians[0]:F0}, stored {medians[1]:F0}, previous hasher {medians[2]:F0}, second route {medians[3]:F0}"
        );
        return medians;
    }

    private static string FromIsopoh(int saltLength) =>
        Argon2.Hash(
            new Argon2Config
            {
                Type = Argon2Type.HybridAddressing,
                Version = Argon2Version.Nineteen,
                Password = "stored"u8.ToArray(),
                Salt = RandomNumberGenerator.GetBytes(saltLength),
                MemoryCost = 19456,
                TimeCost = 2,
                Lanes = 1,
                Threads = 1,
                HashLength = 32,
            }
        );
}
