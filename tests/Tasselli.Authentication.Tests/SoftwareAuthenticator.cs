using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.WebUtilities;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Integrations.Tests;

public sealed partial class PasskeyTests
{
    // Test-only software authenticator. Production verification uses the native
    // ASP.NET handler; this fixture does not claim physical-device interoperability.
    internal sealed class SoftwareAuthenticator(
        string origin = "https://login.example.test"
    ) : IDisposable
    {
        private readonly ECDsa _key = ECDsa.Create(
            ECCurve.NamedCurves.nistP256
        );
        private readonly byte[] _credential = RandomNumberGenerator.GetBytes(
            32
        );
        private string _userHandle = "";
        private byte _assertions;
        private bool _counter = true;
        private static readonly string[] valueArray = ["internal"];

        public string Register(string optionsJson, string? failure = null)
        {
            using var options = JsonDocument.Parse(optionsJson);
            JsonElement value = options.RootElement;
            _userHandle = value
                .GetProperty("user")
                .GetProperty("id")
                .GetString()!;
            string challenge = value.GetProperty("challenge").GetString()!;
            byte[] clientData = ClientData(
                "webauthn.create",
                challenge,
                failure,
                origin
            );
            ECParameters point = _key.ExportParameters(false);
            byte[] publicKey = Map(
                ([1], [2]),
                ([3], [0x26]),
                ([0x20], [1]),
                ([0x21], Bytes(point.Q.X!)),
                ([0x22], Bytes(point.Q.Y!))
            );
            byte[] length = new byte[2];
            BinaryPrimitives.WriteUInt16BigEndian(
                length,
                (ushort)_credential.Length
            );
            byte[] authenticatorData =
            [
                .. AuthenticatorData(failure, true),
                .. new byte[16],
                .. length,
                .. _credential,
                .. publicKey,
            ];
            byte[] attestation = Map(
                (Text("fmt"), Text("none")),
                (Text("attStmt"), Map()),
                (Text("authData"), Bytes(authenticatorData))
            );
            return JsonSerializer.Serialize(
                new
                {
                    id = WebEncoders.Base64UrlEncode(_credential),
                    type = "public-key",
                    clientExtensionResults = new { },
                    response = new
                    {
                        clientDataJSON = WebEncoders.Base64UrlEncode(
                            clientData
                        ),
                        attestationObject = WebEncoders.Base64UrlEncode(
                            attestation
                        ),
                        transports = valueArray,
                    },
                }
            );
        }

        // The same key and credential with a counter of its own; without a
        // counter it reports 0 on every assertion, as some devices do.
        public SoftwareAuthenticator Clone(
            bool counter,
            string? newOrigin = null
        )
        {
            var clone = new SoftwareAuthenticator(newOrigin ?? origin)
            {
                _userHandle = _userHandle,
                _counter = counter,
            };
            clone._key.ImportParameters(_key.ExportParameters(true));
            _credential.CopyTo(clone._credential, 0);
            return clone;
        }

        public string Assert(string optionsJson, string? failure = null)
        {
            using var options = JsonDocument.Parse(optionsJson);
            string challenge = options
                .RootElement.GetProperty("challenge")
                .GetString()!;
            byte[] clientData = ClientData(
                "webauthn.get",
                challenge,
                failure,
                origin
            );
            // Each assertion counts up, so one device can sign in again.
            byte[] authenticatorData = AuthenticatorData(
                failure,
                false,
                _counter ? ++_assertions : (byte)0
            );
            byte[] signed =
            [
                .. authenticatorData,
                .. SHA256.HashData(clientData),
            ];
            byte[] signature = _key.SignData(
                signed,
                HashAlgorithmName.SHA256,
                DSASignatureFormat.Rfc3279DerSequence
            );
            if (failure == "signature")
            {
                signature[^1] ^= 1;
            }
            return JsonSerializer.Serialize(
                new
                {
                    id = WebEncoders.Base64UrlEncode(_credential),
                    type = "public-key",
                    clientExtensionResults = new { },
                    response = new
                    {
                        clientDataJSON = WebEncoders.Base64UrlEncode(
                            clientData
                        ),
                        authenticatorData = WebEncoders.Base64UrlEncode(
                            authenticatorData
                        ),
                        signature = WebEncoders.Base64UrlEncode(signature),
                        userHandle = _userHandle,
                    },
                }
            );
        }

        public void Dispose() => _key.Dispose();

        private static byte[] ClientData(
            string type,
            string challenge,
            string? failure,
            string origin
        )
        {
            Dictionary<string, object> data = new()
            {
                ["type"] = type,
                ["challenge"] =
                    failure == "challenge"
                        ? WebEncoders.Base64UrlEncode(new byte[32])
                        : challenge,
                ["origin"] =
                    failure == "origin" ? "https://other.example.test" : origin,
            };
            // Android signs for an app with the package name and without
            // crossOrigin; a browser sends crossOrigin.
            if (origin.StartsWith("android:", StringComparison.Ordinal))
            {
                data["androidPackageName"] = "com.example.android";
            }
            else
            {
                data["crossOrigin"] = false;
            }
            if (failure == "crossOrigin")
            {
                data["crossOrigin"] = true;
            }
            return JsonSerializer.SerializeToUtf8Bytes(data);
        }

        private static byte[] AuthenticatorData(
            string? failure,
            bool registration,
            byte count = 1
        )
        {
            byte[] rp = SHA256.HashData(
                Encoding.ASCII.GetBytes(
                    failure == "rp" ? "other.test" : "example.test"
                )
            );
            byte flags = (byte)(
                1
                | (failure == "verification" ? 0 : 4)
                | (registration ? 64 : 0)
            );
            return [.. rp, flags, 0, 0, 0, registration ? (byte)0 : count];
        }

        private static byte[] Bytes(byte[] value) =>
            value.Length < 24
                ? [(byte)(0x40 | value.Length), .. value]
                : [0x58, checked((byte)value.Length), .. value];

        private static byte[] Text(string value) =>
            [(byte)(0x60 | value.Length), .. Encoding.ASCII.GetBytes(value)];

        private static byte[] Map(params (byte[] Key, byte[] Value)[] values) =>
            [
                (byte)(0xa0 | values.Length),
                .. values.SelectMany(pair => pair.Key.Concat(pair.Value)),
            ];
    }

    internal sealed class FixedEntitySource(AccountDisplayNames? names)
        : IAccountDisplayNameSource
    {
        public ValueTask<AccountDisplayNames?> DescribeAsync(
            AuthenticationAccount account,
            CancellationToken cancellationToken
        ) => ValueTask.FromResult(names);
    }

    internal sealed class FailingEntitySource : IAccountDisplayNameSource
    {
        public ValueTask<AccountDisplayNames?> DescribeAsync(
            AuthenticationAccount account,
            CancellationToken cancellationToken
        ) => throw new InvalidOperationException("directory unavailable");
    }
}
