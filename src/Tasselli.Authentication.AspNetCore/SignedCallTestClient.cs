namespace Tasselli.Authentication.AspNetCore;

/// <summary>
/// Calls a receiver from a product's tests, signed as AddTasselliSignedCallClient
/// signs. No option or registration selects it.
/// </summary>
public static class SignedCallTestClient
{
    /// <summary>
    /// A client that signs each request of SignFor and sends it with the
    /// transport that the test gives, which decides about TLS, so
    /// TrustedRootsFile is not read. Turn redirects off there: a transport that
    /// follows them sends the signed headers on. Throws ArgumentException for
    /// options that would stop the start of a host, and
    /// InvalidOperationException for a key file with a fault. The key is read
    /// once. The caller owns the client, which disposes the transport.
    /// </summary>
    /// <param name="signer">The caller that the receiver knows, with a key file of the test.</param>
    /// <param name="options">The receiver and its https address.</param>
    /// <param name="transport">The handler that sends, such as a SocketsHttpHandler that trusts the certificate of the test.</param>
    /// <param name="clock">The clock of the signature.</param>
    /// <returns>The client.</returns>
    [System.Diagnostics.CodeAnalysis.SuppressMessage(
        "Reliability",
        "CA2000:Dispose objects before losing scope",
        Justification = "HttpClient owns and disposes the handler."
    )]
    public static HttpClient Create(
        SignedCallSignerOptions signer,
        SignedCallClientOptions options,
        HttpMessageHandler transport,
        TimeProvider clock
    )
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(transport);
        ArgumentNullException.ThrowIfNull(clock);
        SignedCallSigner loaded = Load(signer, clock);
        if (!options.IsValid())
        {
            throw new ArgumentException(
                SignedCallClientOptions.Rule,
                nameof(options)
            );
        }
        return new HttpClient(
            new SignedCallClientHandler(loaded, options, transport)
        )
        {
            BaseAddress = options.BaseAddress,
        };
    }

    /// <summary>The public half of the key in KeyFile, as PEM text for the PublicKeysFile of the receiver.</summary>
    /// <param name="signer">The caller, with a key file of the test.</param>
    /// <returns>One PUBLIC KEY block.</returns>
    public static string PublicKey(SignedCallSignerOptions signer) =>
        Load(signer, TimeProvider.System).File.Key.PublicKeyPem();

    private static SignedCallSigner Load(
        SignedCallSignerOptions signer,
        TimeProvider clock
    )
    {
        ArgumentNullException.ThrowIfNull(signer);
        if (!signer.IsValid())
        {
            throw new ArgumentException(
                SignedCallSignerOptions.Rule,
                nameof(signer)
            );
        }
        var loaded = new SignedCallSigner(signer, clock);
        loaded.File.Load();
        return loaded;
    }
}
