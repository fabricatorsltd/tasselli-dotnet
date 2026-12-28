using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Tasselli.Authentication.OpenIdConnect;

// The body of a provider's form POST. The length the request declares is not
// enough: a chunked one declares none.
internal static class CallbackBody
{
    internal const int Maximum = 32_768;

    internal static void Limit(HttpContext http, int longestValue)
    {
        http.Request.EnableBuffering(Maximum, Maximum);
        http.Features.Set<IFormFeature>(
            new FormFeature(
                http.Request,
                new FormOptions
                {
                    BufferBody = true,
                    BufferBodyLengthLimit = Maximum,
                    ValueCountLimit = 16,
                    ValueLengthLimit = longestValue,
                    KeyLengthLimit = 64,
                    MultipartBodyLengthLimit = Maximum,
                }
            )
        );
    }
}

// The handler of ASP.NET reads the form before its first event, whatever the
// profile of the provider expects.
internal sealed class OidcCallbackHandler(
    IOptionsMonitor<OpenIdConnectOptions> options,
    ILoggerFactory logger,
    HtmlEncoder htmlEncoder,
    UrlEncoder encoder
)
    : OpenIdConnectHandler(
        options,
#pragma warning disable CA2000 // It owns nothing to dispose.
        new HandlerLoggers(logger),
#pragma warning restore CA2000
        htmlEncoder,
        encoder
    )
{
    protected override Task<HandleRequestResult> HandleRemoteAuthenticateAsync()
    {
        // A form that middleware of the host read before is in memory already.
        if (
            HttpMethods.IsPost(Request.Method)
            && Context.Features.Get<IFormFeature>()?.Form is null
        )
        {
            if (Request.ContentLength > CallbackBody.Maximum)
            {
                return Task.FromResult(
                    HandleRequestResult.Fail(
                        new InvalidOperationException(
                            "Authentication.ExternalRejected"
                        )
                    )
                );
            }
            CallbackBody.Limit(Context, CallbackBody.Maximum);
        }
        return base.HandleRemoteAuthenticateAsync();
    }

    // A handler logs under the name of its own type. The base one writes texts
    // of the caller and of the provider, and hosts silence it by its name.
    private sealed class HandlerLoggers(ILoggerFactory inner) : ILoggerFactory
    {
        public ILogger CreateLogger(string categoryName) =>
            inner.CreateLogger(typeof(OpenIdConnectHandler).FullName!);

        public void AddProvider(ILoggerProvider provider) =>
            inner.AddProvider(provider);

        // The factory of the host is not this handler's to dispose.
        public void Dispose() { }
    }
}
