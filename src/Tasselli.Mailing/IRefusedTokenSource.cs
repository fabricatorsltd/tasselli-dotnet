using Tasselli.Application.Mailing;

namespace Tasselli.Mailing;

/// <summary>
/// Implemented by an IMailAccessTokenSource that caches: the Graph and Gmail
/// transports give back a token the provider refused with 401.
/// </summary>
public interface IRefusedTokenSource
{
    /// <summary>
    /// Drops the token if it is still the cached one, and ignores a token this
    /// source did not issue. It must not throw: the error would take the place
    /// of the refusal.
    /// </summary>
    void Invalidate(MailAccessToken token);
}
