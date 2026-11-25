namespace Fabricators.Application.Security;

/// <summary>
/// Outcome of checking a password against a stored hash. The rehash case exists
/// so KDF parameters can be raised on a running system: the caller re-hashes the
/// password it is already holding and stores the stronger digest, with no reset
/// mail and no change to this contract.
/// </summary>
public enum PasswordVerification
{
    /// <summary>Zero by design, so an unset value denies rather than admits.</summary>
    Failed = 0,

    Success = 1,

    /// <summary>Correct password, stored under weaker parameters than the hasher now produces.</summary>
    SuccessRehashNeeded = 2,
}
