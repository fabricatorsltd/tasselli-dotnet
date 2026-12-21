using System.Runtime.InteropServices;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security;
using Tasselli.Authentication;
using Tasselli.Infrastructure.Security;

// Each command is the first thing its process does with libsodium. A line per
// step: the result, or the type and message of the exception.
const string Password = "password";
const string Direct =
    "$argon2id$v=19$m=65536,t=2,p=1$MDEyMzQ1Njc4OWFiY2RlZg$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const string Imported =
    "$argon2id$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc";

var hasher = new Argon2idPasswordHasher();
switch (args)
{
    case ["hash"]:
        Step(() => hasher.Verify(Password, hasher.Hash(Password)).ToString());
        break;
    case ["imported"]:
        Step(() => hasher.Verify("wrong", Imported).ToString());
        Step(() => hasher.Verify(Password, Imported).ToString());
        break;
    case ["password-host"]:
        Step(() =>
        {
            using ServiceProvider provider = new ServiceCollection()
                .AddSingleton<IPasswordHasher, Argon2idPasswordHasher>()
                .AddTasselliPasswords()
                .BuildServiceProvider();
            provider.GetRequiredService<IStartupValidator>().Validate();
            return "started";
        });
        break;
    case ["unused"]:
        Step(() =>
            hasher.IsSupportedHash(Imported)
            && hasher.Verify(Password, "not a hash")
                == PasswordVerification.Failed
                ? "not loaded"
                : "wrong"
        );
        break;
    case ["parallel"]:
        Step(() =>
        {
            using var together = new Barrier(8);
            string[] results = new string[together.ParticipantCount];
            Thread[] threads =
            [
                .. Enumerable
                    .Range(0, results.Length)
                    .Select(index => new Thread(() =>
                    {
                        together.SignalAndWait();
                        results[index] = hasher
                            .Verify("wrong", Imported)
                            .ToString();
                    })),
            ];
            Array.ForEach(threads, thread => thread.Start());
            Array.ForEach(threads, thread => thread.Join());
            return string.Join(' ', results.Distinct());
        });
        break;
    case ["gate"]:
        Step(() =>
            new PasswordCredentialOptions().MaximumConcurrentVerifications.ToString(
                System.Globalization.CultureInfo.InvariantCulture
            )
        );
        break;
    case ["faults", string shim]:
        Faults(shim);
        break;
    default:
        Console.Error.WriteLine("Unknown command.");
        return 2;
}
return 0;

// The shim is preloaded; its functions choose which allocation of libsodium
// fails.
unsafe void Faults(string shim)
{
    nint library = NativeLibrary.Load(shim);
    var matrix = (delegate* unmanaged<int, void>)
        NativeLibrary.GetExport(library, "tasselli_fail_matrix");
    var small = (delegate* unmanaged<int, void>)
        NativeLibrary.GetExport(library, "tasselli_fail_allocation");
    var failed = (delegate* unmanaged<int>)
        NativeLibrary.GetExport(library, "tasselli_failed");

    // The first use of the process, then the same call with memory back.
    matrix(1);
    Step(() => hasher.Hash(Password)[..9]);
    matrix(0);
    Step(() => hasher.Hash(Password)[..9]);

    matrix(1);
    Step(() => hasher.Hash(Password)[..9]);
    Step(() => hasher.Verify("wrong", Direct).ToString());
    Step(() => hasher.Verify("wrong", Imported).ToString());
    matrix(0);

    // Every small allocation of the second route, until none is left to fail.
    int count = 0;
    while (true)
    {
        small(count + 1);
        string result = Run(() => hasher.Verify("wrong", Imported).ToString());
        int hits = failed();
        small(0);
        if (hits == 0)
        {
            Console.WriteLine(result);
            break;
        }
        count++;
        Console.WriteLine("allocation " + result);
    }
}

static void Step(Func<string> action) => Console.WriteLine(Run(action));

static string Run(Func<string> action)
{
    try
    {
        return action();
    }
#pragma warning disable CA1031 // The test asserts on the type and the message.
    catch (Exception exception)
#pragma warning restore CA1031
    {
        return exception.GetType().Name + ": " + exception.Message;
    }
}
