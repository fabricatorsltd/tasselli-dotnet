using System.Security.Cryptography;

namespace Tasselli.Detection.EntityFrameworkCore;

// The subject tag of a signal row. Each signal draws a uniform slot in
// [0, Slots) and is tagged HMAC(purpose, subject key, bucket, slot), so the
// signals of one subject in one bucket spread over up to Slots tags and the
// row count of a tag no longer equals the subject's count in a dump. A
// reader looks a subject up under every slot tag of a bucket plus the
// slotless tag of 0.28 and earlier. The slotless read is not compatibility
// with 0.28 nodes (a mixed fleet is unsupported): rows stored before the
// upgrade carry that tag until retention purges them, and erasure and the
// sweep must still find them. Readers must cover every slot ever written:
// raising Slots needs a release whose readers cover the new value deployed
// before any node writes it.
internal static class SubjectTags
{
    public const string Purpose = "subject";

    public const int Slots = 8;

    // The slot tags and the legacy tag of one bucket.
    public const int PerBucket = Slots + 1;

    public static string Write(
        IDetectionCrypto crypto,
        string subjectKey,
        long bucket
    ) =>
        crypto.SlotTag(
            Purpose,
            subjectKey,
            bucket,
            RandomNumberGenerator.GetInt32(Slots)
        );

    public static void AddAll(
        ICollection<string> tags,
        IDetectionCrypto crypto,
        string subjectKey,
        long bucket
    )
    {
        for (int slot = 0; slot < Slots; slot++)
        {
            tags.Add(crypto.SlotTag(Purpose, subjectKey, bucket, slot));
        }
        tags.Add(crypto.Tag(Purpose, subjectKey, bucket));
    }
}
