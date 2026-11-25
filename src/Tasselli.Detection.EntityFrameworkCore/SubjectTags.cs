using System.Security.Cryptography;

namespace Tasselli.Detection.EntityFrameworkCore;

// The subject tag of a signal row. Each signal draws a uniform slot in
// [0, Slots) and is tagged HMAC(purpose, subject key, bucket, slot), so the
// signals of one subject in one bucket spread over up to Slots tags and the
// row count of a tag no longer equals the subject's count in a dump. A
// reader looks a subject up under every slot tag of a bucket plus the
// slotless tag of 0.28 and earlier, which rows written before the upgrade
// and by 0.28 nodes of a mixed fleet carry until their retention ends.
// Readers must cover every slot any node has written: raising Slots later
// means reading the largest value ever used.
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
