namespace Tasselli.Application.Notifications;

// The only path for Tasselli's own types (tasselli.) in the account scope
// (tasselli:account). IInboxPublisher refuses both prefixes, so no product
// caller can publish a notice that looks like Tasselli's.
internal interface ITasselliInboxPublisher
{
    Task<InboxPublishResult> PublishTasselliAndSaveAsync(
        InboxPublication publication,
        CancellationToken cancellationToken
    );
}
