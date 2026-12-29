global using MailboxGrantDatabases = Tasselli.Infrastructure.Consents.ConsentDatabases<
    Tasselli.Infrastructure.Mailing.MailboxGrantRecord,
    Tasselli.Infrastructure.Mailing.MailboxRevocationRecord
>;
global using MailboxGrantKey = Tasselli.Infrastructure.Consents.ConsentKeys;
global using MailboxGrantPass = Tasselli.Infrastructure.Consents.ConsentPass<
    Tasselli.Infrastructure.Mailing.MailboxGrantRecord,
    Tasselli.Infrastructure.Mailing.MailboxRevocationRecord
>;
global using MailboxRevocations = Tasselli.Infrastructure.Consents.ConsentRevocations;
