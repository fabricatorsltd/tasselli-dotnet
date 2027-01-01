using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Tasselli.Application.Notifications;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Infrastructure.Notifications;
using Xunit;

namespace Tasselli.Tests;

public sealed class NotificationContractTests
{
    private static readonly Action<NotificationTypeBuilder> Typical = type =>
        Catalogued(type);

    [Fact]
    public void Subjects_share_one_check_and_key()
    {
        var subject = new AuthenticationSubject("tests", Guid.NewGuid());
        Assert.True(NotificationKeys.IsSubject(subject));
        foreach (
            AuthenticationSubject? invalid in new AuthenticationSubject?[]
            {
                null,
                new("tests", Guid.Empty),
                new(" ", Guid.NewGuid()),
                new(new string('a', 129), Guid.NewGuid()),
                new("te\nsts", Guid.NewGuid()),
            }
        )
        {
            Assert.False(NotificationKeys.IsSubject(invalid));
            if (invalid is not null)
            {
                Assert.Throws<ArgumentException>(() =>
                    InboxRealtimeGroups.SubjectKey(invalid)
                );
            }
        }
    }

    [Theory]
    [InlineData("a.b")]
    [InlineData("helpdesk.ticket.assigned")]
    [InlineData("app-1.ticket_2.x")]
    [InlineData("0.0")]
    [InlineData("tasselli-x.foo")]
    public void Type_keys_follow_the_grammar(string value) =>
        Assert.True(NotificationKeys.IsType(value));

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("digest")]
    [InlineData("helpdesk")]
    [InlineData("a.")]
    [InlineData(".a")]
    [InlineData("a..b")]
    [InlineData("Helpdesk.ticket")]
    [InlineData("helpdesk._ticket")]
    [InlineData("helpdesk.-ticket")]
    [InlineData("helpdesk.ticket ")]
    [InlineData("helpdesk.ticket\n")]
    [InlineData("helpdesk/ticket.x")]
    [InlineData("helpdesk:ticket.x")]
    [InlineData("helpdesk.t\u00e9")]
    public void Type_keys_outside_the_grammar_are_refused(string? value) =>
        Assert.False(NotificationKeys.IsType(value));

    [Fact]
    public void Type_keys_are_3_to_160_characters()
    {
        Assert.False(NotificationKeys.IsType("ab"));
        Assert.True(NotificationKeys.IsType("a." + new string('b', 158)));
        Assert.False(NotificationKeys.IsType("a." + new string('b', 159)));
    }

    [Theory]
    [InlineData("tasselli")]
    [InlineData("Tasselli")]
    [InlineData("TASSELLI")]
    public void The_tasselli_publisher_app_cannot_be_granted(string app) =>
        Assert.Throws<ArgumentException>(() =>
            new NotificationTypeRegistryBuilder().Grant(app, "helpdesk.")
        );

    [Fact]
    public void Tasselli_type_and_scope_prefixes_are_reserved()
    {
        Assert.True(NotificationKeys.IsReservedType("tasselli.security.x"));
        Assert.False(NotificationKeys.IsReservedType("tasselli-x.foo"));
        Assert.False(NotificationKeys.IsReservedType("app.tasselli.x"));

        Assert.True(NotificationKeys.IsScope(NotificationKeys.AccountScope));
        Assert.True(NotificationKeys.IsReservedScope("tasselli:account"));
        Assert.True(NotificationKeys.IsReservedScope("tasselli:other"));
        Assert.True(NotificationKeys.IsReservedScope("TASSELLI:account"));
        Assert.False(NotificationKeys.IsReservedScope("tasselli.account"));
        Assert.False(NotificationKeys.IsReservedScope("company:tasselli:1"));
    }

    [Theory]
    [InlineData("company:42", true)]
    [InlineData("A-z_0.9:/x", true)]
    [InlineData("", false)]
    [InlineData("company 42", false)]
    [InlineData("company?42", false)]
    [InlineData("caf\u00e9", false)]
    public void Scopes_follow_the_grammar(string value, bool valid)
    {
        Assert.Equal(valid, NotificationKeys.IsScope(value));
        Assert.True(NotificationKeys.IsScope(new string('s', 200)));
        Assert.False(NotificationKeys.IsScope(new string('s', 201)));
    }

    [Theory]
    [InlineData("helpdesk.", true)]
    [InlineData("helpdesk.tickets.", true)]
    [InlineData("helpdesk", false)]
    [InlineData("help", false)]
    [InlineData(".", false)]
    [InlineData("helpdesk..", false)]
    [InlineData("helpdesk.ticket.assigned", false)]
    [InlineData("Helpdesk.", false)]
    public void Grant_prefixes_end_with_a_dot(string value, bool valid) =>
        Assert.Equal(valid, NotificationKeys.IsGrantPrefix(value));

    [Fact]
    public void A_grant_covers_only_the_types_under_its_prefix()
    {
        NotificationTypeRegistry registry =
            new NotificationTypeRegistryBuilder()
                .Add("helpdesk.ticket.assigned", Typical)
                .Add("helpdesks.ticket.assigned", Typical)
                .Grant("helpdesk", "helpdesk.")
                .Grant("other", "helpdesks.")
                .Build();

        Assert.True(registry.IsGranted("helpdesk", "helpdesk.ticket.assigned"));
        Assert.False(
            registry.IsGranted("helpdesk", "helpdesks.ticket.assigned")
        );
        Assert.False(registry.IsGranted("other", "helpdesk.ticket.assigned"));
        Assert.False(registry.IsGranted("helpdesk", "helpdesk.unknown.type"));
        Assert.True(registry.IsGranted("other", "helpdesks.ticket.assigned"));
    }

    [Fact]
    public void Product_registrations_cannot_use_the_tasselli_prefix()
    {
        var builder = new NotificationTypeRegistryBuilder();

        Assert.Throws<ArgumentException>(() =>
            builder.Add("tasselli.security.signed-in", Typical)
        );
        Assert.Throws<ArgumentException>(() =>
            builder.Grant("helpdesk", "tasselli.")
        );
        Assert.Throws<ArgumentException>(() =>
            builder.Grant("helpdesk", "tasselli.security.")
        );
    }

    [Fact]
    public void Tasselli_registers_its_own_types_through_the_internal_path()
    {
        NotificationTypeRegistry registry =
            new NotificationTypeRegistryBuilder()
                .AddTasselli("tasselli.security.signed-in", type =>
                    type.Catalog(
                            "tasselli",
                            "signed-in.title",
                            "signed-in.text"
                        )
                        .Mandatory()
                )
                .GrantTasselli("tasselli")
                .Build();

        Assert.True(
            registry.IsGranted("tasselli", "tasselli.security.signed-in")
        );
        Assert.True(registry.Find("tasselli.security.signed-in")!.Mandatory);
        Assert.Throws<ArgumentException>(() =>
            new NotificationTypeRegistryBuilder().AddTasselli(
                "helpdesk.ticket.assigned",
                Typical
            )
        );
    }

    [Fact]
    public void Registration_refuses_invalid_input_at_the_call()
    {
        var builder = new NotificationTypeRegistryBuilder();

        Assert.Throws<ArgumentException>(() => builder.Add("digest", Typical));
        Assert.Throws<ArgumentException>(() =>
            builder.Add("helpdesk.ticket", type => { })
        );
        Assert.Throws<ArgumentException>(() =>
            builder.Add("helpdesk.ticket", type =>
                type.Catalog("helpdesk", "", "text")
            )
        );
        Assert.Throws<ArgumentException>(() =>
            builder.Add("helpdesk.ticket", type =>
                Catalogued(type).Category("Tickets")
            )
        );
        Assert.Throws<ArgumentException>(() =>
            builder.Grant("Helpdesk App", "helpdesk.")
        );
        Assert.Throws<ArgumentException>(() =>
            builder.Grant("helpdesk", "help")
        );

        builder.Add("helpdesk.ticket", Typical);
        ArgumentException twice = Assert.Throws<ArgumentException>(() =>
            builder.Add("helpdesk.ticket", Typical)
        );
        Assert.Contains("twice", twice.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Defaults_must_fit_their_channel_and_the_allowed_channels()
    {
        Assert.Throws<ArgumentException>(() =>
            Catalogued(Type()).Defaults(InboxSetting.Daily, InboxSetting.Off)
        );
        Assert.Throws<ArgumentException>(() =>
            Catalogued(Type()).Defaults(InboxSetting.On, InboxSetting.On)
        );
        Assert.Throws<ArgumentException>(() =>
            Build(type =>
                Catalogued(type)
                    .Allow(InboxChannel.InApp)
                    .Defaults(InboxSetting.On, InboxSetting.Daily)
            )
        );
        Assert.Throws<ArgumentException>(() =>
            Build(type =>
                Catalogued(type)
                    .Mandatory()
                    .Allow(InboxChannel.InApp, InboxChannel.Mail)
                    .Defaults(InboxSetting.On, InboxSetting.Daily)
            )
        );
        Assert.Throws<ArgumentException>(() =>
            Build(type =>
                Catalogued(type)
                    .Mandatory()
                    .Defaults(InboxSetting.Off, InboxSetting.Off)
            )
        );
        Assert.Throws<ArgumentException>(() => Catalogued(Type()).Allow());
    }

    [Fact]
    public void A_push_is_allowed_by_name_and_starts_on()
    {
        NotificationType without = Build(Catalogued);
        Assert.False(without.Allows(InboxChannel.Push));
        Assert.Equal(InboxSetting.Off, without.Default(InboxChannel.Push));

        NotificationType with = Build(type =>
            Catalogued(type)
                .Allow(InboxChannel.InApp, InboxChannel.Push)
                .Defaults(InboxSetting.On, InboxSetting.Off)
        );
        Assert.True(with.Allows(InboxChannel.Push));
        Assert.Equal(InboxSetting.On, with.Default(InboxChannel.Push));

        NotificationType off = Build(type =>
            Catalogued(type)
                .Allow(InboxChannel.InApp, InboxChannel.Push)
                .Defaults(InboxSetting.On, InboxSetting.Off, InboxSetting.Off)
        );
        Assert.Equal(InboxSetting.Off, off.Default(InboxChannel.Push));
    }

    [Fact]
    public void A_push_setting_or_text_that_cannot_work_is_refused()
    {
        InboxPublicationText text = new("en", "News", "");
        Func<NotificationTypeBuilder, NotificationTypeBuilder>[] wrong =
        [
            type =>
                type.Allow(InboxChannel.Push)
                    .Defaults(
                        InboxSetting.Off,
                        InboxSetting.Off,
                        InboxSetting.Daily
                    ),
            type =>
                type.Defaults(
                    InboxSetting.On,
                    InboxSetting.Off,
                    InboxSetting.On
                ),
            type =>
                type.Allow(InboxChannel.Push)
                    .Mandatory()
                    .Defaults(
                        InboxSetting.Off,
                        InboxSetting.Off,
                        InboxSetting.Off
                    ),
            type => type.PushTitleOnly(),
            type => type.PushText(text),
            type => type.PushUrgent(),
            type => type.Allow(InboxChannel.Push).PushText(),
            type =>
                type.Allow(InboxChannel.Push).PushTitleOnly().PushText(text),
        ];

        Assert.All(wrong, configure =>
            Assert.Throws<ArgumentException>(() =>
                Build(type => configure(Catalogued(type)))
            )
        );
    }

    [Fact]
    public void Channels_and_defaults_follow_the_registration()
    {
        NotificationType inAppOnly = Build(Catalogued);
        Assert.True(inAppOnly.Allows(InboxChannel.InApp));
        Assert.False(inAppOnly.Allows(InboxChannel.Mail));
        Assert.Equal(InboxSetting.On, inAppOnly.Default(InboxChannel.InApp));
        Assert.Equal(InboxSetting.Off, inAppOnly.Default(InboxChannel.Mail));

        NotificationType both = Build(type =>
            Catalogued(type).Allow(InboxChannel.InApp, InboxChannel.Mail)
        );
        Assert.Equal(InboxSetting.Immediate, both.Default(InboxChannel.Mail));

        NotificationType mandatory = Build(type =>
            Catalogued(type)
                .Mandatory()
                .Allow(InboxChannel.InApp, InboxChannel.Mail)
        );
        Assert.True(mandatory.Mandatory);
        Assert.Equal(InboxSetting.On, mandatory.Default(InboxChannel.InApp));
        Assert.Equal(
            InboxSetting.Immediate,
            mandatory.Default(InboxChannel.Mail)
        );

        NotificationType chosen = Build(type =>
            Catalogued(type)
                .Category("tickets")
                .Defaults(inApp: InboxSetting.Off, mail: InboxSetting.Weekly)
                .Allow(InboxChannel.InApp, InboxChannel.Mail)
        );
        Assert.Equal("tickets", chosen.Category);
        Assert.Equal(InboxSetting.Off, chosen.Default(InboxChannel.InApp));
        Assert.Equal(InboxSetting.Weekly, chosen.Default(InboxChannel.Mail));
        Assert.False(chosen.Mandatory);
        Assert.Equal(JsonValueKind.Object, chosen.Sample.ValueKind);
    }

    [Fact]
    public void A_type_has_a_catalog_or_publisher_texts_and_never_both()
    {
        NotificationType carried = Build(type => type.PublisherTexts());
        Assert.True(carried.PublisherTexts);
        Assert.Equal("", carried.CatalogAppId);
        Assert.Equal("", carried.TitleKey);
        Assert.Equal("", carried.TextKey);
        Assert.False(Build(Catalogued).PublisherTexts);

        Assert.Throws<ArgumentException>(() => Build(type => type));
        Assert.Throws<ArgumentException>(() =>
            Build(type => Catalogued(type).PublisherTexts())
        );
        Assert.Throws<ArgumentException>(() =>
            Build(type => Catalogued(type.PublisherTexts()))
        );
    }

    [Fact]
    public void Sample_parameters_are_bounded_scalars()
    {
        Assert.True(NotificationKeys.AreParameters(default));
        Assert.True(
            NotificationKeys.AreParameters(Json("""{"name":"Ada","n":3}"""))
        );
        Assert.True(
            NotificationKeys.AreParameters(Json("""{"n":9007199254740991}"""))
        );
        Assert.False(
            NotificationKeys.AreParameters(Json("""{"n":9007199254740992}"""))
        );
        Assert.False(NotificationKeys.AreParameters(Json("""{"n":1.5}""")));
        Assert.False(NotificationKeys.AreParameters(Json("""{"b":true}""")));
        Assert.False(NotificationKeys.AreParameters(Json("""{"o":{}}""")));
        Assert.False(NotificationKeys.AreParameters(Json("""{"1x":"a"}""")));
        Assert.False(NotificationKeys.AreParameters(Json("""["a"]""")));
        Assert.False(
            NotificationKeys.AreParameters(Json("""{"a":"1","a":"2"}"""))
        );
        string twenty = string.Join(
            ",",
            Enumerable.Range(0, 20).Select(index => $"\"p{index}\":1")
        );
        Assert.True(NotificationKeys.AreParameters(Json("{" + twenty + "}")));
        Assert.False(
            NotificationKeys.AreParameters(Json("{" + twenty + ",\"x\":1}"))
        );
        Assert.False(
            NotificationKeys.AreParameters(
                Json("{\"s\":\"" + new string('a', 2048) + "\"}")
            )
        );
        Assert.Throws<ArgumentException>(() =>
            Catalogued(Type()).Sample(Json("""{"b":true}"""))
        );
    }

    [Fact]
    public void Audiences_and_keys_are_checked()
    {
        var subject = new AuthenticationSubject("idp", Guid.NewGuid());
        InboxAudience person = InboxAudience.ForSubject(subject);
        Assert.Equal(InboxAudienceKind.Subject, person.Kind);
        Assert.Equal(subject, person.Subject);
        Assert.Null(person.Group);

        InboxAudience team = InboxAudience.ForGroup("team:42");
        Assert.Equal(InboxAudienceKind.Group, team.Kind);
        Assert.Equal("team:42", team.Group);
        Assert.Equal(InboxAudience.ForGroup("team:42"), team);

        Assert.Throws<ArgumentException>(() =>
            InboxAudience.ForSubject(new("idp", Guid.Empty))
        );
        Assert.Throws<ArgumentException>(() => InboxAudience.ForGroup(" "));
        Assert.Throws<ArgumentException>(() =>
            InboxAudience.ForGroup("team\u200b42")
        );
        Assert.Throws<ArgumentException>(() =>
            InboxAudience.ForGroup(new string('g', 201))
        );
        Assert.DoesNotContain(
            "team",
            team.ToString(),
            StringComparison.Ordinal
        );
    }

    [Fact]
    public void Settings_belong_to_their_channel()
    {
        Assert.True(
            NotificationKeys.IsSetting(InboxChannel.InApp, InboxSetting.On)
        );
        Assert.False(
            NotificationKeys.IsSetting(InboxChannel.InApp, InboxSetting.Daily)
        );
        Assert.True(
            NotificationKeys.IsSetting(InboxChannel.Mail, InboxSetting.Weekly)
        );
        Assert.False(
            NotificationKeys.IsSetting(InboxChannel.Mail, InboxSetting.On)
        );
        Assert.False(
            NotificationKeys.IsSetting((InboxChannel)9, InboxSetting.Off)
        );
    }

    [Fact]
    public void Options_check_lifetime_and_link_origins()
    {
        Assert.True(new NotificationOptions().IsValid());
        Assert.True(
            new NotificationOptions
            {
                AllowedLinkOrigins =
                [
                    "https://app.example.com",
                    "https://x.example.com:8443",
                ],
            }.IsValid()
        );
        Assert.False(
            new NotificationOptions
            {
                DefaultLifetime = TimeSpan.FromHours(23),
            }.IsValid()
        );
        Assert.False(
            new NotificationOptions
            {
                DefaultLifetime = TimeSpan.FromDays(366),
            }.IsValid()
        );
        foreach (
            string origin in new[]
            {
                "http://app.example.com",
                "https://app.example.com/",
                "https://app.example.com/path",
                "https://user@app.example.com",
                "app.example.com",
                "/relative",
            }
        )
        {
            Assert.False(
                new NotificationOptions
                {
                    AllowedLinkOrigins = [origin],
                }.IsValid()
            );
        }
    }

    [Fact]
    public async Task Registry_is_validated_at_start_across_registrations()
    {
        using IHost valid = Host(services =>
            services
                .AddTasselliNotificationTypes(types =>
                    types.Add("helpdesk.ticket.assigned", Typical)
                )
                .AddTasselliNotificationTypes(types =>
                    types.Grant("helpdesk", "helpdesk.")
                )
        );
        await valid.StartAsync();
        Assert.True(
            valid
                .Services.GetRequiredService<NotificationTypeRegistry>()
                .IsGranted("helpdesk", "helpdesk.ticket.assigned")
        );
        await valid.StopAsync();

        using IHost ungranted = Host(services =>
            services.AddTasselliNotificationTypes(types =>
                types.Add("helpdesk.ticket.assigned", Typical)
            )
        );
        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                ungranted.StartAsync()
            );
        Assert.Contains(
            "helpdesk.ticket.assigned",
            error.Message,
            StringComparison.Ordinal
        );

        using IHost twice = Host(services =>
            services
                .AddTasselliNotificationTypes(types =>
                    types
                        .Add("helpdesk.ticket.assigned", Typical)
                        .Grant("helpdesk", "helpdesk.")
                )
                .AddTasselliNotificationTypes(types =>
                    types.Add("helpdesk.ticket.assigned", Typical)
                )
        );
        await Assert.ThrowsAsync<ArgumentException>(() => twice.StartAsync());
    }

    [Fact]
    public void Registration_reports_a_bad_key_at_the_call()
    {
        var services = new ServiceCollection();
        Assert.Throws<ArgumentException>(() =>
            services.AddTasselliNotificationTypes(types =>
                types.Add("tasselli.security.signed-in", Typical)
            )
        );
        Assert.Empty(services);
    }

    [Fact]
    public void Error_codes_are_stable()
    {
        Assert.Equal("Notifications.WrongStore", NotificationErrors.WrongStore);
        Assert.Equal("Notifications.NotFound", NotificationErrors.NotFound);
        Assert.Equal("Notifications.Mandatory", NotificationErrors.Mandatory);
        Assert.Equal(
            "Notifications.InvalidSetting",
            NotificationErrors.InvalidSetting
        );
        Assert.Equal("Notifications.Denied", NotificationErrors.Denied);
        Assert.Equal(
            "Notifications.Unavailable",
            NotificationErrors.Unavailable
        );
    }

    [Fact]
    public void Keys_refuse_unpaired_surrogates_and_accept_pairs()
    {
        Assert.False(NotificationKeys.IsKey("a\ud800"));
        Assert.False(NotificationKeys.IsKey("\udc00b"));
        Assert.False(NotificationKeys.IsKey("a\udc00\ud800b"));
        Assert.True(NotificationKeys.IsKey("a\ud83d\ude00b"));
        Assert.False(NotificationKeys.IsKey("a\u200bb"));
    }

    [Fact]
    public void Parameter_bytes_count_the_raw_json_with_its_whitespace()
    {
        string value = new('a', 2000);
        Assert.True(
            NotificationKeys.AreParameters(Json("{\"v\":\"" + value + "\"}"))
        );
        // The same object with whitespace padding crosses the cap.
        Assert.False(
            NotificationKeys.AreParameters(
                Json("{\"v\":\"" + value + "\"" + new string(' ', 60) + "}")
            )
        );
    }

    [Theory]
    [InlineData(0, false)]
    [InlineData(1, true)]
    [InlineData(10_000, true)]
    [InlineData(1_000_000, true)]
    [InlineData(1_000_001, false)]
    public void Options_check_the_group_recipient_cap(int value, bool valid)
    {
        Assert.Equal(10_000, new NotificationOptions().MaxGroupRecipients);
        Assert.Equal(
            valid,
            new NotificationOptions { MaxGroupRecipients = value }.IsValid()
        );
    }

    [Fact]
    public void Options_check_the_budget_locales_and_catalog_bounds()
    {
        Assert.Null(new NotificationOptions().PublishBudget);
        Assert.True(
            new NotificationOptions
            {
                PublishBudget = new(TimeSpan.FromMinutes(1), 100),
            }.IsValid()
        );
        Assert.False(
            new NotificationOptions
            {
                PublishBudget = new(TimeSpan.FromMinutes(1), 0),
            }.IsValid()
        );
        Assert.False(
            new NotificationOptions
            {
                PublishBudget = new(TimeSpan.Zero, 10),
            }.IsValid()
        );
        Assert.True(
            new NotificationOptions
            {
                Locales = ["en", "it", "it-CH"],
                DefaultLocale = "it",
            }.IsValid()
        );
        Assert.False(
            new NotificationOptions
            {
                Locales = ["en"],
                DefaultLocale = "it",
            }.IsValid()
        );
        Assert.False(
            new NotificationOptions
            {
                Locales =
                [
                    .. Enumerable
                        .Range(0, 17)
                        .Select(index => "x" + (char)('a' + index)),
                ],
                DefaultLocale = "xa",
            }.IsValid()
        );
        Assert.False(
            new NotificationOptions { CatalogAuthority = " " }.IsValid()
        );
        Assert.True(
            new NotificationOptions
            {
                CatalogCacheDuration = TimeSpan.Zero,
            }.IsValid()
        );
        Assert.False(
            new NotificationOptions
            {
                CatalogCacheDuration = TimeSpan.FromHours(2),
            }.IsValid()
        );
        Assert.False(
            new NotificationOptions { CatalogTimeout = TimeSpan.Zero }.IsValid()
        );
    }

    [Fact]
    public void Notification_exceptions_map_their_codes()
    {
        Assert.Equal(
            Tasselli.Kernel.Common.ErrorType.NotFound,
            new NotificationException(NotificationErrors.NotFound)
                .ClientError!
                .Type
        );
        Assert.Equal(
            Tasselli.Kernel.Common.ErrorType.Conflict,
            new NotificationException(NotificationErrors.Mandatory)
                .ClientError!
                .Type
        );
        Assert.Equal(
            Tasselli.Kernel.Common.ErrorType.Failure,
            new NotificationException(NotificationErrors.InvalidSetting)
                .ClientError!
                .Type
        );
        var limit = new NotificationException("ActionLimit.Exceeded", 7);
        Assert.Equal(
            7,
            Assert
                .IsType<Tasselli.Kernel.Common.RetryAfterError>(
                    limit.ClientError
                )
                .RetryAfterSeconds
        );
        Assert.Null(
            new NotificationException(NotificationErrors.WrongStore).ClientError
        );
    }

    private static NotificationTypeBuilder Catalogued(
        NotificationTypeBuilder type
    ) => type.Catalog("helpdesk", "notify.title", "notify.text");

    private static NotificationTypeBuilder Type() => new("helpdesk.ticket");

    private static NotificationType Build(
        Func<NotificationTypeBuilder, NotificationTypeBuilder> configure
    ) => configure(Type()).Build();

    private static JsonElement Json(string value) =>
        JsonDocument.Parse(value).RootElement.Clone();

    private static IHost Host(Action<IServiceCollection> configure)
    {
        HostApplicationBuilder builder =
            Microsoft.Extensions.Hosting.Host.CreateEmptyApplicationBuilder(
                new HostApplicationBuilderSettings()
            );
        configure(builder.Services);
        return builder.Build();
    }
}
