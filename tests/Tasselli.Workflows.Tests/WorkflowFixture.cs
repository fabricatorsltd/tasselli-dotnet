using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Kernel.Security.Authorization;

namespace Tasselli.Workflows.Tests;

internal static class WorkflowFixture
{
    public static readonly Guid Anna = Guid.Parse(
        "0197f000-0000-7000-8000-000000000001"
    );
    public static readonly Guid Bruno = Guid.Parse(
        "0197f000-0000-7000-8000-000000000002"
    );
    public static readonly DateTimeOffset Now = new(
        2026,
        12,
        27,
        23,
        30,
        0,
        TimeSpan.Zero
    );
    public static readonly TimeZoneInfo Rome =
        TimeZoneInfo.FindSystemTimeZoneById("Europe/Rome");

    // The definition of RFC 0023, as it is written there.
    public const string Sample = """
        {
          "languages": ["en", "it"],
          "start": { "to": "new" },
          "states": [
            { "key": "new", "label": { "en": "New", "it": "Nuovo" }, "category": "to-do" },
            { "key": "waiting", "label": { "en": "Waiting", "it": "In attesa" }, "category": "in-progress" },
            { "key": "closed", "label": { "en": "Closed", "it": "Chiuso" }, "category": "done" }
          ],
          "transitions": [
            {
              "key": "close", "from": ["new", "waiting"], "to": "closed",
              "label": { "en": "Close", "it": "Chiudi" },
              "who": [{ "permission": "helpdesk.tickets.close" }, { "person": "assignee" }],
              "when": { "all": [
                { "field": "resolution", "is": "not-empty" },
                { "field": "open-tasks", "is": "equal", "value": 0 }
              ] },
              "message": { "en": "Write a resolution and finish the tasks." },
              "then": [
                { "mail": { "to": "requester", "title": { "en": "Closed: {subject}" },
                  "text": { "en": "We closed your request. {resolution}" } } },
                { "action": "stop-timers" }
              ]
            },
            { "key": "reopen", "from": ["waiting", "closed"], "to": "new", "label": { "en": "Reopen" },
              "trigger": "customer-answered" }
          ]
        }
        """;

    public static WorkflowKindInfo Kind { get; } =
        new("ticket")
        {
            Languages = ["en", "it", "de"],
            Fields =
            [
                Field("subject", WorkflowFieldType.Text),
                Field("resolution", WorkflowFieldType.Text),
                Field("priority", WorkflowFieldType.Choice, "Low", "High"),
                Field("tags", WorkflowFieldType.Choices, "red", "blue"),
                Field("open-tasks", WorkflowFieldType.Number),
                Field("price", WorkflowFieldType.Number),
                Field("urgent", WorkflowFieldType.YesNo),
                Field("due", WorkflowFieldType.Date),
                Field("answered", WorkflowFieldType.Instant),
                Field("assignee", WorkflowFieldType.Person),
                Field("requester", WorkflowFieldType.Address),
                WorkflowFieldInfo.From(
                    new WorkflowField(
                        "margin",
                        "Margin",
                        WorkflowFieldType.Number
                    )
                    {
                        ConditionsOnly = true,
                    },
                    custom: false
                ),
                WorkflowFieldInfo.From(
                    new WorkflowField(
                        "vip",
                        "Important",
                        WorkflowFieldType.YesNo
                    )
                    {
                        Options =
                        [
                            new("yes", Words("Yes", "Sì")),
                            new("no", Words("No", "No")),
                        ],
                    },
                    custom: false
                ),
            ],
            Permissions = ["helpdesk.tickets.close", "orders.refund"],
            Marks = [new("won", "The deal was won")],
            Triggers = [new("customer-answered", "The customer answered")],
            Actions =
            [
                new("stop-timers", "Stops the timers", null),
                new("refund", "Refunds the order", "orders.refund"),
                new("assign", "Assigns to a team", null)
                {
                    Parameters =
                    [
                        new(
                            "team",
                            "Team",
                            [new("support", "Support"), new("sales", "Sales")]
                        ),
                    ],
                },
            ],
            Webhooks = ["ticket.closed"],
            Notifications = true,
            Mail = true,
            StartEffects = true,
            Overrides = true,
        };

    public static WorkflowCatalog Catalog { get; } = new(Kind);

    public static WorkflowText Words(string english, string italian) =>
        new([new("en", english), new("it", italian)]);

    public static WorkflowFieldInfo Field(
        string key,
        WorkflowFieldType type,
        params string[] options
    ) =>
        WorkflowFieldInfo.From(
            new WorkflowField(key, key, type)
            {
                Options =
                [
                    .. options.Select(option => new WorkflowOption(
                        option,
                        Words(option, option + " (it)")
                    )),
                ],
            },
            custom: false
        );

    public static AuthenticationSubject Person(Guid id) => new("helpdesk", id);

    public static PermissionActor Human(Guid id) =>
        new("helpdesk", id.ToString(), PermissionActorKind.Human);

    // A workflow with the states "a", "b", "c" and "old", which is retired, and these transitions.
    public static string Definition(
        string transitions,
        string start = """{ "to": "a" }"""
    ) =>
        $$"""
            {
              "languages": ["en", "it"],
              "start": {{start}},
              "states": [
                { "key": "a", "label": { "en": "A", "it": "A it" }, "category": "to-do" },
                { "key": "b", "label": { "en": "B" }, "category": "in-progress" },
                { "key": "c", "label": { "en": "C" }, "category": "done", "marks": ["won"] },
                { "key": "old", "label": { "en": "Old" }, "category": "done", "retired": true }
              ],
              "transitions": [{{transitions}}]
            }
            """;

    // One transition from a to b, with more members.
    public static string Go(string members) =>
        Definition(
            $$"""{ "key": "go", "from": ["a"], "to": "b", "label": { "en": "Go" }, {{members}} }"""
        );

    public static string When(string group) =>
        Go($$""" "who": [{ "everyone": true }], "when": {{group}} """);

    public static string Then(string effects) =>
        Go($$""" "who": [{ "everyone": true }], "then": [{{effects}}] """);

    public static string Problem(string code, string path) =>
        "Workflows.Problem." + code + " " + path;

    public static string[] Problems(
        string json,
        WorkflowCatalog? catalog = null,
        params string[] published
    ) =>
        [
            .. WorkflowValidator
                .Validate(
                    json,
                    catalog ?? Catalog,
                    published,
                    (catalog ?? Catalog).ToInfo().Roles
                )
                .Problems.Select(problem => problem.Code + " " + problem.Path),
        ];
}
