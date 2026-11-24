using System.Text.Json;
using Fabricators.Detection.Drill;
using Microsoft.AspNetCore.Http;

namespace Fabricators.Detection.AspNetCore.Drill;

// POST SecurityDrillRegistration.RoutePath with {"runId":"<guid>"} and an
// optional "includeStaffSteps"; the answer is the DrillReport as JSON. The
// route has no authentication of its own: it needs the token the drill
// middleware verified for this very request, whose run id must be the body's.
internal static class DrillRoute
{
    private static readonly JsonSerializerOptions Json = new(
        JsonSerializerDefaults.Web
    );

    public static async Task<IResult> RunAsync(
        HttpContext http,
        ISecurityDrill drill,
        DrillGateState gate,
        DrillLoopback loopback,
        CancellationToken cancellationToken
    )
    {
        if (!gate.IsOpen)
        {
            return Results.NotFound();
        }
        if (http.Features.Get<DrillRequestFeature>() is not { } token)
        {
            return Results.StatusCode(StatusCodes.Status401Unauthorized);
        }
        DrillRunBody? body;
        try
        {
            body = await JsonSerializer.DeserializeAsync<DrillRunBody>(
                http.Request.Body,
                Json,
                cancellationToken
            );
        }
        catch (JsonException)
        {
            return Results.BadRequest();
        }
        if (body is null || body.RunId != token.RunId)
        {
            return Results.BadRequest();
        }
        using HttpClient client = loopback.Create(http);
        try
        {
            DrillReport report = await drill.RunAsync(
                new DrillRequest(body.RunId)
                {
                    IncludeStaffSteps = body.IncludeStaffSteps ?? true,
                },
                client,
                cancellationToken
            );
            return Results.Json(report, Json);
        }
        catch (InvalidOperationException error)
            when (error.Message
                == Fabricators
                    .Application
                    .Security
                    .Detection
                    .DetectionErrors
                    .DrillRefused
            )
        {
            return Results.NotFound();
        }
    }

    private sealed record DrillRunBody(Guid RunId, bool? IncludeStaffSteps)
    {
        public override string ToString() => "[drill run body]";
    }
}
