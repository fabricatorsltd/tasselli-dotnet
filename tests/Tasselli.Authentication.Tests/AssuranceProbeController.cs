using Microsoft.AspNetCore.Mvc;
using Tasselli.Authentication;

namespace Tasselli.Integrations.Tests;

public sealed class AssuranceProbeController : ControllerBase
{
    [HttpPost("/assurance/mvc")]
    public IActionResult Post([FromServices] AuthenticationActorScope scope) =>
        new JsonResult(new { stepUp = scope.StepUp?.Assurance.ToString() });
}
