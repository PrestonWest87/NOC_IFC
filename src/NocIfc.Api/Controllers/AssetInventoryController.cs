using Microsoft.AspNetCore.Mvc;
using NocIfc.Api.Authorization;
using NocIfc.Api.Contracts;
using NocIfc.Application.Features.Settings;

namespace NocIfc.Api.Controllers;

[ApiController]
[Route("api/v1/admin/assets")]
public sealed class AssetInventoryController(AssetInventoryCommands inventory) : ControllerBase
{
    [HttpPost("software")]
    [RequireAction("settings.assets.manage")]
    public async Task<IActionResult> ImportSoftware(
        [FromBody] AssetCsvImportRequest request,
        CancellationToken cancellationToken)
    {
        return Result(await inventory.ImportSoftwareCsvAsync(request.CsvBody ?? "", cancellationToken));
    }

    [HttpPost("hardware")]
    [RequireAction("settings.assets.manage")]
    public async Task<IActionResult> ImportHardware(
        [FromBody] AssetCsvImportRequest request,
        CancellationToken cancellationToken)
    {
        return Result(await inventory.ImportHardwareCsvAsync(request.CsvBody ?? "", cancellationToken));
    }

    [HttpGet("software")]
    [RequirePage("page.admin")]
    [RequireAction("tab.admin.assets")]
    public async Task<IActionResult> ListSoftware(CancellationToken cancellationToken) =>
        Ok((await inventory.GetSoftwareNamesAsync(cancellationToken)).Select(name => new { name }).ToArray());

    [HttpGet("hardware")]
    [RequirePage("page.admin")]
    [RequireAction("tab.admin.assets")]
    public async Task<IActionResult> ListHardware(CancellationToken cancellationToken) =>
        Ok(await inventory.GetHardwareAssetsAsync(cancellationToken));

    // A rejected file is a 422 with the reason, so the page reports a failure instead of a success toast.
    private IActionResult Result(AssetImportResult result) => result.Success
        ? Ok(new { status = "ok", message = result.Message })
        : UnprocessableEntity(new { detail = result.Message });
}
