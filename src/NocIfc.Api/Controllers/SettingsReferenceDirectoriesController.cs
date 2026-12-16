using Microsoft.AspNetCore.Mvc;
using NocIfc.Api.Authentication;
using NocIfc.Api.Authorization;
using NocIfc.Api.Contracts;
using NocIfc.Application.Features.Resources;
using NocIfc.Application.Features.Settings;
using NocIfc.Application.Features.Threat;

namespace NocIfc.Api.Controllers;

[ApiController]
[Route("api/v1/settings")]
[RequirePage("page.admin")]
public sealed class SettingsReferenceDirectoriesController(
    SettingsReferenceDirectoryCommands directories,
    RssSettingsCommands rssSettings) : ControllerBase
{
    [HttpGet("rss")]
    [RequireAction("tab.admin.rss")]
    public async Task<IActionResult> GetRssSettings(CancellationToken cancellationToken) =>
        Ok(RssSettingsResponse.From(await rssSettings.GetAsync(cancellationToken)));

    [HttpGet("email-contacts")]
    [RequireAction("tab.admin.email-contacts")]
    public async Task<IActionResult> GetEmailContacts(CancellationToken cancellationToken)
    {
        var fiber = await directories.GetFiberAsync(cancellationToken);
        var onpage = await directories.GetOnpageAsync(cancellationToken);
        return Ok(EmailContactsDirectoryResponse.From(fiber, onpage));
    }

    [HttpGet("network-orders")]
    [RequireAction("tab.admin.network-orders")]
    public async Task<IActionResult> GetNetworkOrders(CancellationToken cancellationToken) =>
        Ok(NetworkOrdersDirectoryResponse.From(await directories.GetNetworkOrdersAsync(cancellationToken)));
}

[ApiController]
[Route("api/v1/admin")]
public sealed class SettingsReferenceDirectoriesAdminController(
    SettingsReferenceDirectoryCommands directories,
    RssSettingsCommands rssSettings) : ControllerBase
{
    [HttpPost("keywords/bulk")]
    [RequireAction("settings.rss.manage")]
    public async Task<IActionResult> AddBulkKeywords(
        [FromQuery(Name = "raw_text")] string rawText = "",
        CancellationToken cancellationToken = default)
    {
        await rssSettings.AddBulkKeywordsAsync(rawText, cancellationToken);
        return Ok(new { status = "ok" });
    }

    [HttpPost("feeds/bulk")]
    [RequireAction("settings.rss.manage")]
    public async Task<IActionResult> AddBulkFeeds(
        [FromQuery(Name = "raw_text")] string rawText = "",
        CancellationToken cancellationToken = default)
    {
        await rssSettings.AddBulkFeedsAsync(rawText, cancellationToken);
        return Ok(new { status = "ok" });
    }

    [HttpPost("keywords/import")]
    [RequireAction("settings.rss.manage")]
    public Task<IActionResult> ImportKeywords([FromBody] SettingsDirectoryCsvImportRequest request, CancellationToken cancellationToken) =>
        Imported(() => rssSettings.ImportKeywordsCsvAsync(request.CsvText ?? "", cancellationToken));

    [HttpPost("feeds/import")]
    [RequireAction("settings.rss.manage")]
    public Task<IActionResult> ImportFeeds([FromBody] SettingsDirectoryCsvImportRequest request, CancellationToken cancellationToken) =>
        Imported(() => rssSettings.ImportFeedsCsvAsync(request.CsvText ?? "", cancellationToken));

    [HttpPatch("feeds/{feedId:int}")]
    [RequireAction("settings.rss.manage")]
    public async Task<IActionResult> UpdateFeedReliabilityTier(
        int feedId,
        [FromBody] FeedReliabilityTierUpdateRequest request,
        CancellationToken cancellationToken)
    {
        if (request.ReliabilityTier is null)
        {
            return BadRequest(new { detail = "reliability_tier is required." });
        }
        try
        {
            return Ok(FeedSourceResponse.From(await rssSettings.UpdateFeedReliabilityTierAsync(
                feedId, request.ReliabilityTier, cancellationToken)));
        }
        catch (ArgumentOutOfRangeException exception)
        {
            return UnprocessableEntity(new { detail = exception.Message });
        }
        catch (ArgumentException exception)
        {
            return UnprocessableEntity(new { detail = exception.Message });
        }
        catch (KeyNotFoundException exception)
        {
            return NotFound(new { detail = exception.Message });
        }
    }

    private async Task<IActionResult> Imported(Func<Task<ResourceImportResult>> import)
    {
        try
        {
            var result = await import();
            return Ok(new { imported_rows = result.ImportedRows, added = result.Added, updated = result.Updated });
        }
        catch (ArgumentException exception)
        {
            return UnprocessableEntity(new { detail = exception.Message });
        }
    }

    [HttpPatch("keywords/{keywordId:int}")]
    [RequireAction("settings.rss.manage")]
    public async Task<IActionResult> UpdateKeywordWeight(
        int keywordId,
        [FromBody] KeywordWeightUpdateRequest request,
        CancellationToken cancellationToken)
    {
        if (request.Weight is null)
        {
            return BadRequest(new { detail = "weight must be an integer between 1 and 100" });
        }
        try
        {
            var keyword = await rssSettings.UpdateKeywordWeightAsync(keywordId, request.Weight.Value, cancellationToken);
            return Ok(new KeywordWeightUpdateResponse("ok", KeywordDirectoryResponse.From(keyword)));
        }
        catch (ArgumentOutOfRangeException exception)
        {
            return BadRequest(new { detail = exception.Message });
        }
        catch (KeyNotFoundException exception)
        {
            return NotFound(new { detail = exception.Message });
        }
    }

    [HttpDelete("keywords/{keywordId:int}")]
    [RequireAction("settings.rss.manage")]
    public async Task<IActionResult> DeleteKeyword(int keywordId, CancellationToken cancellationToken)
    {
        await rssSettings.DeleteKeywordAsync(keywordId, cancellationToken);
        return Ok(new { status = "ok" });
    }

    [HttpDelete("feeds/{feedId:int}")]
    [RequireAction("settings.rss.manage")]
    public async Task<IActionResult> DeleteFeed(int feedId, CancellationToken cancellationToken)
    {
        await rssSettings.DeleteFeedAsync(feedId, cancellationToken);
        return Ok(new { status = "ok" });
    }

    [HttpPut("email-contacts/fiber")]
    [RequireAction("settings.email-contacts.manage")]
    public async Task<IActionResult> ReplaceFiber(
        [FromBody] FiberEmailContactsUpdateRequest request,
        CancellationToken cancellationToken)
    {
        var actor = AuthenticatedUserContext.GetUser(HttpContext);
        if (actor is null)
        {
            return Unauthorized(new { detail = new { code = "unauthenticated", message = "Not authenticated" } });
        }
        try
        {
            var contacts = await directories.ReplaceFiberAsync(request.ToInputs(), actor.Id, cancellationToken);
            return Ok(new FiberEmailContactsUpdateResponse(
                "ok", contacts.Select(FiberEmailContactResponse.From).ToArray()));
        }
        catch (ArgumentException exception)
        {
            return UnprocessableEntity(new { detail = exception.Message });
        }
    }

    [HttpPost("email-contacts/fiber/import")]
    [RequireAction("settings.email-contacts.manage")]
    public async Task<IActionResult> ImportFiber(
        [FromBody] SettingsDirectoryCsvImportRequest request,
        CancellationToken cancellationToken)
    {
        var actor = AuthenticatedUserContext.GetUser(HttpContext);
        if (actor is null)
        {
            return Unauthorized(new { detail = new { code = "unauthenticated", message = "Not authenticated" } });
        }
        try
        {
            var (csvText, mode) = request.ToImport();
            var result = await directories.ImportFiberAsync(csvText, mode, actor.Id, cancellationToken);
            return Ok(SettingsDirectoryImportResponse<FiberEmailContactResponse>.From(
                result, FiberEmailContactResponse.From));
        }
        catch (ArgumentException exception)
        {
            return UnprocessableEntity(new { detail = exception.Message });
        }
    }

    [HttpPut("email-contacts/onpage")]
    [RequireAction("settings.email-contacts.manage")]
    public async Task<IActionResult> ReplaceOnpage(
        [FromBody] OnpageEmailContactsUpdateRequest request,
        CancellationToken cancellationToken)
    {
        var actor = AuthenticatedUserContext.GetUser(HttpContext);
        if (actor is null)
        {
            return Unauthorized(new { detail = new { code = "unauthenticated", message = "Not authenticated" } });
        }
        try
        {
            var contacts = await directories.ReplaceOnpageAsync(request.ToInputs(), actor.Id, cancellationToken);
            return Ok(new OnpageEmailContactsUpdateResponse(
                "ok", contacts.Select(OnpageEmailContactResponse.From).ToArray()));
        }
        catch (ArgumentException exception)
        {
            return UnprocessableEntity(new { detail = exception.Message });
        }
    }

    [HttpPost("email-contacts/onpage/import")]
    [RequireAction("settings.email-contacts.manage")]
    public async Task<IActionResult> ImportOnpage(
        [FromBody] SettingsDirectoryCsvImportRequest request,
        CancellationToken cancellationToken)
    {
        var actor = AuthenticatedUserContext.GetUser(HttpContext);
        if (actor is null)
        {
            return Unauthorized(new { detail = new { code = "unauthenticated", message = "Not authenticated" } });
        }
        try
        {
            var (csvText, mode) = request.ToImport();
            var result = await directories.ImportOnpageAsync(csvText, mode, actor.Id, cancellationToken);
            return Ok(SettingsDirectoryImportResponse<OnpageEmailContactResponse>.From(
                result, OnpageEmailContactResponse.From));
        }
        catch (ArgumentException exception)
        {
            return UnprocessableEntity(new { detail = exception.Message });
        }
    }

    [HttpPut("network-orders")]
    [RequireAction("settings.network-orders.manage")]
    public async Task<IActionResult> ReplaceNetworkOrders(
        [FromBody] NetworkOrderCircuitsUpdateRequest request,
        CancellationToken cancellationToken)
    {
        var actor = AuthenticatedUserContext.GetUser(HttpContext);
        if (actor is null)
        {
            return Unauthorized(new { detail = new { code = "unauthenticated", message = "Not authenticated" } });
        }
        try
        {
            var records = await directories.ReplaceNetworkOrdersAsync(request.ToInputs(), actor.Id, cancellationToken);
            return Ok(new NetworkOrderCircuitsUpdateResponse(
                "ok", records.Select(NetworkOrderCircuitResponse.From).ToArray()));
        }
        catch (ArgumentException exception)
        {
            return UnprocessableEntity(new { detail = exception.Message });
        }
    }

    [HttpPost("network-orders/import")]
    [RequireAction("settings.network-orders.manage")]
    public async Task<IActionResult> ImportNetworkOrders(
        [FromBody] SettingsDirectoryCsvImportRequest request,
        CancellationToken cancellationToken)
    {
        var actor = AuthenticatedUserContext.GetUser(HttpContext);
        if (actor is null)
        {
            return Unauthorized(new { detail = new { code = "unauthenticated", message = "Not authenticated" } });
        }
        try
        {
            var (csvText, mode) = request.ToImport();
            var result = await directories.ImportNetworkOrdersAsync(csvText, mode, actor.Id, cancellationToken);
            return Ok(SettingsDirectoryImportResponse<NetworkOrderCircuitResponse>.From(
                result, NetworkOrderCircuitResponse.From));
        }
        catch (ArgumentException exception)
        {
            return UnprocessableEntity(new { detail = exception.Message });
        }
    }
}
