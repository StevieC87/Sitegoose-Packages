using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Threading.Tasks;
using Xunit;

namespace SiteGoose.Tests;

/// <summary>The dashboard's Check now: the switches carry {id, at}, the next
/// report answers it with refresh_id, once, and only while it is under two
/// minutes old.</summary>
public class InventoryCheckNowTests
{
    private const string Id = "cccccccccccccccccccccccc";

    private object? refresh;
    private Dictionary<string, object> modules = new();
    private string answer = "{\"ok\":true,\"every\":86400}";
    private readonly FakeCollector collector;
    private readonly Core core;
    private readonly Inventory inventory;
    private int woken;

    public InventoryCheckNowTests()
    {
        collector = new FakeCollector(seen => seen.Url.Contains("/events/platform/config")
            ? FakeCollector.Reply(200, JsonSerializer.Serialize(new Dictionary<string, object?>
                { ["v"] = 1, ["modules"] = modules, ["sync"] = 60, ["inventory_refresh"] = refresh }))
            : FakeCollector.Reply(200, answer));
        core = Shared.Core(collector);
        inventory = new Inventory(core, "web-1") { Wake = () => woken++ };
    }

    private static string At(int secondsAgo = 0) =>
        DateTime.UtcNow.AddSeconds(-secondsAgo).ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'");

    private Task Sync(object? request)
    {
        refresh = request;
        return core.SyncSwitchesAsync();
    }

    private JsonElement LastReport() => collector.Requests.Last(r => r.Url.Contains("/events/inventory")).Json;

    [Fact]
    public async Task ANewRequestWakesTheReportAndIsAnsweredOnce()
    {
        await Sync(new { id = Id, at = At() });
        Assert.Equal(1, woken);
        await inventory.ReportAsync();
        Assert.Equal(Id, LastReport().GetProperty("refresh_id").GetString());
        await Sync(new { id = Id, at = At() });
        Assert.Equal(1, woken);
    }

    [Fact]
    public async Task AFailedSendIsTriedOnTheNextFetch()
    {
        answer = "{\"enabled\":false}";
        await Sync(new { id = Id, at = At() });
        await inventory.ReportAsync();
        await Sync(new { id = Id, at = At() });
        Assert.Equal(2, woken);
    }

    [Fact]
    public async Task OldMissingBadOrSwitchedOffRequestsAreIgnored()
    {
        await Sync(new { id = Id, at = At(130) });
        await Sync(null);
        await Sync(new { id = "not-an-id", at = At() });
        await Sync(new { id = Id, at = "yesterday" });
        modules = new Dictionary<string, object> { ["inventory"] = false };
        await Sync(new { id = Id, at = At() });
        Assert.Equal(0, woken);
    }

    [Fact]
    public async Task AClockALittleBehindOursStillAnswers()
    {
        await Sync(new { id = Id, at = At(-30) });
        await Sync(new { id = new string('d', 24), at = At(-90) });
        Assert.Equal(1, woken);
    }

    [Fact]
    public async Task TheDailyReportCarriesNoRefreshId()
    {
        await inventory.ReportAsync();
        Assert.False(LastReport().TryGetProperty("refresh_id", out _));
    }
}
