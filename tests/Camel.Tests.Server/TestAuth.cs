namespace Camel.Tests.Server;

using System.Collections.Generic;

/// <summary>
/// The bearer credential the HTTP transport now requires on every request.
/// <para>Each test fixture mints its OWN token and passes it to <c>BuildHttpApp(..., authToken:)</c> rather than
/// reading <see cref="CamelMCPServer.HttpAuthToken"/> after the fact. That static holds whichever server was built
/// LAST, and xUnit runs test classes in parallel, so reading it back would be a race that shows up as an
/// occasional 401 in an unrelated suite -- the kind of flake that gets blamed on the network for a week.</para>
/// </summary>
internal static class TestAuth
{
    /// <summary>A fresh token for one fixture's server.</summary>
    public static string NewToken() => Guid.NewGuid().ToString("N");

    /// <summary>The <c>AdditionalHeaders</c> value carrying <paramref name="token"/> as a bearer credential.</summary>
    public static Dictionary<string, string> Header(string token) =>
        new() { ["Authorization"] = $"Bearer {token}" };
}
