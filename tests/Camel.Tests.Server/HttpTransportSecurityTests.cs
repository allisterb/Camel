namespace Camel.Tests.Server;

using System.Net;
using System.Net.Http;
using System.Text;

using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Extensions.DependencyInjection;

/// <summary>
/// The HTTP transport's gate: Host, Origin, bearer token. Before this existed the transport had no authentication
/// at all and answered <c>AllowAnyOrigin</c>, so any web page the investigator opened while a case was running
/// could drive <c>Execute</c> against the evidence — and the legacy <c>/sse</c> and <c>/message</c> endpoints were
/// open the same way. Reported by Dmitry Sergeev, 2026-12.
/// <para>These drive a raw <see cref="HttpClient"/> rather than an MCP client, because what is under test is the
/// status code the gate returns before the protocol is ever reached.</para>
/// </summary>
public class HttpTransportSecurityTests : TestsRuntime, IAsyncLifetime
{
    private WebApplication app = null!;
    private string baseUrl = "";
    private readonly string authToken = TestAuth.NewToken();

    public async Task InitializeAsync()
    {
        app = CamelMCPServer.BuildHttpApp(config!, authToken: authToken);
        app.Urls.Clear();
        app.Urls.Add("http://127.0.0.1:0");            // ephemeral port
        await app.StartAsync();
        baseUrl = app.Services.GetRequiredService<IServer>()
            .Features.Get<IServerAddressesFeature>()!.Addresses.First();
    }

    public async Task DisposeAsync()
    {
        await app.StopAsync();
        await app.DisposeAsync();
    }

    // A minimally well-formed MCP initialize. Its contents do not matter: every test here asserts on whether the
    // request got past the gate, not on what the protocol made of it.
    private static StringContent Initialize() => new(
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{"
        + "\"protocolVersion\":\"2024-11-05\",\"capabilities\":{},"
        + "\"clientInfo\":{\"name\":\"test\",\"version\":\"1\"}}}",
        Encoding.UTF8, "application/json");

    private async Task<HttpResponseMessage> SendAsync(string? token, string? origin = null, string? host = null,
        string path = "/", HttpMethod? method = null)
    {
        using var http = new HttpClient();
        var request = new HttpRequestMessage(method ?? HttpMethod.Post, baseUrl.TrimEnd('/') + path);
        if (method is null || method == HttpMethod.Post) request.Content = Initialize();
        request.Headers.Accept.ParseAdd("application/json, text/event-stream");
        if (token is not null) request.Headers.Add("Authorization", $"Bearer {token}");
        if (origin is not null) request.Headers.Add("Origin", origin);
        if (host is not null) request.Headers.Host = host;
        return await http.SendAsync(request);
    }

    [Fact]
    public async Task WithoutAToken_TheTransportRefuses()
    {
        var response = await SendAsync(token: null);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Contains("Bearer", response.Headers.WwwAuthenticate.ToString());
    }

    [Fact]
    public async Task WithTheWrongToken_TheTransportRefuses()
    {
        var response = await SendAsync(token: TestAuth.NewToken());

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task TheLegacySseEndpoints_AreGatedToo()
    {
        // The report named these specifically: EnableLegacySse maps /sse and /message through the same pipeline,
        // so a gate that gently covered only the Streamable HTTP root would leave the old door wide open.
        var sse = await SendAsync(token: null, path: "/sse", method: HttpMethod.Get);
        var message = await SendAsync(token: null, path: "/message");

        Assert.Equal(HttpStatusCode.Unauthorized, sse.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, message.StatusCode);
    }

    [Fact]
    public async Task AWebPagesOrigin_IsRefused_EvenWithAValidToken()
    {
        // The browser attack: a page cannot read the response cross-origin, but it could always SEND the request.
        // Refusing it here does not depend on the browser withholding anything.
        var response = await SendAsync(token: authToken, origin: "https://evil.example");

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    [Fact]
    public async Task AForeignHostHeader_IsRefused_WhichClosesDnsRebinding()
    {
        // attacker.example resolving to 127.0.0.1 still announces itself in the Host header.
        var response = await SendAsync(token: authToken, host: "attacker.example");

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    [Fact]
    public async Task AValidTokenFromANonBrowserClient_GetsThrough()
    {
        // The gate must not break the agent harnesses, which send no Origin at all. Anything but 401/403 means the
        // request reached the protocol; what MCP then says about it is McpServerProtocolTests's business.
        var response = await SendAsync(token: authToken);

        Assert.NotEqual(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.NotEqual(HttpStatusCode.Forbidden, response.StatusCode);
    }
}
