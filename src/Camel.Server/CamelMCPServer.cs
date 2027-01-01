namespace Camel;

using System.Security.Cryptography;
using System.Threading.Tasks;

using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;

using ModelContextProtocol.Server;

/// <summary>Which investigation a server launch composes: the blue (DFIR) or red (PenTest) tool surface.
/// Selected by the launching CLI verb (dfir-server / pentest-server), not per session.</summary>
public enum InvestigationType
{
    DFIR = 0,
    PenTest = 1,
}

public class CamelMCPServer : Runtime
{
    const string CorsPolicyName = "CamelMcpCors";

    /// <summary>
    /// The bearer token the HTTP transport requires on every request, set by <see cref="BuildHttpApp"/>. A
    /// launched server prints it to the console.
    /// <para>⚠ This records whichever server was built LAST in this process. Each app validates against its own
    /// token, captured in its pipeline — never against this static. Code hosting more than one server (the test
    /// suite does, in parallel) must pass <c>authToken</c> explicitly and keep its own copy rather than read it
    /// back from here.</para>
    /// <para>Deliberately NOT sourced from a command-line flag: this project already holds the line that secrets
    /// go over stdin or configuration, never argv, because argv is visible to every other process on the box.
    /// Supply one via <c>Server:AuthToken</c> or the <c>CAMEL_HTTP_TOKEN</c> environment variable, or let the
    /// server generate a fresh 192-bit token per run.</para>
    /// </summary>
    public static string? HttpAuthToken { get; private set; }

    /// <summary>Host names the HTTP transport will answer to. Anything else is refused, which is what stops DNS
    /// rebinding: a page on an attacker domain that resolves to 127.0.0.1 still sends that domain as its Host.</summary>
    static readonly string[] LoopbackHosts = ["localhost", "127.0.0.1", "::1", "[::1]"];

    /// <summary>Compares two tokens without leaking their common prefix length through timing. Length differs
    /// => false, but that is not secret: the token's length is fixed and public.</summary>
    static bool FixedTimeEquals(string presented, string expected) =>
        CryptographicOperations.FixedTimeEquals(
            System.Text.Encoding.UTF8.GetBytes(presented), System.Text.Encoding.UTF8.GetBytes(expected));

    /// <summary>Where the agent driving this server has been told to read the SDK reference (<c>--sdk-docs</c>).
    /// Set once at launch, before any transport starts. It changes only the server's own wording — its
    /// instructions and the correction it issues on a hallucinated API — never what it serves: the
    /// <c>camel://sdk/*</c> resources are registered in every mode. Process-wide because a server launch serves
    /// exactly one harness.</summary>
    public static SdkDocMode SdkDocTransport { get; private set; } = SdkDocMode.Resources;

    // Registers the investigation's MCP tool surface and enforces its platform capability before serving.
    // WithTools<T> discovers [McpServerTool] methods from typeof(T), so the *concrete* type must be passed
    // (an abstract CamelMCPTools-typed argument would miss the subclass tools, e.g. SetEvidence/SetEngagement).
    // The generic param keeps the static type concrete through this helper.
    static void RegisterAndEnforce<T>(IMcpServerBuilder mcp, T tools, IConfigurationRoot config)
        where T : CamelMCPTools
    {
        EnforceCapabilities(tools, config);   // refuse a zero-tool platform/investigation combo before serving
        mcp.WithTools(tools);
    }

    // Registers the investigation's SDK reference resources (blue DFIRResources / red PenTestResources) under the
    // shared camel://sdk/* URIs, so the agent reads the reference for the toolkits THIS server actually binds. The
    // fixed URIs (map, discipline, whole documents) are the attribute-declared ones; the per-area slices are built
    // from the doc set (see CamelResources.AreaResources) so adding an area needs no new resource method.
    static void RegisterResources(IMcpServerBuilder mcp, InvestigationType investigation)
    {
        if (investigation == InvestigationType.PenTest)
        {
            mcp.WithResources<PenTestResources>();
            mcp.WithResources(CamelResources.AreaResources(CamelResources.PenTest));
        }
        else
        {
            mcp.WithResources<DFIRResources>();
            mcp.WithResources(CamelResources.AreaResources(CamelResources.Dfir));
        }
    }

    /// <summary>
    /// Runs the launch-time platform capability check for the selected investigation and logs the per-toolkit
    /// summary. Refuses to start (throws) when no toolkit has any tool on the active platform — e.g. a PenTest
    /// server pointed at a SIFT profile — with a directive message; warns and continues on a partial (degraded)
    /// combo so legitimate cases (DFIR on Kali) still run. See docs/internal/PenTestEnvironments.md part 1.
    /// </summary>
    static void EnforceCapabilities(CamelMCPTools tools, IConfigurationRoot config)
    {
        var report = tools.CheckCapabilities(config);
        Info("Platform '{Platform}' capability check for {Investigation}:{NewLine}{Summary}",
            report.Platform, tools.InvestigationName, Environment.NewLine, report.Summary());
        if (!report.AnyAvailable)
            throw new InvalidOperationException(report.RefusalMessage(tools.InvestigationName));
        foreach (var u in report.Unavailable)
            Warn("Toolkit '{Toolkit}' has no tools on platform '{Platform}' and will be inert.", u.Toolkit, report.Platform);

        // Knowledge bases (intelligence sources) are config-driven, not platform tools — report their availability
        // separately for the servers that bind them, so an operator sees which sources are live (and which are dark
        // for want of an API key) at launch.
        if (tools.BindsKnowledgeBases)
        {
            var sources = new Camel.Intel.KnowledgeBaseClient(config).DescribeSources().ToList();
            if (sources.Count > 0)
            {
                var summary = string.Join(Environment.NewLine,
                    sources.Select(s => $"  {s.Name} [{s.Transport}]: {(s.Available ? "available" : "UNAVAILABLE")} ({s.Detail})"));
                Info("Knowledge bases for {Investigation}:{NewLine}{Summary}",
                    tools.InvestigationName, Environment.NewLine, summary);
            }
        }
    }

    public static async Task RunStdioAsync(IConfigurationRoot config, InvestigationType investigation = InvestigationType.DFIR,
        SdkDocMode sdkDocs = SdkDocMode.Resources)
    {
        SdkDocTransport = sdkDocs;
        var builder = Host.CreateEmptyApplicationBuilder(null);
        // One environment per MCP session, created lazily and swept when idle.
        var registry = new SessionRegistry(config);
        builder.Services.AddSingleton(registry);
        builder.Services.AddHostedService<IdleSessionSweeper>();
        builder
            .Logging.AddProvider(loggerProvider)
            .SetMinimumLevel(LogLevel.Trace);

        var mcp = builder.Services.AddMcpServer(o => o.ServerInstructions = SdkDocs.ServerInstructions(sdkDocs));
        if (investigation == InvestigationType.PenTest)
            RegisterAndEnforce(mcp, new PenTestMCPTools(registry), config);
        else
            RegisterAndEnforce(mcp, new DFIRMCPTools(registry), config);
        RegisterResources(mcp, investigation);
        mcp.WithStdioServerTransport();

        var app = builder.Build();
        app.Services.GetRequiredService<IHostApplicationLifetime>().ApplicationStopping.Register(() =>
        {
            registry.Dispose();
            CloseAndFlushAuditLog();   // flush buffered audit events to the per-case files on a clean shutdown
        });

        await app.RunAsync();
    }

    public static async Task RunHttpAsync(IConfigurationRoot config, InvestigationType investigation = InvestigationType.DFIR,
        SdkDocMode sdkDocs = SdkDocMode.Resources, string? authToken = null)
        => await BuildHttpApp(config, investigation, sdkDocs, authToken).RunAsync();

    /// <summary>
    /// Builds the fully-configured HTTP MCP <see cref="WebApplication"/> (DI, CORS, transport, endpoints,
    /// lifecycle) without starting it. <see cref="RunHttpAsync"/> just runs the result; integration tests
    /// host it themselves (e.g. on an ephemeral port) and connect a real MCP client.
    /// </summary>
    public static WebApplication BuildHttpApp(IConfigurationRoot config, InvestigationType investigation = InvestigationType.DFIR,
        SdkDocMode sdkDocs = SdkDocMode.Resources, string? authToken = null)
    {
        SdkDocTransport = sdkDocs;
        var builder = WebApplication.CreateBuilder();
        // One environment per MCP session, created lazily and swept when idle.
        var registry = new SessionRegistry(config);
        builder.Services.AddSingleton(registry);
        builder.Services.AddHostedService<IdleSessionSweeper>();
        builder
            .Logging.ClearProviders()
            .AddProvider(loggerProvider)
            .SetMinimumLevel(LogLevel.Trace);

        // Cross-origin access is DENIED BY DEFAULT. This used to be AllowAnyOrigin "for local/trusted use", which
        // was wrong in a way that is easy to miss: the same-origin policy stops a web page READING a response, not
        // SENDING a request, and CORS is how a server waives that. AllowAnyOrigin waived it for every site on the
        // internet, so any page the investigator opened while the server ran could drive Execute against the case
        // -- and localhost is not a boundary, because a page can reach it too. Reported by Dmitry Sergeev, 2026-12.
        //
        // With no origins allowed, a browser's preflight for an MCP call fails and the real request is never sent:
        // JSON-RPC needs Content-Type: application/json plus Mcp-Session-Id, neither CORS-safelisted, so it cannot
        // fall back to a "simple" request. Non-browser clients (every agent harness) are unaffected -- they send no
        // Origin and CORS does not apply to them.
        //
        // List origins in Server:AllowedOrigins only for a browser-based MCP client you control.
        var allowedOrigins = config.GetSection("Server:AllowedOrigins").Get<string[]>() ?? [];

        // Every HTTP request must carry a bearer token. There is deliberately no way to turn this off: an opt-out
        // is how a server ends up unauthenticated again, and the cost of keeping it on is reading one line off the
        // console (the same bargain Jupyter makes). Supplied by config or environment, else generated per run.
        var token = authToken
            ?? config["Server:AuthToken"]
            ?? Environment.GetEnvironmentVariable("CAMEL_HTTP_TOKEN");
        var tokenWasGenerated = string.IsNullOrWhiteSpace(token);
        if (tokenWasGenerated) token = Convert.ToHexString(RandomNumberGenerator.GetBytes(24)).ToLowerInvariant();
        HttpAuthToken = token;

        var allowedHosts = LoopbackHosts
            .Concat(config.GetSection("Server:AllowedHosts").Get<string[]>() ?? [])
            .ToArray();
        builder.Services.AddCors(options =>
        {
            options.AddPolicy(CorsPolicyName, policy =>
            {
                if (allowedOrigins.Length == 0)
                {
                    // No WithOrigins call at all: the policy matches nothing, so no Access-Control-Allow-Origin is
                    // ever emitted and every cross-origin preflight fails.
                    policy.WithOrigins().AllowAnyHeader().AllowAnyMethod().WithExposedHeaders("Mcp-Session-Id");
                }
                else
                {
                    // Mcp-Session-Id must be exposed so a permitted browser client can read the session id the
                    // server assigns on initialize and echo it back on subsequent requests.
                    policy.WithOrigins(allowedOrigins).AllowAnyHeader().AllowAnyMethod()
                          .WithExposedHeaders("Mcp-Session-Id");
                }
            });
        });

        var mcp = builder.Services.AddMcpServer(o => o.ServerInstructions = SdkDocs.ServerInstructions(sdkDocs));
        if (investigation == InvestigationType.PenTest)
            RegisterAndEnforce(mcp, new PenTestMCPTools(registry), config);
        else
            RegisterAndEnforce(mcp, new DFIRMCPTools(registry), config);
        RegisterResources(mcp, investigation);
        var mcpServices = mcp
            .WithHttpTransport(options =>
            {
                // Use stateful sessions so the Streamable HTTP transport can
                // stream responses and push server-initiated messages back to
                // the client over its SSE (GET) channel. In stateless mode each
                // request gets a fresh context, which disables both of those and
                // is incompatible with the legacy SSE transport below.
                options.Stateless = false;

                // Also map the legacy HTTP+SSE endpoints (GET /sse, POST /message)
                // for older clients that don't support Streamable HTTP yet.
                options.EnableLegacySse = true;
            });

        var app = builder.Build();

        app.UseCors(CorsPolicyName);

        // The gate: Host, then Origin, then bearer token. It sits ahead of MapMcp so it covers the Streamable HTTP
        // endpoint at '/' AND the legacy '/sse' + '/message', which were open in exactly the same way. CORS runs
        // first and answers preflights itself, so an OPTIONS request never reaches here.
        app.Use(async (ctx, next) =>
        {
            // 1. Host. CORS reasons about the ORIGIN a page declares; this refuses the request whatever it
            //    declares, which is what closes DNS rebinding (attacker.example resolving to 127.0.0.1 still
            //    sends "attacker.example" here). Port is ignored -- only the host name is checked.
            var host = ctx.Request.Host.Host;
            if (!allowedHosts.Contains(host, StringComparer.OrdinalIgnoreCase))
            {
                Warn("Refused an HTTP request for Host {Host}: not an allowed host (possible DNS rebinding).", host);
                ctx.Response.StatusCode = StatusCodes.Status403Forbidden;
                return;
            }

            // 2. Origin. A non-browser client sends none, which is fine; a browser that sends one must be listed.
            //    Belt and braces with the CORS policy: this refuses the request outright rather than relying on
            //    the browser to withhold the response from the page.
            var origin = ctx.Request.Headers.Origin.ToString();
            if (!string.IsNullOrEmpty(origin)
                && !allowedOrigins.Contains(origin, StringComparer.OrdinalIgnoreCase))
            {
                Warn("Refused an HTTP request from Origin {Origin}: not in Server:AllowedOrigins.", origin);
                ctx.Response.StatusCode = StatusCodes.Status403Forbidden;
                return;
            }

            // 3. Bearer token, compared in fixed time so the comparison cannot be used as an oracle.
            var header = ctx.Request.Headers.Authorization.ToString();
            const string scheme = "Bearer ";
            var presented = header.StartsWith(scheme, StringComparison.OrdinalIgnoreCase)
                ? header[scheme.Length..].Trim()
                : null;
            // Compared against THIS app's token, captured in the closure -- not the HttpAuthToken static, which
            // holds whichever server was built last and would make two servers in one process validate against
            // each other's credential.
            if (presented is null || !FixedTimeEquals(presented, token!))
            {
                ctx.Response.StatusCode = StatusCodes.Status401Unauthorized;
                ctx.Response.Headers.WWWAuthenticate = "Bearer";
                return;
            }

            await next();
        });

        // Maps the Streamable HTTP endpoints at the root path and, because
        // EnableLegacySse is set above, the legacy "/sse" and "/message" endpoints.
        app.MapMcp();

        // Tear down all session environments (cancel in-flight commands, disconnect SSH) on shutdown.
        app.Lifetime.ApplicationStopping.Register(() => { registry.Dispose(); CloseAndFlushAuditLog(); });

        app.Lifetime.ApplicationStarted.Register(() =>
        {
            var addresses = app.Services
                .GetRequiredService<IServer>()
                .Features
                .Get<IServerAddressesFeature>()?
                .Addresses;

            if (addresses is null || addresses.Count == 0)
            {
                Info("Camel MCP server (HTTP transport) started, but no listening address was reported.");
            }
            else
            {
                foreach (var address in addresses)
                {
                    Info("Camel MCP server listening on {Address} (Streamable HTTP at '/', legacy SSE at '/sse' and '/message').", address);
                }
            }

            // The token goes to the CONSOLE ONLY, never through the logger: Info() also writes the rolling
            // Camel-<date>.log, and a per-run secret does not belong on disk. In HTTP mode stdout is not the
            // protocol channel (that is stdio mode), so writing here is safe.
            Info("HTTP transport requires a bearer token on every request; cross-origin access is denied unless "
                 + "listed in Server:AllowedOrigins. Token printed to the console{Source}.",
                 tokenWasGenerated ? " (generated for this run)" : " (from configuration)");
            Console.WriteLine();
            Console.WriteLine($"  Authorization: Bearer {token}");
            Console.WriteLine();
        });

        return app;
    }
}
