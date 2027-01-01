namespace Camel;

using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Linq;
using System.Reflection;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;

using ModelContextProtocol;
using ModelContextProtocol.Server;
using ModelContextProtocol.Protocol;
using Jint;
using Jint.Native;
using Jint.Runtime.Interop;

using Camel.Environments;

public enum TransportType
{
    Stdio = 0,
    Http = 1,
}

/// <summary>
/// Thrown by the JS global <c>exit(message)</c> to unwind the engine and stop the script immediately —
/// throwing is just the most reliable way to halt. The <c>Execute</c> handler treats it as a deliberate early
/// exit: it logs the message and returns it as ordinary output (the result is <em>not</em> flagged as a tool
/// error), distinct from a script fault or an invented-API hallucination.
/// </summary>
public sealed class ExitException(string message) : Exception(message);

public abstract class CamelMCPTools : Runtime
{
   protected CamelMCPTools(SessionRegistry registry)
   {
        this.registry = registry;
        jsoptions = ScriptEngineOptions();
    }

    /// <summary>
    /// The Jint options every <c>Execute</c> engine is built with. Exposed so the isolation tests pin the SHIPPED
    /// policy rather than a copy of it: a test that rebuilds these by hand cannot notice the day one of them is
    /// weakened, which is the only day it matters.
    /// </summary>
    public static Options ScriptEngineOptions()
    {
        var jsoptions = new Options();
        jsoptions.Host.StringCompilationAllowed = false;
        jsoptions.ExperimentalFeatures = ExperimentalFeature.TaskInterop;
        jsoptions.Constraints.PromiseTimeout = TimeSpan.FromHours(24);
        // The typed SDK is the security boundary: every toolkit method enforces the tool allowlist, the platform
        // capability table, the engagement scope gate and the evidence-spoliation guard. Jint exposes every PUBLIC
        // member of a bound CLR object unless told otherwise, and StringCompilationAllowed=false above does NOT
        // help -- it blocks eval/Function, not member access. Without this filter a script steps around all of the
        // above with `<toolkit>.auditEnvironment.ExecuteCommandAsync(...)`: an arbitrary command, sudo included.
        // A fresh TypeResolver rather than mutating the one in place, which may be a shared default.
        // Reported by Dmitry Sergeev, 2026-12. Pinned by SandboxIsolationTests.
        jsoptions.Interop.TypeResolver = new TypeResolver { MemberFilter = IsScriptVisibleMember };
        return jsoptions;
    }

    /// <summary>
    /// Whether a CLR member may be seen by a code-mode script. This is a CAPABILITY cut, not a blocklist of
    /// dangerous method names: it denies any member that hands script a REFERENCE to an audit environment (or to
    /// configuration). The danger is not <c>ExecuteCommandAsync</c> itself -- that is the toolkits' own legitimate
    /// engine -- but a script holding the object it lives on. Cut the references and the methods are unreachable,
    /// including any added later.
    /// <para>Five public members currently hand one out: <c>Toolkit.auditEnvironment</c>,
    /// <c>AuditEnvironment.HostEnvironment</c>, <c>AuditFileSystemInfo.AuditEnvironment</c>,
    /// <c>CamelPenTestToolkitsApi.Environment</c> and
    /// <c>SessionContext.Environment</c>. Only the first two are reachable from a bound global today; filtering by
    /// TYPE rather than by name keeps the other three -- and whatever is added next -- closed by default.</para>
    /// <para>Note that the two reachable handles name DIFFERENT machines, and the escape reached both: verified
    /// against a live session, <c>auditEnvironment</c> ran a command on the SIFT workstation over SSH while
    /// <c>auditEnvironment.HostEnvironment</c> ran one on the machine hosting this MCP server process — the
    /// analyst's own box in the remote-SIFT deployment. (When Camel is installed ON the workstation instead,
    /// <c>auditEnvironment</c> is itself a <c>LocalEnvironment</c> and <c>HostEnvironment</c> is null.)</para>
    /// <para>Array element types and generic arguments are unwrapped, so an <c>AuditEnvironment[]</c> or a
    /// <c>Task&lt;AuditEnvironment&gt;</c> cannot slip past.</para>
    /// </summary>
    static bool IsScriptVisibleMember(MemberInfo member) => member switch
    {
        FieldInfo f => !LeaksHostAccess(f.FieldType),
        PropertyInfo p => !LeaksHostAccess(p.PropertyType),
        MethodInfo m => !LeaksHostAccess(m.ReturnType),
        _ => true,
    };

    /// <summary>Whether <paramref name="type"/> is, wraps, or contains a handle to the host or its configuration.</summary>
    static bool LeaksHostAccess(Type type) =>
        typeof(AuditEnvironment).IsAssignableFrom(type) || typeof(IConfiguration).IsAssignableFrom(type)
        || (type.IsArray && LeaksHostAccess(type.GetElementType()!))
        || (type.IsGenericType && type.GetGenericArguments().Any(LeaksHostAccess));

    [McpServerTool(Name = "SetCaseId"), Description(
        "Set the case identifier for this session's audit trail. Call this ONCE at the start of an investigation " +
        "with a short, human-readable case id (e.g. 'srl-2018-rd01'). Every subsequent Execute tool " +
        "execution in this session is recorded in a per-case audit log file named for this id (audit-<caseId>.clef), " +
        "so findings can be traced to the exact tool executions that produced them. One case per session; call " +
        "again to switch cases. Returns the case id that was set.")]
    public string SetCaseId(string caseId, RequestContext<CallToolRequestParams> context)
    {
        var session = registry.GetOrCreate(SessionId(context.Server));
        var previous = session.CaseId;
        session.CaseId = string.IsNullOrWhiteSpace(caseId) ? session.SessionId : caseId.Trim();
        // Record the case association in the (new) case's audit file so the switch itself is auditable.
        using (PushAuditProperty("CaseId", session.CaseId))
            AuditEvent("case", "Case id set to {CaseId} (was {Previous}) for session {SessionId}",
                session.CaseId, previous, session.SessionId);
        return $"Case id set to '{session.CaseId}' for this session. Audit trail file: audit-{session.CaseId}.clef";
    }

    [McpServerTool(Name = "EnsurePasswordlessSudo"), Description(
        "Provisioning action (SSH platforms only): make the login user able to run 'sudo' without a password so " +
        "the privileged tools (nmap SYN/OS scans, packet capture, mounts, ...) work over the non-interactive SSH " +
        "channel. This writes a visudo-validated /etc/sudoers.d/<user>-camel NOPASSWD drop-in - a PERSISTENT, " +
        "security-relevant change to the target host - so run it ONLY deliberately, on a workstation you own/control " +
        "(e.g. a dedicated Kali or SIFT box), never automatically. Idempotent: a no-op when passwordless sudo " +
        "already works. The login password is fed to sudo over an interactive stream and never appears on a command " +
        "line or in the audit trail. Returns a summary of what it did.")]
    public async Task<string> EnsurePasswordlessSudo(RequestContext<CallToolRequestParams> context)
    {
        var session = registry.GetOrCreate(SessionId(context.Server));
        var result = await session.Environment.EnsurePasswordlessSudoAsync();
        // Record the provisioning outcome in the case audit trail (the message carries no password).
        using (PushAuditProperty("CaseId", session.CaseId))
            AuditEvent("information", "EnsurePasswordlessSudo: success={Success} changed={Changed} {Message}",
                result.Success, result.Changed, result.Message);
        return result.Message;
    }



    // A [Description] is a compile-time constant, so it cannot name the per-session SDK transport. It therefore
    // states the read-first RULE without naming a location, and the server's instructions (built from
    // --sdk-docs, see SdkDocs.ServerInstructions) say where the reference is. That way a Files-mode or
    // Inline-mode agent is never ordered here to read a camel://sdk/* resource its harness cannot reach.
    [McpServerTool(Name = "Execute"), Description(
        "Execute JavaScript code against the Camel API (toolkits + workflows + anomaly engine). " +
        "Before writing any script you MUST read the Camel SDK reference, whose location for this session is " +
        "given in this server's instructions: first the map — the execution model plus the complete inventory of " +
        "every object, method and returned model type, grouped by subject area — then, for each area your task " +
        "touches, that area's method detail AND its schema; without the schema you cannot read results " +
        "correctly. Call ONLY methods listed in the inventory, and access ONLY object properties listed in that " +
        "area's schema; do not invent methods or properties that are not documented there.")]
    public async Task<CallToolResult> Execute(
        string script,
        RequestContext<CallToolRequestParams> context,
        IProgress<ProgressNotificationValue> progress,
        CancellationToken cancellationToken)
    {
        // Each MCP session gets its own environment/API (its own SSH connection); resolve it by session id.
        // The RequestContext is injected by the SDK per request; context.Server carries the session id.
        // progress + cancellationToken are injected by the SDK: progress sends notifications/progress to the
        // client (a no-op when it sent no progress token); cancellationToken trips when the client aborts the call.
        var sessioid = SessionId(context.Server);
        var session = registry.GetOrCreate(sessioid);

        // Open the audit scope for this code-mode call: every tool execution it drives is recorded in the case's
        // audit file tagged with this CaseId and a unique ExecutionId, which is returned to the agent so its
        // report can cite it and a judge can trace any finding back to the exact command. The scopes must bracket
        // the whole run so the properties flow across the async boundary into the command-execution events.
        var executionId = Guid.NewGuid().ToString("N")[..8];
        using var _case = PushAuditProperty("CaseId", session.CaseId);
        using var _exec = PushAuditProperty("ExecutionId", executionId);

        StringBuilder output = new StringBuilder();
        // exit(msg) lets a script bail out immediately: it throws ExitException to unwind the engine, and the flag
        // (set synchronously before the throw) tells the catch block this was an intentional exit — robust even if
        // Jint wraps the CLR exception as a promise rejection so the type is not preserved.
        bool exitRequested = false;
        string? exitMessage = null;
        var jsinterp = new Engine(jsoptions)
          .SetValue("log", new Action<string>((s) => output.AppendLine(s)))
          .SetValue("error", new Action<string>((s) => output.AppendLine("Error: " + s)))
          // Stop the script now and return its message to the agent as ordinary output (not a tool error).
          .SetValue("exit", new Action<string>((s) => { exitMessage = s; exitRequested = true; throw new ExitException(s); }))
          // auditInfo/auditError additionally record the line in the per-case audit log (CLEF) as an
          // information/error event, so agent-surfaced output survives in the trail, not just the response.
          .SetValue("auditInfo", new Action<string>((s) => AuditInfo(s, output)))
          .SetValue("auditError", new Action<string>((s) => AuditError(s, output)))
          // auditFinding stages a structured forensic finding (observation/interpretation/confidence + the
          // execution ids that prove it) as a `finding` event; auditReviewRec marks a high-consequence decision
          // a human should review as a `human-judgement-recommended` event. Both also echo to the response.
          .SetValue("auditFinding", new Action<string, string, string, string>(
              (observation, interpretation, confidence, evidenceExecutionIds) =>
                  AuditFinding(observation, interpretation, confidence, evidenceExecutionIds, output)))
          // auditVulnerability stages a pen-test vulnerability finding as a `vulnerability` event carrying the
          // severity/CVSS/affected-asset/remediation/references the report card and Findings section need (the
          // red counterpart of auditFinding, whose observation/interpretation/confidence can't carry those). Red
          // sessions call it; a DFIR session simply never does.
          .SetValue("auditVulnerability", new Action<string, string, string, string, string, string, string, string>(
              (title, severity, cvss, affectedAsset, description, remediation, references, evidenceExecutionIds) =>
                  AuditVulnerability(title, severity, cvss, affectedAsset, description, remediation, references, evidenceExecutionIds, output)))
          .SetValue("auditReviewRec", new Action<string>((s) => AuditReviewRec(s, output)))
          // IR-accuracy events: auditFalsePositive (a lead checked and rejected as benign), auditMissingEvidence
          // (a gap — absent/cleared/disabled logs), auditHallucination (the agent caught itself inventing an
          // artifact/method/field). Surfacing these in the trail is positive evidence of investigative rigour.
          .SetValue("auditFalsePositive", new Action<string>((s) => AuditFalsePositive(s, output)))
          .SetValue("auditMissingEvidence", new Action<string>((s) => AuditMissingEvidence(s, output)))
          .SetValue("auditHallucination", new Action<string>((s) => AuditHallucination(s, output)))
          // Per-session storage: a string-keyed bag that persists between Execute calls, so a script can cache an
          // expensive result (e.g. Session["mft"] = await Timeline.PsortAsync(...)) and reuse it later instead of
          // recomputing it. The same dictionary instance is bound on every call for this session.
          .SetValue("Session", session.Storage);

        // table(rows) / table(headers, rows) — bound as a RAW-ARGUMENT function rather than a typed CLR delegate
        // (Action<string[], object[][]>). Jint converts arguments for a typed delegate before the call, and those
        // conversion failures are HOST errors a script cannot catch: `table([{a:1},{a:2}])` died on "No valid
        // constructors found for type System.String" and `table(model.Items)` on "Object must implement
        // IConvertible", the latter aborting the whole Execute past a try/catch (agent finding B-2). Since the
        // natural call — "print this array of records" — was exactly the failing one, the shaping now happens here
        // and every misuse becomes a diagnosable line of output instead of a dead script.
        jsinterp.SetValue("table", new ClrFunction(jsinterp, "table", (_, args) =>
        {
            output.AppendLine(RenderTable(args));
            return JsValue.Undefined;
        }));

        // Bind the investigation-domain globals: the toolkits/workflows (and, for DFIR, the anomaly engine) the
        // script can call. This is the ONLY part of the engine that differs between the DFIR and pen-test servers
        // — everything above is shared — so each CamelMCPTools subclass supplies its own set here.
        BindDomainGlobals(jsinterp, session, script);

        // Mark the session busy for the duration of the call so the idle sweeper can't dispose its SSH
        // environment out from under a long-running analysis (LastAccess is only stamped at call start).
        session.EnterCall();
        // If the client aborts the call (its timeout fires, or the user cancels), promptly cancel the session's
        // in-flight SSH command(s). Jint only observes its cancellation token at a JS/await boundary, so without
        // this a blocked command (e.g. reading a multi-GB tool output) would keep running for minutes after the
        // client has gone. CancelExecutions swaps in a fresh token source, so the session stays usable afterwards.
        using var cancelReg = cancellationToken.Register(() =>
        {
            try { session.Environment.CancelExecutions(); } catch { /* best-effort */ }
        });
        var auditSw = Stopwatch.StartNew();
        AuditExecution("started", script);   // records the exact code this execution ran, under the case file

        // Builds the result for an exit() call. This is a deliberate early exit, not a tool failure — the
        // throw is just the most reliable way to unwind the engine — so the result is NOT flagged IsError; the
        // message is appended to the output the agent receives and recorded in the trail.
        CallToolResult BuildExitResult()
        {
            var exitText = exitMessage ?? "";
            AuditEvent("execution", "{Message}", "exit: " + exitText);
            AuditExecution("exited", success: true, durationMs: auditSw.ElapsedMilliseconds);
            if (exitText.Length > 0) output.AppendLine(exitText);
            return new CallToolResult
            {
                Content = [new TextContentBlock { Text = output.ToString() }, ExecutionBlock(executionId, session.CaseId)],
            };
        }

        try
        {
            // Wrap in an async IIFE so scripts can `await` async toolkit methods: top-level await isn't allowed
            // in a plain Jint script, and modules can't drive a CLR-task top-level await synchronously. The
            // surrounding newlines guard against a trailing line comment swallowing the closer. ExecuteAsync
            // drains the awaited CLR tasks before returning; purely synchronous scripts run unchanged. The
            // cancellationToken lets Jint stop awaiting promises if the client aborts the request.
            var exec = jsinterp.ExecuteAsync($"(async () => {{\n{script}\n}})();", source: null, cancellationToken);

            // Heartbeat: a code-mode analysis can run for many minutes (super-timeline builds, multi-GB memory
            // triage). With no traffic on the response stream the MCP client's per-call idle timeout fires and it
            // aborts the request ("transport dropped mid-call; response was lost"). Emitting a progress
            // notification every HeartbeatInterval resets that client-side timer for the duration of the work.
            await RunWithHeartbeatAsync(exec, progress, HeartbeatInterval, cancellationToken);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            // The client aborted the call; the response channel is already gone, so there is nothing to return.
            AuditExecution("cancelled", success: false, durationMs: auditSw.ElapsedMilliseconds);
            throw;
        }
        catch (Exception) when (exitRequested)
        {
            // exit(msg) was called: a deliberate early exit, not a fault — return its message as normal output.
            return BuildExitResult();
        }
        catch (Exception ex)
        {
            AuditExecution("failed", success: false, durationMs: auditSw.ElapsedMilliseconds);
            // Errors surface as JavaScriptException (synchronous throw) or, via the async IIFE, as
            // PromiseRejectedException; both carry the script-level error text in their message.
            var jsex = ex as Jint.Runtime.JavaScriptException
                       ?? ex.InnerException as Jint.Runtime.JavaScriptException;
            var jsErrorText = jsex?.Message
                ?? (ex is Jint.Runtime.PromiseRejectedException ? ex.Message : null);
            var message = jsErrorText is not null
                ? $"JavaScript error: {jsErrorText}"
                : $"Error executing script: {ex.Message}";

            // A script that names a non-existent toolkit/workflow object or method is evidence the model invented
            // part of the Camel API — a hallucination, not a logic bug. Record it as a `hallucination` event and
            // nudge the agent back to the documented SDK so the failure becomes self-correcting (criteria 1 & 2).
            if (ClassifyHallucination(jsErrorText) is string halluReason)
            {
                AuditEvent("hallucination", "{Message}", halluReason);
                // Point the correction at the transport this session's agent can actually read, for the same
                // reason the tool description no longer names one.
                message += $"{Environment.NewLine}[possible hallucination] {halluReason}. Only objects and methods "
                         + "in the SDK inventory exist — re-read the map and the area's own reference, and do not "
                         + $"invent APIs. The reference is {SdkDocs.ReferenceLocation(CamelMCPServer.SdkDocTransport)}";
            }

            // Include anything written via log()/error() before the failure for context.
            if (output.Length > 0)
            {
                message = output.ToString() + Environment.NewLine + message;
            }

            return new CallToolResult
            {
                IsError = true,
                Content = [new TextContentBlock { Text = message }, ExecutionBlock(executionId, session.CaseId)],
            };
        }
        finally
        {
            // Clears the busy flag and re-stamps LastAccess, so the idle window starts when the call ends.
            session.LeaveCall();
        }

        // Defensive: if a script managed to catch the exit throw (e.g. wrapped it in try/catch) yet reached
        // the end, still honour the intent and return an exit result rather than a silent success.
        if (exitRequested) return BuildExitResult();

        AuditExecution("completed", success: true, durationMs: auditSw.ElapsedMilliseconds);
        return new CallToolResult
        {
            Content = [new TextContentBlock { Text = output.ToString() }, ExecutionBlock(executionId, session.CaseId)],
        };
    }

    /// <summary>
    /// Binds the investigation-domain globals (the toolkits, workflows, and any domain compute engines a script
    /// may call) into the code-mode <paramref name="jsinterp"/> engine for one <see cref="Execute"/> call —
    /// invoked after the shared globals (log/error/exit/audit*/table/Session) are bound. <paramref name="script"/>
    /// is the code about to run, so an implementation can bind a toolkit only when the script names it.
    /// </summary>
    protected abstract void BindDomainGlobals(Engine jsinterp, SessionContext session, string script);

    /// <summary>The config-section names of the toolkits this server binds (e.g. "Scanning", "DiskAnalysis").
    /// Used by the launch-time capability check to report which toolkits have runnable tools on the active
    /// platform — without constructing any toolkit (so the check never triggers tool provisioning).</summary>
    protected abstract IReadOnlyList<string> PlatformToolkitSections { get; }

    /// <summary>Human label for this investigation ("DFIR" / "PenTest"), used in capability-check messages.</summary>
    public abstract string InvestigationName { get; }

    /// <summary>True when this server binds the external knowledge-base facades (intelligence sources), so the
    /// launch capability check should also report their availability. False by default (DFIR binds none yet).</summary>
    public virtual bool BindsKnowledgeBases => false;

    /// <summary>
    /// Launch-time platform capability report for this server's toolkits, computed from config (see
    /// <see cref="Camel.Toolkits.PlatformCapability"/>). The host uses it to refuse startup when no toolkit has
    /// any tool on the active platform, and to warn on a partial (degraded) combo.
    /// </summary>
    public Camel.Toolkits.PlatformCapabilityReport CheckCapabilities(IConfigurationRoot config) =>
        Camel.Toolkits.PlatformCapability.Check(config, PlatformToolkitSections);

    // Pass the agent's text as a {Message} parameter, never as the template itself: script output can contain
    // '{' (e.g. JSON.stringify), which Serilog would otherwise try to parse as a property token.
    protected void AuditInfo(string text, StringBuilder output)
    {
        AuditEvent("information", "{Message}", text);
        output.AppendLine(text);
    }

    protected void AuditError(string text, StringBuilder output)
    {
        AuditEvent("error", "{Message}", text);
        output.AppendLine(text);
    }

    /// <summary>
    /// Records a structured forensic finding to the per-case audit trail as a <c>finding</c> event — observation
    /// and interpretation kept as distinct fields (forcing the agent to separate fact from inference), with the
    /// confidence level and the <c>execution</c> ids that prove it. Also echoes a one-line summary to the response.
    /// </summary>
    protected void AuditFinding(string observation, string interpretation, string confidence, string evidenceExecutionIds, StringBuilder output)
    {
        AuditEvent("finding",
            "FINDING [{Confidence}] {Observation} => {Interpretation} (evidence: {EvidenceExecutionIds})",
            confidence, observation, interpretation, evidenceExecutionIds);
        output.AppendLine($"[finding {confidence}] {observation} => {interpretation} (evidence: {evidenceExecutionIds})");
    }

    /// <summary>
    /// Records a pen-test vulnerability finding to the per-case audit trail as a <c>vulnerability</c> event — the
    /// red counterpart of <see cref="AuditFinding"/>, carrying the fields a pen-test report requires per finding
    /// (Basta/OSSTMM/PTES): title, normalized severity, CVSS base score, affected asset, description, remediation,
    /// references (CVE / NIST 800-53), and the <c>execution</c> ids that prove it. Feeds the report's severity
    /// "report card" and the ranked Technical Findings section. Also echoes a one-line summary to the response.
    /// </summary>
    protected void AuditVulnerability(string title, string severity, string cvss, string affectedAsset,
        string description, string remediation, string references, string evidenceExecutionIds, StringBuilder output)
    {
        AuditEvent("vulnerability",
            "VULN [{Severity}] (CVSS {Cvss}) {Title} on {AffectedAsset}: {Description} | remediation: {Remediation} " +
            "| refs: {References} (evidence: {EvidenceExecutionIds})",
            severity, cvss, title, affectedAsset, description, remediation, references, evidenceExecutionIds);
        output.AppendLine($"[vulnerability {severity}{(cvss.Length > 0 ? $" CVSS {cvss}" : "")}] {title} on {affectedAsset} (evidence: {evidenceExecutionIds})");
    }

    /// <summary>
    /// Flags a high-consequence conclusion (root cause, attribution, scope, exfiltration, insider, ruling-out)
    /// as a <c>human-judgement-recommended</c> event so a reviewer can grep the trail straight to the decision
    /// points the agent reached autonomously. The run does not stop; it presents candidates and continues.
    /// </summary>
    protected void AuditReviewRec(string reason, StringBuilder output)
    {
        AuditEvent("human-judgement-recommended", "{Message}", reason);
        output.AppendLine($"[human-judgement-recommended] {reason}");
    }

    /// <summary>Records a lead that was checked and rejected as benign as a <c>false-positive</c> event.</summary>
    protected void AuditFalsePositive(string text, StringBuilder output)
    {
        AuditEvent("false-positive", "{Message}", text);
        output.AppendLine(text);
    }

    /// <summary>Records an evidentiary gap (absent/cleared/disabled logs, unavailable artifact) as a
    /// <c>missing-evidence</c> event — "no evidence found", not "did not happen".</summary>
    protected void AuditMissingEvidence(string text, StringBuilder output)
    {
        AuditEvent("missing-evidence", "{Message}", text);
        output.AppendLine(text);
    }

    /// <summary>Records that the agent caught itself inventing an artifact, method, or field as a
    /// <c>hallucination</c> event. The server also emits this automatically on a script error that names a
    /// non-existent toolkit/workflow (see <see cref="ClassifyHallucination"/>).</summary>
    protected void AuditHallucination(string text, StringBuilder output)
    {
        AuditEvent("hallucination", "{Message}", text);
        output.AppendLine(text);
    }

    /// <summary>
    /// Heuristically classifies a Jint error message as a probable Camel-API hallucination — the agent invented a
    /// global or a method that the SDK does not define — so the catch in <see cref="Execute"/> can record a
    /// <c>hallucination</c> event and nudge the agent back to the documented surface. Two shapes are recognized:
    /// <list type="bullet">
    /// <item>an invented <b>method</b>, which Jint reports generically as <c>Property 'Name' of object is not a
    /// function</c> (it does not name the receiving object). Camel SDK methods are PascalCase by convention, while
    /// JavaScript built-ins and a script's own helpers are camelCase, so a PascalCase missing method is almost
    /// always an invented SDK call — on a toolkit/workflow global OR on a value one returned (a <c>HostScan</c>, an
    /// <c>MsfModuleContext</c>, a session, …). This is what catches e.g. <c>m.Frobnicate()</c> on the fluent
    /// Metasploit context, unifying it with the global case (a hallucinated option <i>name</i> does not throw, so it
    /// is handled separately by the toolkit's option-warnings).</item>
    /// <item>an invented <b>global object</b>, reported as <c>&lt;Name&gt; is not defined</c>; scoped to
    /// <c>*Toolkit</c>/<c>*Workflow</c> names so an ordinary undeclared-variable typo is not misfiled.</item>
    /// </list>
    /// Returns a human-readable reason, or <c>null</c> when the error is not hallucination-shaped.
    /// </summary>
    static string? ClassifyHallucination(string? jsErrorMessage)
    {
        if (string.IsNullOrEmpty(jsErrorMessage)) return null;

        // Invented method: PascalCase missing member => an invented SDK method (camelCase => JS builtin / own code).
        if (NotAFunctionRegex.Match(jsErrorMessage) is { Success: true } m
            && m.Groups[1].Value is { Length: > 0 } method && char.IsUpper(method[0]))
            return $"called a method that does not exist on a Camel SDK object ({jsErrorMessage})";

        // Invented global: scope to *Toolkit/*Workflow so a script's own undeclared-variable typo is not misfiled.
        if ((jsErrorMessage.Contains("Toolkit", StringComparison.Ordinal) || jsErrorMessage.Contains("Workflow", StringComparison.Ordinal))
            && jsErrorMessage.Contains("is not defined", StringComparison.OrdinalIgnoreCase))
            return $"referenced a toolkit/workflow that does not exist ({jsErrorMessage})";

        return null;
    }

    // Jint's message for calling a non-existent member: "Property 'Name' of object is not a function".
    static readonly Regex NotAFunctionRegex = new(@"Property '([^']+)' of object is not a function", RegexOptions.Compiled);

    /// <summary>
    /// The audit-handle block appended to every <c>Execute</c> result: the case id and this call's
    /// execution id. The agent cites these in its report so a judge can grep the per-case audit file
    /// (<c>audit-&lt;CaseId&gt;.clef</c>) for the execution and see exactly which tool executions produced a finding.
    /// </summary>
    static TextContentBlock ExecutionBlock(string executionId, string caseId) =>
        new() { Text = $"\n[audit] case={caseId} execution={executionId}" };

    /// <summary>
    /// Awaits <paramref name="work"/> while emitting a progress notification every <see cref="HeartbeatInterval"/>
    /// so a long-running tool call keeps resetting the MCP client's idle timeout (otherwise the client aborts the
    /// request mid-call). Returns when the work completes (re-throwing any error it produced); throws
    /// <see cref="OperationCanceledException"/> if the client cancels first.
    /// </summary>
    internal static async Task RunWithHeartbeatAsync(Task work, IProgress<ProgressNotificationValue> progress, TimeSpan interval, CancellationToken ct)
    {
        var sw = Stopwatch.StartNew();
        float tick = 0;
        while (true)
        {
            // Cancel the pending delay as soon as the work finishes so we don't leak a timer per heartbeat.
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct);
            var delay = Task.Delay(interval, linked.Token);
            if (await Task.WhenAny(work, delay).ConfigureAwait(false) == work)
            {
                linked.Cancel();
                await work.ConfigureAwait(false);   // observe the result / surface the script exception
                return;
            }
            // The delay won the race: either the interval elapsed (emit a heartbeat) or the caller cancelled —
            // in which case the delay completed as cancelled and we must surface that rather than tick again.
            ct.ThrowIfCancellationRequested();
            progress.Report(new ProgressNotificationValue
            {
                Progress = ++tick,
                Message = $"Camel: executing… ({sw.Elapsed.TotalSeconds:F0}s elapsed)",
            });
        }
    }

    // How often to send a keep-alive progress notification while a script runs. Comfortably under typical MCP
    // client per-call idle timeouts (tens of seconds to minutes) so a multi-minute analysis is never aborted.
    static readonly TimeSpan HeartbeatInterval = TimeSpan.FromSeconds(20);

    // Stdio (and any transport that doesn't assign one) yields a null/empty session id; bucket those under "default".
    protected static string SessionId(McpServer server) => string.IsNullOrEmpty(server.SessionId) ? "default" : server.SessionId;

    /// <summary>
    /// Shapes the arguments of a JS <c>table(...)</c> call into headers + rows, then renders the grid. Accepts the
    /// three shapes an agent naturally writes, in order of how often it wants them:
    /// <list type="bullet">
    /// <item><c>table(records)</c> — an array of objects (JS literals OR SDK model instances): the columns are the
    /// property names, in first-seen order. This is the "print this array of findings/ports/techs" case.</item>
    /// <item><c>table(headers, rows)</c> — explicit column titles; each row may be an array of cells, or a record
    /// projected by those titles (matched exactly, then case-insensitively).</item>
    /// <item><c>table(values)</c> — an array of scalars: one row each, single <c>value</c> column.</item>
    /// </list>
    /// Everything is read through <see cref="JsValue.ToObject"/>, which unwraps a JS array to <c>object[]</c>, a JS
    /// object to a string-keyed dictionary and a wrapped SDK model to the CLR instance itself — so a model array and
    /// an array of literals take the same path. Malformed input RETURNS a diagnostic string; it never throws, because
    /// an output helper must not be able to kill an analysis script.
    /// </summary>
    internal static string RenderTable(JsValue[] args)
    {
        if (args.Length == 0 || args[0].IsNull() || args[0].IsUndefined()) return "(empty table)";

        // Two arguments = explicit headers, unless the first is itself the record array (a caller passing rows plus
        // some other value): headers must be a flat list of scalars.
        var first = args[0].ToObject();
        var headerNames = args.Length >= 2 && Rows(first) is { } maybe && maybe.All(v => Record(v) is null && Cells(v) is null)
            ? maybe.Select(CellText).ToArray()
            : null;
        var rowsValue = headerNames is not null ? args[1].ToObject() : first;

        if (Rows(rowsValue) is not { } rows)
            return $"(table: expected an array of rows, got {Describe(rowsValue)} — pass an array of objects, " +
                   "an array of arrays, or table(headers, rows))";

        var rowList = rows.ToList();
        if (rowList.Count == 0) return "(empty table)";

        // Derive the columns from the records themselves when the caller did not name them.
        var columns = headerNames?.ToList() ?? [];
        if (headerNames is null)
        {
            foreach (var row in rowList)
                foreach (var name in Record(row)?.Keys ?? [])
                    if (!columns.Contains(name, StringComparer.Ordinal)) columns.Add(name);
            if (columns.Count == 0) columns.Add("value");      // an array of scalars: one column, one row each
        }

        var grid = rowList.Select(row => Record(row) is { } record
                ? columns.Select(c => CellText(Lookup(record, c))).ToArray<object?>()
                : Cells(row) is { } cells ? cells.Select(CellText).ToArray<object?>()
                : [CellText(row)])
            .ToArray();
        return RenderAsciiTable(columns.ToArray(), grid);

        // The rows of a table: any enumerable that is not itself a single record or a string.
        static IEnumerable<object?>? Rows(object? v) => v switch
        {
            null or string => null,
            IDictionary<string, object?> => null,
            System.Collections.IEnumerable e => e.Cast<object?>(),
            _ => null,
        };

        // A row's cells when the row is an array (not a record).
        static IEnumerable<object?>? Cells(object? v) =>
            v is not string and not IDictionary<string, object?> and System.Collections.IEnumerable e ? e.Cast<object?>() : null;

        // A row as a column->value map: a JS object literal (dictionary) or an SDK model instance (properties).
        static IReadOnlyDictionary<string, object?>? Record(object? v)
        {
            if (v is IDictionary<string, object?> dict) return dict.AsReadOnly();
            if (v is null || v is string || v is System.Collections.IEnumerable || v.GetType().IsPrimitive
                || v is decimal or DateTime or DateTimeOffset or TimeSpan or Guid or Enum) return null;
            var map = new Dictionary<string, object?>(StringComparer.Ordinal);
            foreach (var p in v.GetType().GetProperties(BindingFlags.Public | BindingFlags.Instance))
            {
                if (p.GetIndexParameters().Length > 0) continue;
                try { map[p.Name] = p.GetValue(v); } catch { map[p.Name] = ""; }
            }
            return map.Count > 0 ? map : null;
        }

        static object? Lookup(IReadOnlyDictionary<string, object?> record, string column) =>
            record.TryGetValue(column, out var v) ? v
            : record.FirstOrDefault(kv => string.Equals(kv.Key, column, StringComparison.OrdinalIgnoreCase)).Value;

        // A cell's display text. A nested collection is summarised inline rather than printed as a type name.
        static string CellText(object? v) => v switch
        {
            null => "",
            bool b => b ? "true" : "false",
            string s => s,
            IFormattable f => f.ToString(null, System.Globalization.CultureInfo.InvariantCulture),
            System.Collections.IEnumerable e => string.Join(", ", e.Cast<object?>().Take(5).Select(CellText)),
            _ => v.ToString() ?? "",
        };

        static string Describe(object? v) => v is null ? "null" : v is string s ? $"the string \"{s}\"" : v.GetType().Name;
    }

    /// <summary>
    /// Renders the JS <c>table(headers, rows)</c> call as a fixed-width ASCII grid (psql/GitHub style) for the
    /// script's text output. <paramref name="headers"/> are the column titles; <paramref name="rows"/> is a jagged
    /// array of cell values (Jint marshals JS strings/numbers/bools/null). Columns are sized to the widest cell,
    /// cells are left-aligned, and short/long rows are padded/extended so the grid stays rectangular.
    /// </summary>
    internal static string RenderAsciiTable(string[]? headers, object[][]? rows)
    {
        headers ??= [];
        rows ??= [];

        // Column count spans the header and the widest row (ragged rows are tolerated).
        int cols = headers.Length;
        foreach (var r in rows) cols = Math.Max(cols, r?.Length ?? 0);
        if (cols == 0) return "(empty table)";

        // Stringify every cell up front (header row first), normalising control chars so they can't break the grid.
        string[] Header() => Array.ConvertAll(Pad(headers, cols), Cell);
        var grid = new List<string[]> { Header() };
        grid.AddRange(rows.Select(r => Array.ConvertAll(Pad(r ?? [], cols), Cell)));

        // Width of each column = widest cell in it.
        var widths = new int[cols];
        foreach (var row in grid)
            for (int c = 0; c < cols; c++)
                widths[c] = Math.Max(widths[c], row[c].Length);

        string separator = "+" + string.Join("+", widths.Select(w => new string('-', w + 2))) + "+";
        string Line(string[] row) =>
            "| " + string.Join(" | ", row.Select((c, i) => c.PadRight(widths[i]))) + " |";

        var sb = new StringBuilder();
        sb.AppendLine(separator);
        sb.AppendLine(Line(grid[0]));     // header
        sb.AppendLine(separator);
        for (int i = 1; i < grid.Count; i++) sb.AppendLine(Line(grid[i]));
        sb.Append(separator);
        return sb.ToString();

        // Pad/extend a row to exactly `cols` entries so every grid row is rectangular.
        static object?[] Pad(object?[] row, int cols)
        {
            if (row.Length == cols) return row;
            var padded = new object?[cols];
            Array.Copy(row, padded, Math.Min(row.Length, cols));
            return padded;
        }

        // One cell -> its display string. Numbers/bools use invariant formatting; null -> empty; control chars -> spaces.
        static string Cell(object? v)
        {
            string s = v switch
            {
                null => "",
                bool b => b ? "true" : "false",
                string str => str,
                IFormattable f => f.ToString(null, System.Globalization.CultureInfo.InvariantCulture),
                _ => v.ToString() ?? "",
            };
            return s.Replace('\r', ' ').Replace('\n', ' ').Replace('\t', ' ');
        }
    }

    protected readonly SessionRegistry registry;
    // protected so an investigation subclass can customize interop (e.g. PenTest installs a WrapObjectHandler for
    // the fluent Metasploit context's datastore-as-properties sugar).
    protected readonly Options jsoptions;
}

