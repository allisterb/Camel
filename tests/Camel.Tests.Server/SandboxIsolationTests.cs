namespace Camel.Tests.Server;

using Jint;
using Jint.Runtime;

using Camel.Environments;
using Camel.Toolkits;

/// <summary>
/// What a code-mode script may reach on the CLR objects bound into the <c>Execute</c> engine.
/// <para>Jint exposes every PUBLIC member of a bound CLR object unless an interop member filter says otherwise,
/// and <see cref="Toolkit"/> carries <c>public readonly AuditEnvironment auditEnvironment</c>. That field is the
/// toolkit's own route to the workstation, so reaching it from script bypasses the whole typed SDK: every tool
/// the toolkits wrap is gated, audited and (for writes) checked against registered evidence, while
/// <c>auditEnvironment.ExecuteCommand*</c> runs an arbitrary command with the investigator's login.</para>
/// <para>These tests assert the CLOSED behaviour. They were written from an external report
/// (Dmitry Sergeev, 2026-12) which identified the gap by reading the code; the first of them is the empirical
/// check the report itself did not run. They fail on any build where the member filter is missing or too broad,
/// which is exactly when they are wanted: the escape matters in STDIO mode too, where untrusted text inside the
/// evidence could steer the model into writing such a script.</para>
/// </summary>
public class SandboxIsolationTests : TestsRuntime
{
    // The SHIPPED options, not a copy: an earlier version of this file rebuilt them by hand, which meant the tests
    // passed without ever exercising the interop filter they exist to pin.
    private static Options ExecuteOptions() => CamelMCPTools.ScriptEngineOptions();

    // A real toolkit over a LOCAL environment: no SSH, and nothing here ever executes a command. The config only
    // resolves the toolkit's tool table (TestsRuntime loads testappsettings.json); the binding is what is under test.
    private static Engine EngineWithToolkit() =>
        new Engine(ExecuteOptions()).SetValue("unix", new UnixToolsToolkit(new LocalEnvironment(), config));

    // Holds an environment the way AuditFileSystemInfo, CamelPenTestToolkitsApi and SessionContext all do: as a
    // PUBLIC property. None of those is reachable from a bound global today, so this stands in for them -- and for
    // the next type that exposes one -- to pin the filter itself rather than the field's visibility.
    private sealed class EnvHolder(AuditEnvironment env)
    {
        public AuditEnvironment Env { get; } = env;
        public string Harmless => "visible";
    }

    [Fact]
    public void Script_CannotReach_TheToolkitsAuditEnvironment()
    {
        var engine = EngineWithToolkit();

        // Undefined, or the member access itself throws. Either is closed; a wrapped object is not.
        var reachable = false;
        try { reachable = !engine.Evaluate("unix.auditEnvironment").IsUndefined(); }
        catch (JavaScriptException) { reachable = false; }

        Assert.False(reachable,
            "unix.auditEnvironment is reachable from script: the raw AuditEnvironment bypasses the typed SDK and "
            + "everything layered on it -- the tool allowlist, platform-capability checks, the PenTest engagement "
            + "scope gate, and the evidence-spoliation guard that toolkit write methods call. (The command itself "
            + "is still recorded: ExecuteCommandAsync calls AuditCommand, so the CLEF trail survives.) Restrict "
            + "Jint interop (Options.Interop.MemberFilter / TypeResolver) or make the field non-public.");
    }

    [Fact]
    public void Script_CannotExecuteAnArbitraryCommand_ThroughTheToolkit()
    {
        var engine = EngineWithToolkit();

        // The shape an escape would take. It must not resolve to something callable. Probed with typeof, and the
        // member access wrapped, so a THROW also counts as closed -- an earlier version of this test asserted only
        // that something threw, which passed on a ReferenceError from its own assertion helper while the escape was
        // in fact wide open.
        string kind;
        try { kind = engine.Evaluate("typeof unix.auditEnvironment.ExecuteCommand").AsString(); }
        catch (JavaScriptException) { kind = "undefined"; }

        Assert.NotEqual("function", kind);
    }

    [Fact]
    public void Script_CannotReach_AnEnvironmentHeldAsAPublicProperty()
    {
        // The filter must close the TYPE, not just the one reported field -- otherwise the next type to expose an
        // environment reopens the hole. Proves the filter works independently of Toolkit.auditEnvironment's
        // visibility, which on its own would make the tests above pass while the filter did nothing.
        var engine = new Engine(ExecuteOptions()).SetValue("holder", new EnvHolder(new LocalEnvironment()));

        var env = "reachable";
        try { env = engine.Evaluate("typeof holder.Env").AsString(); }
        catch (JavaScriptException) { env = "undefined"; }

        Assert.Equal("undefined", env);
        // ...and only that member: the filter must not blind the engine to the rest of the object.
        Assert.Equal("visible", engine.Evaluate("holder.Harmless").AsString());
    }

    [Fact]
    public void Script_StillReaches_TheDocumentedToolkitApi()
    {
        // The filter must not close so far that the SDK itself stops working.
        var engine = EngineWithToolkit();

        Assert.Equal("function", engine.Evaluate("typeof unix.CopyFileAsync").AsString());
    }
}
