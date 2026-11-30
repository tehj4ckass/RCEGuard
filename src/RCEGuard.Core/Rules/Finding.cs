namespace RCEGuard.Core.Rules;

/// <summary>How serious a finding is.</summary>
public enum Severity
{
    /// <summary>Recorded for later review, not suspicious on its own.</summary>
    Info,

    /// <summary>Unusual; recorded, no alert.</summary>
    Medium,

    /// <summary>Suspicious; the user is alerted.</summary>
    High,

    /// <summary>The client did something it never does; alert and, where configured, terminate.</summary>
    Critical,
}

/// <summary>What the service should do with a finding.</summary>
public enum FindingAction
{
    /// <summary>Write it to the log only.</summary>
    Log,

    /// <summary>Log it and alert the user.</summary>
    Alert,

    /// <summary>Log, alert and terminate the processes in <see cref="Finding.KillTargets"/>.</summary>
    Kill,
}

/// <summary>A process to terminate, identified by pid and the image it must still have.</summary>
/// <param name="ProcessId">Process id from the event.</param>
/// <param name="Image">Full image path from the event; the service only kills if the pid still runs this image.</param>
/// <param name="IncludeDescendants">Also terminate everything the process started.</param>
/// <param name="StartedAt">
/// When the process was created, if the event says so. With it the service can also find what the
/// process left behind after it exited: running programs that name this pid as their parent and
/// were started after this time. Without it nothing is searched, because a pid alone can be reused.
/// </param>
public sealed record KillTarget(int ProcessId, string Image, bool IncludeDescendants, DateTimeOffset? StartedAt = null);

/// <summary>The result of a rule that matched an event.</summary>
public sealed record Finding
{
    /// <summary>Rule id from the concept: R1 ... R9.</summary>
    public required string RuleId { get; init; }

    /// <summary>Severity of the finding.</summary>
    public required Severity Severity { get; init; }

    /// <summary>What the service should do.</summary>
    public required FindingAction Action { get; init; }

    /// <summary>One English sentence for the user.</summary>
    public required string Summary { get; init; }

    /// <summary>Name of the client profile, empty if the event is not tied to a client.</summary>
    public string Profile { get; init; } = string.Empty;

    /// <summary>Image of the process that caused the event.</summary>
    public string Image { get; init; } = string.Empty;

    /// <summary>Pid of the process that caused the event, if known.</summary>
    public int? ProcessId { get; init; }

    /// <summary>What was touched: remote address, file, registry key, module or other process.</summary>
    public string Target { get; init; } = string.Empty;

    /// <summary>Command line, for process events.</summary>
    public string CommandLine { get; init; } = string.Empty;

    /// <summary>One more value of the event where a rule needs it: for R7 the access rights asked for (e.g. 0x1410).</summary>
    public string Detail { get; init; } = string.Empty;

    /// <summary>
    /// For R7: the code that asked for the handle, from Sysmon's CallTrace ("Wow.exe+1a2b3c" or
    /// "UNKNOWN(address)"); empty if the event has no trace. It is part of <see cref="Summary"/>.
    /// </summary>
    public string Caller { get; init; } = string.Empty;

    /// <summary>Processes to terminate when <see cref="Action"/> is <see cref="FindingAction.Kill"/>.</summary>
    public IReadOnlyList<KillTarget> KillTargets { get; init; } = [];

    /// <summary>Time of the event.</summary>
    public DateTimeOffset Time { get; init; }

    /// <summary>Event log record id of the event.</summary>
    public long RecordId { get; init; }
}
