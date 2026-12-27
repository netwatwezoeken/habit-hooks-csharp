#!/usr/bin/env -S dotnet --
#:property EnableTrimAnalyzer=false
#:property EnableAotAnalyzer=false
#:property JsonSerializerIsReflectionEnabledByDefault=true
#:property NoWarn=CS8600;CS8629
// roslyn-findings.cs
//
// Single-file C# program that transforms `dotnet format --report` output
// into a Habit Hooks findings array, per docs/sensor-interface.spec.md.
//
// Usage:
//   dotnet roslyn-findings.cs -- <files...> --mappings <path-to-mappings.json>
//
// Behaviour:
//   * Runs `dotnet format --verify-no-changes --severity hidden --report <tmp>`
//   * Reads the report JSON and the mappings file
//   * Filters to only diagnostics in the given files
//   * Groups by Smell — every DiagnosticId that maps to the same smell is
//     folded into one finding (the spec: "one finding names one smell and
//     lists everywhere it occurs").
//   * issues[].key / details.file -> the file path as the tool reports it.
//     The runner anchors it to the project automatically.
//   * details carries file / line / column / message / source, where source is
//     "roslyn:<DiagnosticId>" so per-ID provenance survives the merge.
//   * A smell with no matching occurrences is omitted; a clean run emits [].
//   * `language` is not emitted — the runner stamps it from the plugin config.

using System.Diagnostics;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

// ─── Argument parsing ──────────────────────────────────────────────────────────

var files = new List<string>();
string? mappingsPath = null;

for (int i = 0; i < args.Length; i++)
{
    if (args[i] == "--mappings")
    {
        if (i + 1 >= args.Length)
        {
            Console.Error.WriteLine("Error: --mappings requires a path argument.");
            return 1;
        }
        mappingsPath = args[++i];
    }
    else
    {
        files.Add(args[i]);
    }
}

if (files.Count == 0)
{
    Console.Error.WriteLine("Usage: roslyn-findings <files...> --mappings <path>");
    return 1;
}

if (mappingsPath == null || !File.Exists(mappingsPath))
{
    Console.Error.WriteLine($"Error: mappings file not found: {mappingsPath}");
    return 1;
}

// ─── Run dotnet format ─────────────────────────────────────────────────────────

var reportPath = Path.Combine(Path.GetTempPath(), $"roslyn-report-{Guid.NewGuid():N}.json");

try
{
    var psi = new ProcessStartInfo
    {
        FileName = "dotnet",
        ArgumentList = { "format", "--verify-no-changes", "--severity", "hidden", "--report", reportPath },
        RedirectStandardOutput = true,
        RedirectStandardError = true,
    };

    using var proc = Process.Start(psi);
    if (proc == null)
    {
        Console.Error.WriteLine("Error: failed to start dotnet format.");
        return 1;
    }

    var stderr = await proc.StandardError.ReadToEndAsync();
    await proc.WaitForExitAsync();

    // dotnet format exits non-zero when changes are found (that's the whole point).
    // We only care about the report file, so ignore the exit code.
    if (!File.Exists(reportPath))
    {
        Console.Error.WriteLine($"Error: report file not created. stderr: {stderr}");
        return 1;
    }
}
catch (Exception ex)
{
    Console.Error.WriteLine($"Error running dotnet format: {ex.Message}");
    return 1;
}

// ─── Read inputs ───────────────────────────────────────────────────────────────

var reportJson = await File.ReadAllTextAsync(reportPath);
var mappingsJson = await File.ReadAllTextAsync(mappingsPath);

try { File.Delete(reportPath); } catch { }

JsonSerializerOptions opts = new() { PropertyNameCaseInsensitive = true };

List<ReportFile>? reportFiles;
List<Mapping> mappings;

try
{
    reportFiles = JsonSerializer.Deserialize<List<ReportFile>>(reportJson, opts);
    mappings = JsonSerializer.Deserialize<List<Mapping>>(mappingsJson, opts);
}
catch (JsonException ex)
{
    Console.Error.WriteLine($"Error parsing JSON: {ex.Message}");
    return 1;
}

if (reportFiles == null || mappings == null)
{
    Console.WriteLine("[]");
    return 0;
}

// ─── Filter + transform ────────────────────────────────────────────────────────

var mappedIds = new HashSet<string>(mappings.Select(m => m.DiagnosticId));

// Resolve to absolute paths so relative args match the absolute paths in the report.
var fileSet = new HashSet<string>(files.Select(f => Path.GetFullPath(f)));

var allIssues = new List<Issue>();

foreach (var file in reportFiles)
{
    if (!fileSet.Contains(file.FilePath))
        continue;

    foreach (var change in file.FileChanges)
    {
        if (!mappedIds.Contains(change.DiagnosticId))
            continue;

        allIssues.Add(new Issue
        {
            Key = file.FilePath,
            Details = new IssueDetails
            {
                File = file.FilePath,
                Line = change.LineNumber,
                Column = change.CharNumber,
                Message = change.FormatDescription,
                Source = $"roslyn:{change.DiagnosticId}",
            }
        });
    }
}

// De-duplicate (same file, line, column, message).
var deduped = allIssues
    .GroupBy(i => (i.Key, i.Details.Line, i.Details.Column, i.Details.Message))
    .Select(g => g.First())
    .ToList();

// Group mappings by smell.
var groups = mappings
    .GroupBy(m => m.Smell)
    .Select(g => new { Smell = g.Key, Ids = g.Select(m => m.DiagnosticId).ToHashSet() })
    .ToList();

// Build findings: one per smell that has at least one matching issue.
var findings = new List<Finding>();

foreach (var group in groups)
{
    var issues = deduped
        .Where(i => group.Ids.Contains(ExtractDiagnosticId(i.Details.Source)))
        .ToList();

    if (issues.Count == 0)
        continue;

    int? maxAllowed = issues
        .Select(i => TryExtractThreshold(i.Details.Message))
        .Where(t => t.HasValue)
        .MaxBy(t => t.Value);

    findings.Add(new Finding
    {
        Smell = group.Smell,
        Details = new FindingDetails { MaxAllowed = maxAllowed },
        Issues = issues,
    });
}

// ─── Output ────────────────────────────────────────────────────────────────────

var outputOpts = new JsonSerializerOptions
{
    WriteIndented = true,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
};

Console.WriteLine(JsonSerializer.Serialize(findings, outputOpts));
return 0;

// ─── Local functions ───────────────────────────────────────────────────────────

static string ExtractDiagnosticId(string source)
{
    var idx = source.IndexOf(':');
    return idx >= 0 ? source[(idx + 1)..] : source;
}

static int? TryExtractThreshold(string message)
{
    var match = Regex.Match(message, @"below '(\d+)'");
    return match.Success ? int.Parse(match.Groups[1].Value) : null;
}

// ─── Types ─────────────────────────────────────────────────────────────────────

file class Mapping
{
    public required string DiagnosticId { get; init; }
    public required string Smell { get; init; }
}

file class FileChange
{
    public required int LineNumber { get; init; }
    public required int CharNumber { get; init; }
    public required string DiagnosticId { get; init; }
    public required string FormatDescription { get; init; }
}

file class ReportFile
{
    public required string FilePath { get; init; }
    public required List<FileChange> FileChanges { get; init; }
}

file class Issue
{
    public required string Key { get; init; }
    public required IssueDetails Details { get; init; }
}

file class IssueDetails
{
    public required string File { get; init; }
    public required int Line { get; init; }
    public required int Column { get; init; }
    public required string Message { get; init; }
    public required string Source { get; init; }
}

file class Finding
{
    public required string Smell { get; init; }
    public FindingDetails Details { get; init; } = new();
    public required List<Issue> Issues { get; init; }
}

file class FindingDetails
{
    public int? MaxAllowed { get; init; }
}
