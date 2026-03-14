namespace CatUpdater.Tests.Fixtures;

internal sealed class ToolUnavailableException(string message) : InvalidOperationException(message);
