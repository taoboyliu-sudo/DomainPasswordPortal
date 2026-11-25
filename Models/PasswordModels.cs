namespace DomainPasswordPortal.Models;

public sealed class ChangePasswordRequest
{
    public string Username { get; set; } = string.Empty;
    public string CurrentPassword { get; set; } = string.Empty;
    public string NewPassword { get; set; } = string.Empty;
}

public sealed class ChangePasswordResponse
{
    public bool Success { get; set; }
    public string Message { get; set; } = string.Empty;
}

public sealed class ActiveDirectoryOptions
{
    public const string SectionName = "ActiveDirectory";
    public string DomainName { get; set; } = string.Empty;
    public string NetBiosName { get; set; } = string.Empty;
    public string DomainController { get; set; } = string.Empty;
    public bool DryRunInNonDomain { get; set; } = false;
}

public sealed class RateLimitingOptions
{
    public const string SectionName = "RateLimiting";
    public int PermitLimit { get; set; } = 5;
    public int WindowSeconds { get; set; } = 60;
    public int QueueLimit { get; set; } = 0;
}
