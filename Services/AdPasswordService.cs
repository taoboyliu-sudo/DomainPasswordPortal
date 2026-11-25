using System.DirectoryServices.AccountManagement;
using System.Runtime.InteropServices;
using DomainPasswordPortal.Models;
using Microsoft.Extensions.Options;

namespace DomainPasswordPortal.Services;

public sealed class AdPasswordService
{
    private readonly ActiveDirectoryOptions _options;
    private readonly ILogger<AdPasswordService> _logger;

    public AdPasswordService(IOptions<ActiveDirectoryOptions> options, ILogger<AdPasswordService> logger)
    {
        _options = options.Value;
        _logger = logger;
    }

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern int NetUserChangePassword(
        string? domainname,
        string username,
        string oldpassword,
        string newpassword);

    public static (string Domain, string UserName) ParseAccount(string rawInput, string fallbackDomain)
    {
        var input = (rawInput ?? string.Empty).Trim();
        if (input.Contains('\\'))
        {
            var parts = input.Split('\\', 2);
            var dom = string.IsNullOrWhiteSpace(parts[0]) ? fallbackDomain : parts[0].Trim();
            return (dom, parts[1].Trim());
        }

        if (input.Contains('@'))
        {
            var parts = input.Split('@', 2);
            var prefix = parts[1].Split('.')[0];
            var dom = string.IsNullOrWhiteSpace(prefix) ? fallbackDomain : prefix.Trim();
            return (dom, parts[0].Trim());
        }

        return (fallbackDomain, input);
    }

    public ChangePasswordResponse ChangePassword(string rawUsername, string currentPassword, string newPassword, string clientIp)
    {
        var effectiveDomain = string.IsNullOrWhiteSpace(_options.DomainName)
            ? _options.NetBiosName
            : _options.DomainName;

        var (parsedDomain, userName) = ParseAccount(rawUsername, effectiveDomain);
        if (string.IsNullOrWhiteSpace(userName))
        {
            return new ChangePasswordResponse
            {
                Success = false,
                Message = "Please enter a valid domain user name."
            };
        }

        if (_options.DryRunInNonDomain)
        {
            return new ChangePasswordResponse
            {
                Success = true,
                Message = $"[DryRun] Simulated password change succeeded for {userName}."
            };
        }

        var bindDomain = !string.IsNullOrWhiteSpace(parsedDomain)
            ? parsedDomain
            : (!string.IsNullOrWhiteSpace(_options.NetBiosName) ? _options.NetBiosName : effectiveDomain);

        var bindUser = string.IsNullOrWhiteSpace(bindDomain)
            ? userName
            : $"{bindDomain}\\{userName}";

        var hasSpecificDc = !string.IsNullOrWhiteSpace(_options.DomainController);
        var dcServer = _options.DomainController?.Trim();

        // 修复点：PrincipalContext 不再把域名字符串塞进 container 参数；
        // 指定域控时使用 4 参数重载：PrincipalContext(ContextType.Domain, name, userName, password)
        var targetName = hasSpecificDc ? dcServer! : effectiveDomain;

        try
        {
            using var context = new PrincipalContext(ContextType.Domain, targetName, bindUser, currentPassword);
            using var user = UserPrincipal.FindByIdentity(context, IdentityType.SamAccountName, userName);

            if (user is null)
            {
                return new ChangePasswordResponse
                {
                    Success = false,
                    Message = "User account not found or current password is incorrect."
                };
            }

            if (user.IsAccountLockedOut())
            {
                return new ChangePasswordResponse
                {
                    Success = false,
                    Message = "The account is currently locked out. Please contact IT support."
                };
            }

            user.ChangePassword(currentPassword, newPassword);
            user.Save();

            _logger.LogInformation(
                "Password changed via PrincipalContext ({Target}) for {UserName} from {ClientIp}",
                targetName,
                userName,
                clientIp);

            return new ChangePasswordResponse { Success = true, Message = "Password changed successfully." };
        }
        catch (Exception ex)
        {
            LogExceptionDetails("PrincipalContext", userName, clientIp, ex);

            var apiResult = NetUserChangePassword(targetName, userName, currentPassword, newPassword);
            if (apiResult == 0)
            {
                _logger.LogInformation(
                    "Password changed via NetUserChangePassword ({Target}) for {UserName} from {ClientIp}",
                    targetName,
                    userName,
                    clientIp);

                return new ChangePasswordResponse { Success = true, Message = "Password changed successfully." };
            }

            _logger.LogWarning(
                "NetUserChangePassword failed with code {Code} targeting {Target} for {UserName} from {ClientIp}",
                apiResult,
                targetName,
                userName,
                clientIp);

            return new ChangePasswordResponse
            {
                Success = false,
                Message = MapWin32Code(apiResult, ex.Message)
            };
        }
    }

    private void LogExceptionDetails(string stage, string userName, string clientIp, Exception ex)
    {
        var hr = Marshal.GetHRForException(ex);
        var win32Code = hr & 0xFFFF;
        _logger.LogWarning(
            ex,
            "[{Stage}] Failed for {UserName} from {ClientIp}. Type={ExType}, HResult=0x{HResult:X8}, Win32={Win32Code}, Inner={InnerMsg}",
            stage,
            userName,
            clientIp,
            ex.GetType().Name,
            hr,
            win32Code,
            ex.InnerException?.Message ?? "none");
    }

    private static string MapWin32Code(int code, string fallbackMessage)
    {
        return code switch
        {
            0 => "Password changed successfully.",
            5 => "Access denied. Please verify your credentials or account permissions.",
            86 => "Current password is incorrect.",
            1323 => "Unable to update password. Please check your current password and domain password policy.",
            1324 => "New password does not meet domain password policy (length, complexity, or minimum password age).",
            1325 => "New password cannot match recently used passwords.",
            1355 => "The specified domain either does not exist or could not be contacted.",
            1909 => "The referenced account is currently locked out.",
            2245 => "The password does not meet the password policy requirements.",
            _ => string.IsNullOrWhiteSpace(fallbackMessage) ? $"Password change failed (code: {code})." : fallbackMessage
        };
    }
}
