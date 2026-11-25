using System.Threading.RateLimiting;
using DomainPasswordPortal.Models;
using DomainPasswordPortal.Services;
using Microsoft.AspNetCore.HttpOverrides;

var builder = WebApplication.CreateBuilder(args);

builder.Services.Configure<ActiveDirectoryOptions>(
    builder.Configuration.GetSection(ActiveDirectoryOptions.SectionName));

var rateLimitOptions = builder.Configuration
    .GetSection(RateLimitingOptions.SectionName)
    .Get<RateLimitingOptions>() ?? new RateLimitingOptions();

// 若部署在反向代理/IIS 后方，按需启用 ForwardedHeaders 获取真实客户端 IP
builder.Services.Configure<ForwardedHeadersOptions>(options =>
{
    options.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
    options.KnownNetworks.Clear();
    options.KnownProxies.Clear();
});

// 限流策略：按客户端 IP 做固定窗口限流，降低暴力试错与锁号风险
builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;

    options.AddPolicy("ChangePasswordPolicy", httpContext =>
    {
        var ip = httpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
        var partitionKey = $"pwd-change:{ip}";

        return RateLimitPartition.GetFixedWindowLimiter(
            partitionKey: partitionKey,
            factory: _ => new FixedWindowRateLimiterOptions
            {
                PermitLimit = rateLimitOptions.PermitLimit,
                Window = TimeSpan.FromSeconds(rateLimitOptions.WindowSeconds),
                QueueProcessingOrder = QueueProcessingOrder.OldestFirst,
                QueueLimit = rateLimitOptions.QueueLimit
            });
    });

    options.OnRejected = async (context, cancellationToken) =>
    {
        context.HttpContext.Response.ContentType = "application/json; charset=utf-8";
        await context.HttpContext.Response.WriteAsJsonAsync(
            new ChangePasswordResponse
            {
                Success = false,
                Message = "Too many requests. Please wait a moment and try again."
            },
            cancellationToken: cancellationToken);
    };
});

builder.Services.AddSingleton<AdPasswordService>();

var app = builder.Build();

app.UseForwardedHeaders();
app.UseDefaultFiles();
app.UseStaticFiles();
app.UseRateLimiter();

app.MapPost("/api/account/change-password", (
    ChangePasswordRequest request,
    HttpContext httpContext,
    AdPasswordService adService) =>
{
    if (string.IsNullOrWhiteSpace(request.Username) ||
        string.IsNullOrEmpty(request.CurrentPassword) ||
        string.IsNullOrEmpty(request.NewPassword))
    {
        return Results.BadRequest(new ChangePasswordResponse
        {
            Success = false,
            Message = "Username, current password, and new password are required."
        });
    }

    if (request.CurrentPassword == request.NewPassword)
    {
        return Results.BadRequest(new ChangePasswordResponse
        {
            Success = false,
            Message = "New password must be different from the current password."
        });
    }

    var clientIp = httpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
    var result = adService.ChangePassword(request.Username, request.CurrentPassword, request.NewPassword, clientIp);

    return result.Success
        ? Results.Ok(result)
        : Results.BadRequest(result);
})
.RequireRateLimiting("ChangePasswordPolicy");

app.Run();
