# DomainPasswordPortal (.NET 8 + System.DirectoryServices.AccountManagement)

## 快速启动
1. 使用 Visual Studio（支持 .NET 8 / VS2022 / VS2026）打开 `DomainPasswordPortal.sln`。
2. 修改 `appsettings.json` 中的 `ActiveDirectory.DomainName` 与 `ActiveDirectory.NetBiosName`。
3. 如在非域环境/本机先测前端与限流流程，可临时将 `DryRunInNonDomain` 设为 `true`；联调域控时请改回 `false`。
4. 按 `F5` 启动后访问 `https://localhost:7145`。
