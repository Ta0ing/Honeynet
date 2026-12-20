# 贡献指南

首次了解项目时，可先运行[隔离演示与排障](docs/isolated-demo.md)。演示使用合成事件和临时状态，适合复现投递、数据库和升级恢复问题。

## 准备变更

1. 从仓库根目录执行 `git status --short --branch`，确认当前分支和已有改动。将本次修改限制在需要的文件内。
2. 按[源码导航](docs/guide.md#源码导航)找到入口和相邻测试。修复缺陷时先写最小复现，记录原行为与期望结果，再运行相同用例验证修复。
3. 用临时目录、合成数据和本机回环服务代替实际部署。数据库测试优先使用独立测试库。若行为依赖特定数据库或操作系统，在评审说明中列出验证环境与限制。

## 选择检查

根据变更范围选择命令。具体版本与环境见[开发与验证](docs/guide.md#开发与验证)。以下 Go 示例适用于已有本地工具链和依赖缓存的环境，按实际改动替换包路径。

```sh
(
  set -e
  export GOTOOLCHAIN=local GOPROXY=off GOWORK=off GOFLAGS=-mod=readonly
  go vet ./internal/agent/queue ./internal/agent/client
  go test -count=1 ./internal/agent/queue ./internal/agent/client
  go test -race -count=1 ./internal/agent/queue ./internal/agent/client
)
```

- **Go** 用 `gofmt -l` 加上本次修改的 Go 文件路径检查格式。竞态检测需要支持的平台和 CGO。涉及持久化时，补测写入失败、重开文件和重复投递，核对最终数据及副作用次数。
- **控制台** 在本地前端依赖已就绪时运行 `npm --prefix web run lint`。涉及交互或构建时参考[测试选择](docs/guide.md#测试选择)，说明验证过的页面、权限和异常状态。
- **文档** 从仓库根目录核对示例命令、相对链接、预期输出和清理方式。操作会改动服务、数据库或主机时，明确标出适用环境和影响。

## 提交评审前

- 执行 `git diff --check`、`git diff` 和 `git diff --cached`。用 `git status --short` 另查未跟踪文件，逐个检查准备加入的文件。排除本机配置、节点身份、数据库备份、原始事件和未脱敏截图。
- 说明问题、复现条件、变更范围、验证命令与结果，以及未覆盖项。若涉及数据格式或升级，说明旧数据兼容性和回退限制。同步更新受影响的操作说明。
- 安全问题按 [SECURITY.md](SECURITY.md) 私密报告，勿将实际部署细节或敏感样本贴入公开议题、合并请求或测试日志。
