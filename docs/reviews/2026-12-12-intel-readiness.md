# 离线威胁情报和 IPIP 城市库验收

2026-12-12 · [上轮兼容性记录](2026-12-12-operations-followup.md) · [更新器](../../internal/threatintel/manager.go) · [城市库](../../internal/geoip/resolver.go)

**本轮免费样本均不能证明生产覆盖。** 长亭重取包仍仅 2 条，已实测 Server 首次更新拒绝安装。IPIP SDK 自带库构建于 2018 年，仅声明支持 IPv4。两份文件均仅在隔离环境中用于验证，未纳入发行包或仓库。

## 实测证据

| 数据 | 检查结果 |
| --- | --- |
| 长亭原包 | 717 字节，库与说明文件均加密。`readme.txt` 记录导出时间为 2026-12-12 10:30，未附时区。解压后库文件 388 字节 |
| 长亭 Go 与 Python 对照 | 经本机 HTTPS、ZIP 校验、逐条 GCM 校验和冷启动，两端记录总数、查询模式、全部 2 条索引及等级、标签和行为摘要一致。4 次查询均未命中。另用合成 IPv4、IPv6 验证 2 次命中 |
| 长亭数量边界 | 本机生成 100,000 个独立索引，完整更新成功。删去 1 个 IPv6 索引后，99,999 条候选被拒。内存和冷启动后的摘要、记录数、IPv4 与 IPv6 查询不变 |
| IPIP Go SDK v1.3.3 随附城市库 | 构建于 2018-08-31 06:17:20 UTC，385,083 个索引节点，CN。离线查询 `202.194.98.103` 得到“中国 / 山东 / 济南”。双栈和 IPv4 映射地址另用合成文件验证 |
| 认证接口与事件 | 查询覆盖 IPv4 映射地址、IPv6 规范化、命中和未命中。启用脱敏时实时事件保留原标签与情报标签，口令和原始报文未出现在响应里，持久化字段不变 |
| 管理端 | 隔离 Chrome 回归覆盖 320 至 1440 像素、明暗主题、两库独立启停、角色权限、手动查询、更新失败和成功、切换版本时清除旧结果。原有来源排行与历史跳转回归通过 |

| 文件 | 本轮 SHA-256 |
| --- | --- |
| 长亭 ZIP | `1cc68ec7dcac7e602098fee2a7ef76572341983bcdf63afe15b936978d61944f` |
| 长亭库 | `f288ed97cb1a4cb091db715c2d162c05f73d24a9dc9d16da4ee7640be07f498a` |
| IPIP SDK 内的 `city.free.ipdb` | `c7079cbbba1e92b403a7756c8cbd4990bd171beb0eb978c828183987e3f2b566` |
| [TestPyPI 发布清单](https://test.pypi.org/pypi/intelligence-db/1.0.2/json)中的 `intelligence_db-1.0.2-py3-none-any.whl` | `825f566a28232f87dc7ca166237b7504432c35f3827e418c850ef55d8b8f6b85` |

## 更新和读数

- Server 手动和定时下载都要求至少 10 万条不同索引。候选数量降幅超过一半、导出时间早于在用版本、导出时间缺失或超前服务器时钟超过 24 小时都会拒绝。无时区时间沿用服务器本地时区解析。手工提供的本地小库仍可读取，`limited=true`。未命中不能证明地址安全。
- 下载要求加密的数据库条目以及唯一、可解析的导出说明。记录长度后正文缺失、认证失败、错误密码或元数据落盘失败时不发布新内存版本。已测试写入元数据失败时恢复原文件。更新失败不改写上一次成功时间。
- 已加载情报库时，已认证的 `GET /api/v1/intel/database/status` 和成功的管理员 `POST /api/v1/intel/database/update` 均返回 `data.database_sha256`。更新器在同目录保存 `.meta.json`，启动时会核对库文件摘要。摘要不符时拒绝加载。手工替换或恢复时应将数据库与对应元数据一起处理。兼容无元数据的离线文件和未保存库摘要的旧版本，`metadata_verified=false`。摘要一致仅证明与本地安装记录匹配，不能认证发布者或评估命中率。
- `data.geoip` 暴露加载状态、构建时间、选用语言、IPv4 与 IPv6 支持、城市字段、索引节点数和数据库摘要。节点数不能换算为覆盖的地址数。城市库启动时检查索引边界、记录长度、语言和字段。状态响应不返回库路径、下载地址或解压密码，下载重定向也会移除引用来源。
- 在「攻击来源 → 离线情报」分别查看两个库。展开 SHA-256 可复制摘要。构建距今按浏览器时钟计算，界面将构建时间换算为浏览器本地时间。“立即更新”仅供管理员操作长亭库。页面不自动发送预填地址，也不会触发 IPIP 文件下载。

## 复测

常规测试和合成数量边界不依赖长亭原包。下列城市库路径来自本项目锁定的 [IPIP Go SDK](https://github.com/ipipdotnet/ipdb-go)，替换为获授权的当前文件即可按相同方式验证。

```sh
go test -race -count=1 ./internal/threatintel
HONEYPOT_IPIP_TEST_DB="$(go env GOMODCACHE)/github.com/ipipdotnet/ipdb-go@v1.3.3/city.free.ipdb" \
  go test -race -count=1 ./internal/geoip
go test -race -count=1 ./internal/httpapi -run '^Test(ThreatIntelligence|EventLocation)'
go test -tags intelligence_integration -count=1 -v ./internal/threatintel -run '^TestSyntheticFullFeedDowngrade$'
go vet ./internal/threatintel ./internal/geoip ./internal/httpapi
```

[前端回归](../../web/scripts/smoke-intel.mjs)在本机临时端口预览构建产物，使用独立浏览器上下文和模拟接口。安装项目锁定的前端依赖并准备 Chrome 后执行。

```sh
cd web
npm run build
node scripts/smoke-intel.mjs
```

[归档对照测试](../../internal/threatintel/sdk_integration_test.go)通过临时 Python 环境运行，需提供已核对摘要的 SDK 1.0.2 和 `cryptography`。将本地 ZIP 路径通过 `HONEYPOT_TEST_THREAT_INTEL_ARCHIVE` 注入，将口令通过受保护的 `HONEYPOT_THREAT_INTEL_ARCHIVE_PASSWORD` 注入，避免写进命令行、源码或报告。该测试在临时目录中允许读取小样本并单独验证服务器默认拒装。

```sh
go test -tags intelligence_integration -count=1 -v ./internal/threatintel -run '^Test(PublisherArchiveAgainstSDK|SyntheticSDKHits)$'
```

**仍待验收。** 需取得当前授权的长亭全量库，核查来源、导出时间和当期已知命中，以 `HONEYPOT_TEST_THREAT_INTEL_DB` 指向解压库后单独执行 `go test -count=1 -v ./internal/threatintel -run '^TestPublisherDatabaseCompatibility$'`。该历史基准用例本轮跳过，固定命中样例随版本可能变化。IPIP 需取得近期授权城市库，按实际地址族和业务区域核实精度。合成记录仅验证更新保护和处理逻辑。
