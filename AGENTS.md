---
description: MyHomeIP 双平台出包发布规范与本机环境保护约束
---

# MyHomeIP 项目开发与发布规范

## 1. 发布必须同时打包双平台（Windows + macOS）
每次构建发版（`vX.Y.Z`）时，**必须同时产出并上传 Windows 与 macOS 两个平台的完整安装包**，严禁只发单一平台产物。完整 Release 资产清单如下：

- **Windows (`windows-amd64`)**
  - `MyHomeIP-v<version>-windows-amd64-setup.exe`
  - `MyHomeIP-v<version>-windows-amd64.zip`
- **macOS (`macos-arm64`, `MACOSX_DEPLOYMENT_TARGET=14.0`)**
  - `MyHomeIP-v<version>-macos-arm64.dmg`
  - `MyHomeIP-v<version>-macos-arm64.zip`
- **校验文件**
  - `SHA256SUMS.txt`（需包含上述全部 4 个产物的 SHA-256 校验值）

### 构建路径说明
- **macOS 构建机**：执行 `scripts/build.sh` 生成并签名 `MyHomeIP.app` 后封装 `.dmg` / `.zip`，再执行 `scripts/build-windows.sh` 交叉编译 Windows 安装包与便携包。
- **Windows 构建机**：由于 macOS 原生托盘壳（`macos-ui/MyHomeIPApp.m` Cocoa/WebKit）、`internal/procmap`（Darwin CGO `<libproc.h>`）、`codesign` 与 `hdiutil` 依赖 macOS SDK，在 Windows 本机打包后必须通过 macOS 构建机或 GitHub Actions（`macos-latest` arm64 runner，设置 `MACOSX_DEPLOYMENT_TARGET=14.0`）补齐 `macos-arm64` 的 `.dmg` / `.zip` 并合并更新 `SHA256SUMS.txt` 后再完成发布。

## 2. 本机环境版本保护
- **禁止自动更新本机版本**：除非用户明确允许，否则在构建、测试或发布新版本时，**严禁**自动运行安装包覆盖更新本机已安装的 MyHomeIP 版本或替换本机正在运行的生产目录程序。
