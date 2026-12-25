# 115 iOS 增强 (Codex115)

iOS 端 115（36.2.20，`com.115.app`）注入用 dylib 源码：云下载自动分批（>100 条）、迅雷在线字幕搜索/下载。

- `Codex115.m`：Objective-C 源码（ARC，UIKit + ObjC runtime）。
- `.github/workflows/build.yml`：在 GitHub Actions 的 macOS runner 上用 Xcode 的 iPhoneOS SDK 交叉编译 `Codex115.dylib`（arm64, iOS 12.0+），产物在 Actions run 的 artifact `Codex115-dylib` 里。

本地打包步骤（在 Windows 上使用 zsign 注入并重签）：

```
zsign.exe -a -z 9 -l Codex115.dylib -o 115iOS_36.2.20_三功能增强.ipa 115-36.2.20.ipa
```