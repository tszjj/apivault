# API Vault 发行包打包脚本
#
# 用法（仓库根目录执行）：
#   powershell ./scripts/package-release.ps1 -Version v0.1.0
#   powershell ./scripts/package-release.ps1 -Version v0.1.0 -SkipBuild   # 复用 dist/ 内已构建的二进制
#
# 兼容 Windows PowerShell 5.1 与 pwsh 7（Linux/macOS），可在本地或 CI（ubuntu-latest + pwsh）运行。
#
# 产物（默认输出到 dist/）：
#   dist/apivault-<ver>-release/            组装好的发行目录
#   dist/apivault-<ver>-release.tar.gz      云服务器部署包（推荐；agent 解包后执行 install.sh）
#   dist/apivault-<ver>-release.zip         全量目录的 zip（Windows 友好）
#
# 依赖：go（-SkipBuild 时不依赖）、git（取 commit）、tar（Windows 10+ 自带 / Linux 自带）。

[CmdletBinding()]
param(
  [string]$Version = '',
  [switch]$SkipBuild
)

$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath (Join-Path $PSScriptRoot '..')

# ------------------------------------------------------------- 版本与元数据 ---
if (-not $Version) {
  $tag = git describe --tags --exact-match 2>$null
  if (-not $tag) {
    try { $tag = git describe --tags --abbrev=0 2>$null } catch { $tag = '' }
    if (-not $tag) { $tag = 'v0.0.0-local' }
    Write-Warning "未检测到当前提交的 tag，使用最近 tag: $tag（建议显式 -Version）"
  }
  $Version = $tag
}
$Ver = $Version.TrimStart('v')
$Commit = git rev-parse --short=12 HEAD
$Date = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
$Stamp = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')

$RepoRoot = (Get-Location).Path
$DistDir = Join-Path $RepoRoot 'dist'
$StageName = "apivault-$Ver-release"
$Stage = Join-Path $DistDir $StageName

Write-Host "版本: $Ver  commit: $Commit  date: $Date"

# ------------------------------------------------------------------ 构建 ---
$Targets = @(
  @{ GOOS = 'windows'; GOARCH = 'amd64'; Out = 'apivault-windows-amd64.exe' },
  @{ GOOS = 'linux';   GOARCH = 'amd64'; Out = 'apivault-linux-amd64' },
  @{ GOOS = 'linux';   GOARCH = 'arm64'; Out = 'apivault-linux-arm64' }
)

if (-not $SkipBuild) {
  # staging 目录先清空重建：构建产物直接写入其中
  if (Test-Path $Stage) { Remove-Item -LiteralPath $Stage -Recurse -Force -Confirm:$false }
  New-Item -ItemType Directory -Force -Path $Stage | Out-Null
  $go = Get-Command go -ErrorAction SilentlyContinue
  if (-not $go) { throw "未找到 go 工具链；或使用 -SkipBuild 复用 dist/ 内已构建的二进制" }
  if (-not (Test-Path (Join-Path $RepoRoot 'internal/web/dist/index.html'))) {
    throw "internal/web/dist/index.html 缺失：先执行 cd web; npm install; npm run build"
  }
  $env:CGO_ENABLED = '0'
  foreach ($t in $Targets) {
    $env:GOOS = $t.GOOS; $env:GOARCH = $t.GOARCH
    Write-Host "构建 $($t.Out) ..."
    $outPath = Join-Path $Stage $t.Out
    New-Item -ItemType Directory -Force -Path $Stage | Out-Null
    & go build -trimpath `
      -ldflags "-s -w -X main.version=$Ver -X main.commit=$Commit -X main.date=$Date" `
      -o $outPath ./cmd/apivault
    if ($LASTEXITCODE -ne 0) { throw "构建失败: $($t.GOOS)/$($t.GOARCH)" }
    $size = (Get-Item $outPath).Length
    if ($size -ge 31457280) { throw "二进制超过 30 MiB: $($t.Out) = $size bytes" }
  }
  Remove-Item Env:GOOS -ErrorAction SilentlyContinue
  Remove-Item Env:GOARCH -ErrorAction SilentlyContinue
  Remove-Item Env:CGO_ENABLED -ErrorAction SilentlyContinue
}
else {
  foreach ($t in $Targets) {
    $p = Join-Path $DistDir $t.Out
    if (-not (Test-Path $p)) { throw "-SkipBuild 需要预构建产物 $p（先运行 release-binaries 或完整打包）" }
  }
}

# ------------------------------------------------------------------ 组装 ---
if ($SkipBuild) {
  if (Test-Path $Stage) { Remove-Item -LiteralPath $Stage -Recurse -Force -Confirm:$false }
  New-Item -ItemType Directory -Force -Path $Stage | Out-Null
  foreach ($t in $Targets) { Copy-Item (Join-Path $DistDir $t.Out) (Join-Path $Stage $t.Out) }
}

# 副本类文件：.sh / .service 强制 LF（sha256sum 与 systemd 均要求 LF，Windows 检出可能为 CRLF）
function Copy-LF([string]$src, [string]$dst) {
  $text = [IO.File]::ReadAllText($src).Replace("`r`n", "`n")
  $enc = New-Object System.Text.UTF8Encoding($false)   # 无 BOM
  [IO.File]::WriteAllText($dst, $text, $enc)
}
foreach ($f in @('release/install.sh', 'release/uninstall.sh', 'deploy/apivault.service')) {
  Copy-LF (Join-Path $RepoRoot $f) (Join-Path $Stage (Split-Path $f -Leaf))
}
foreach ($f in @('deploy/Caddyfile', 'deploy/nginx.conf', 'release/AGENT_DEPLOY.md')) {
  Copy-Item (Join-Path $RepoRoot $f) $Stage
}

# VERSION（一行，无 v 前缀）
[IO.File]::WriteAllText((Join-Path $Stage 'VERSION'), "$Ver`n", (New-Object System.Text.UTF8Encoding($false)))

# SHA256SUMS.txt（sha256sum 兼容: "<hash>  <name>"，LF）
$hashes = @{}
$sumLines = @()
foreach ($t in $Targets) {
  $sha = (Get-FileHash -Algorithm SHA256 (Join-Path $Stage $t.Out)).Hash.ToLowerInvariant()
  $hashes[$t.Out] = $sha
  $sumLines += "$sha  $($t.Out)"
}
[IO.File]::WriteAllText((Join-Path $Stage 'SHA256SUMS.txt'), (($sumLines -join "`n") + "`n"), (New-Object System.Text.UTF8Encoding($false)))

# agent-deploy.json（机器可读部署清单）
$manifest = [ordered]@{
  package      = 'apivault'
  version      = $Ver
  commit       = $Commit
  generated_at = $Stamp
  artifacts    = @(
    [ordered]@{ name = 'apivault-linux-amd64';       sha256 = $hashes['apivault-linux-amd64'];       target_path = '/usr/local/bin/apivault' },
    [ordered]@{ name = 'apivault-linux-arm64';       sha256 = $hashes['apivault-linux-arm64'];       target_path = '/usr/local/bin/apivault' },
    [ordered]@{ name = 'apivault-windows-amd64.exe'; sha256 = $hashes['apivault-windows-amd64.exe']; target_path = 'C:\apivault\apivault.exe' }
  )
  service      = [ordered]@{ type = 'systemd'; name = 'apivault' }
  install      = [ordered]@{
    command         = 'sudo bash install.sh'
    flags           = [ordered]@{
      '--listen'         = '监听地址，默认 127.0.0.1:8080'
      '--data-dir'       = '数据目录，默认 /var/lib/apivault'
      '--cookie-secure'  = '经 HTTPS 反代时必加'
      '--trust-proxy'    = '经反代且透传 X-Forwarded-Proto 时必加'
      '--mcp-origin'     = '允许的 MCP Origin（可重复）'
      '--admin-password' = '首次初始化的管理员密码（可选）'
      '--no-start'       = '只安装不启动'
    }
    non_interactive = $true
    idempotent      = $true
    auto_rollback   = $true
  }
  probes       = [ordered]@{
    healthz         = 'http://127.0.0.1:<port>/healthz'
    readyz          = 'http://127.0.0.1:<port>/readyz'
    expect_status   = 200
    timeout_seconds = 60
  }
  uninstall    = 'sudo bash uninstall.sh [--purge]'
  spec         = 'AGENT_DEPLOY.md'
}
$json = ConvertTo-Json -InputObject $manifest -Depth 8
[IO.File]::WriteAllText((Join-Path $Stage 'agent-deploy.json'), $json, (New-Object System.Text.UTF8Encoding($false)))

# README.txt（包内快速说明）
$readme = @(
  'API Vault 发行包 v' + $Ver,
  '',
  '云服务器（Linux + systemd）自动部署：',
  '  解压后执行: sudo bash install.sh --listen 127.0.0.1:8080',
  '  经 HTTPS 反代时: sudo bash install.sh --cookie-secure --trust-proxy',
  '  详细流程/幂等与回滚语义: 见 AGENT_DEPLOY.md 与 agent-deploy.json',
  '',
  '校验和: sha256sum -c SHA256SUMS.txt',
  '卸载:   sudo bash uninstall.sh（--purge 连数据一起删除）',
  '',
  '完整文档见项目仓库 docs/DEPLOY.md。'
) -join "`r`n"
[IO.File]::WriteAllText((Join-Path $Stage 'README.txt'), $readme + "`r`n", (New-Object System.Text.UTF8Encoding($false)))

# ------------------------------------------------------------------ 压缩 ---
$TarGz = Join-Path $DistDir "$StageName.tar.gz"
$Zip = Join-Path $DistDir "$StageName.zip"
foreach ($p in @($TarGz, $Zip)) { if (Test-Path $p) { Remove-Item -LiteralPath $p -Force -Confirm:$false } }

Push-Location $DistDir
try {
  tar -czf "$StageName.tar.gz" $StageName
  if ($LASTEXITCODE -ne 0) { throw "tar 失败，退出码 $LASTEXITCODE" }
}
finally { Pop-Location }
Compress-Archive -Path $Stage -DestinationPath $Zip

# ------------------------------------------------------------------ 汇总 ---
$binSize = (Get-Item (Join-Path $Stage 'apivault-linux-amd64')).Length
Write-Host ''
Write-Host "打包完成:"
Get-Item $TarGz, $Zip | ForEach-Object { Write-Host ("  {0}  ({1:N0} bytes)" -f $_.Name, $_.Length) }
Write-Host ("  linux/amd64 二进制: {0:N0} bytes" -f $binSize)
Write-Host ''
Get-ChildItem $Stage | ForEach-Object { Write-Host ("  {0}" -f $_.Name) }
