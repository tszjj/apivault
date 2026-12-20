# 运行端到端基准测试（默认 1000 服务 / 每服务 10 端点 = 10000 端点）
#
# 用法（在项目根目录或任意目录执行均可）：
#   .\scripts\bench.ps1                                      # 默认规模（1000 服务 / 10000 端点）
#   .\scripts\bench.ps1 -Services 200 -EndpointsPerService 10 -Iter 30   # 小规模快速验证
#   .\scripts\bench.ps1 -Services 1000 -EndpointsPerService 10 -DataDir D:\tmp\bench-data
#
# 说明：
#   - 测试二进制与数据均通过真实 HTTP 接口创建：先并发 POST /api/v1/services，再并发 POST /api/v1/services/{id}/endpoints；
#   - 测量管理端搜索（q / tag）与 MCP 工具 search_apis / get_api 的 p50/p95/avg/max；
#   - 断言上限（本地放宽）：管理端搜索 p95 < 200ms（需求目标 100ms）、MCP search_apis p95 < 200ms、MCP get_api p95 < 500ms；
#   - 造数据耗时随规模线性增长（4 并发下 10000 端点约需数十秒），可用 -Concurrency 调整并发。
param(
    [int]$Services = 1000,
    [int]$EndpointsPerService = 10,
    [int]$Concurrency = 4,
    [int]$Iter = 50,
    [string]$DataDir = ''
)

$ErrorActionPreference = 'Stop'
. 'd:\AI Project\codebuddy\API\.tools\env.ps1'

$env:RUN_BENCH = '1'
$env:BENCH_SERVICES = "$Services"
$env:BENCH_ENDPOINTS_PER_SERVICE = "$EndpointsPerService"
$env:BENCH_CONCURRENCY = "$Concurrency"
$env:BENCH_ITER = "$Iter"
if ($DataDir -ne '') {
    $env:BENCH_DATA_DIR = $DataDir
    New-Item -ItemType Directory -Force -Path $DataDir | Out-Null
} elseif (Test-Path Env:BENCH_DATA_DIR) {
    # 仅在变量存在时清除，避免在受限环境中对不存在的路径执行删除而失败
    Remove-Item Env:BENCH_DATA_DIR -ErrorAction SilentlyContinue
}

Write-Host "[bench] 构建 bin/apivault.exe ..."
go build -o bin/apivault.exe ./cmd/apivault
if ($LASTEXITCODE -ne 0) { throw "构建失败，退出码 $LASTEXITCODE" }

Write-Host "[bench] 运行基准测试：$Services 服务 / $EndpointsPerService 端点每服务（共 $($Services * $EndpointsPerService) 端点），迭代 $Iter 次"
go test ./tests/ -run 'TestBenchSearchAndGetAPI' -v -count=1 -timeout 1800s
exit $LASTEXITCODE
