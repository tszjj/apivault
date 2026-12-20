# 运行全部 QA 端到端测试（构建真实二进制 + 黑盒 HTTP/MCP 验证）
#
# 用法：
#   .\scripts\run-tests.ps1                 # 全量测试（-timeout 600s）
#   .\scripts\run-tests.ps1 -Run 'TestMcp'  # 只跑匹配的用例
#
# 说明：
#   - 本机无 gcc，不使用 -race；
#   - 每个用例自建随机端口 / 临时数据目录 / 随机主密钥的 apivault 进程，结束后清理；
#   - 基准测试默认跳过（见 scripts/bench.ps1）。
param(
    [string]$Run = '',
    [string]$Timeout = '600s'
)

$ErrorActionPreference = 'Stop'
. 'd:\AI Project\codebuddy\API\.tools\env.ps1'

Write-Host "[qa] 构建 bin/apivault.exe ..."
go build -o bin/apivault.exe ./cmd/apivault
if ($LASTEXITCODE -ne 0) { throw "构建失败，退出码 $LASTEXITCODE" }

if ($Run -ne '') {
    go test ./tests/ -run $Run -v -count=1 -timeout $Timeout
} else {
    go test ./tests/ -v -count=1 -timeout $Timeout
}
exit $LASTEXITCODE
