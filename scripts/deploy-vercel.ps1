#Requires -Version 5.1
<#
.SYNOPSIS
    OwnCore.RDP Vercel Serverless 便捷一键部署与密钥初始化助手。

.DESCRIPTION
    严格兼容 Windows PowerShell 5.1，零明文密钥落盘，提供：
      - -GenerateSecrets : 使用 .NET 密码学安全随机数生成 32 字节 Base64url OWNCORE_SESSION_SECRET
                           与 24 字符一次性 OWNCORE_INSTALL_CODE（仅输出到终端，绝不写入仓库文件）
      - -InitEnv         : 检查必需环境变量配置状态，并可选通过 stdin 安全调用 vercel env add 写入 Vercel
      - 默认 / -Prod     : 校验 vercel CLI、编译检查 owncore-server-vercel、核对 Monorepo Root Directory
                           配置后从仓库根执行 Preview（默认）或 Production（-Prod）部署
      - -DryRun          : 零磁盘修改、零外部写入，输出完整部署核对清单与执行计划

.EXAMPLE
    .\scripts\deploy-vercel.ps1 -GenerateSecrets

.EXAMPLE
    .\scripts\deploy-vercel.ps1 -DryRun

.EXAMPLE
    .\scripts\deploy-vercel.ps1 -InitEnv -Prod

.EXAMPLE
    .\scripts\deploy-vercel.ps1 -Prod
#>
[CmdletBinding()]
param(
    [switch]$Prod,

    [switch]$GenerateSecrets,

    [switch]$InitEnv,

    [switch]$SkipCheck,

    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# ==============================================================================
# 基础输出与安全密钥生成函数
# ==============================================================================

function Write-Info {
    param([string]$Text)
    Write-Host ("[INFO] " + $Text) -ForegroundColor Cyan
}

function Write-Ok {
    param([string]$Text)
    Write-Host ("[OK]   " + $Text) -ForegroundColor Green
}

function Write-WarnLine {
    param([string]$Text)
    Write-Host ("[WARN] " + $Text) -ForegroundColor Yellow
}

function Write-DryPlan {
    param([string]$Text)
    Write-Host ("[DRY-RUN] " + $Text) -ForegroundColor Magenta
}

function Test-CommandExists {
    param([string]$Name)
    $cmd = Get-Command -Name $Name -ErrorAction SilentlyContinue
    return ($null -ne $cmd)
}

function New-CryptoBase64UrlToken {
    param(
        [Parameter(Mandatory = $true)]
        [int]$ByteLength
    )
    $bytes = New-Object byte[] $ByteLength
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $rng.GetBytes($bytes)
        $b64 = [Convert]::ToBase64String($bytes)
        return $b64.Replace('+', '-').Replace('/', '_').TrimEnd('=')
    } finally {
        [Array]::Clear($bytes, 0, $bytes.Length)
        $rng.Dispose()
    }
}

function ConvertFrom-SecureStringToPlain {
    param(
        [Parameter(Mandatory = $true)]
        [System.Security.SecureString]$SecureValue
    )
    $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($SecureValue)
    try {
        return [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
    } finally {
        [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
    }
}

function Get-SortedVersionDirs {
    param([string]$BaseDir)
    if (-not (Test-Path -LiteralPath $BaseDir)) {
        return @()
    }
    $dirs = Get-ChildItem -LiteralPath $BaseDir -Directory -ErrorAction SilentlyContinue
    $parsed = @()
    foreach ($d in $dirs) {
        $verObj = $null
        if ([Version]::TryParse($d.Name, [ref]$verObj)) {
            $parsed += [PSCustomObject]@{
                Dir     = $d
                Version = $verObj
            }
        }
    }
    return @($parsed | Sort-Object -Property Version -Descending | ForEach-Object { $_.Dir })
}

function Initialize-MsvcEnvironmentIfNeeded {
    param(
        [string]$RepoRoot,
        [bool]$IsDryRun
    )
    if ((Test-CommandExists -Name 'link.exe') -and (-not [string]::IsNullOrWhiteSpace($env:INCLUDE)) -and (-not [string]::IsNullOrWhiteSpace($env:LIB))) {
        return
    }

    $vsRoots = @(
        'C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC',
        'C:\Program Files\Microsoft Visual Studio\2022\BuildTools\VC',
        'C:\Program Files\Microsoft Visual Studio\2022\Community\VC',
        'C:\Program Files\Microsoft Visual Studio\2022\Professional\VC',
        'C:\Program Files\Microsoft Visual Studio\2022\Enterprise\VC'
    )

    $selectedVcRoot = $null
    $selectedMsvcDir = $null
    foreach ($vcRoot in $vsRoots) {
        $candidates = Get-SortedVersionDirs -BaseDir (Join-Path $vcRoot 'Tools\MSVC')
        foreach ($cand in $candidates) {
            if (Test-Path -LiteralPath (Join-Path $cand.FullName 'bin\Hostx64\x64\link.exe')) {
                $selectedVcRoot = $vcRoot
                $selectedMsvcDir = $cand.FullName
                break
            }
        }
        if ($null -ne $selectedMsvcDir) {
            break
        }
    }

    $sdkRoot = 'C:\Program Files (x86)\Windows Kits\10'
    $selectedSdkVer = $null
    foreach ($cand in (Get-SortedVersionDirs -BaseDir (Join-Path $sdkRoot 'bin'))) {
        $ucrtInc = Join-Path $sdkRoot ("Include\" + $cand.Name + "\ucrt")
        $umLib = Join-Path $sdkRoot ("Lib\" + $cand.Name + "\um\x64")
        if ((Test-Path -LiteralPath $ucrtInc) -and (Test-Path -LiteralPath $umLib)) {
            $selectedSdkVer = $cand.Name
            break
        }
    }

    if ($null -eq $selectedMsvcDir -or $null -eq $selectedSdkVer -or $IsDryRun) {
        return
    }

    $clObjDir = Join-Path $RepoRoot 'target\cl-obj'
    if (-not (Test-Path -LiteralPath $clObjDir)) {
        New-Item -ItemType Directory -Force -Path $clObjDir | Out-Null
    }
    $resolvedClObj = (Resolve-Path -LiteralPath $clObjDir).Path

    $msvcBin = Join-Path $selectedMsvcDir 'bin\Hostx64\x64'
    $sdkBin = Join-Path $sdkRoot ("bin\" + $selectedSdkVer + "\x64")
    $msvcInc = Join-Path $selectedMsvcDir 'include'
    $sdkIncUcrt = Join-Path $sdkRoot ("Include\" + $selectedSdkVer + "\ucrt")
    $sdkIncShared = Join-Path $sdkRoot ("Include\" + $selectedSdkVer + "\shared")
    $sdkIncUm = Join-Path $sdkRoot ("Include\" + $selectedSdkVer + "\um")
    $sdkIncWinrt = Join-Path $sdkRoot ("Include\" + $selectedSdkVer + "\winrt")
    $msvcLib = Join-Path $selectedMsvcDir 'lib\x64'
    $sdkLibUcrt = Join-Path $sdkRoot ("Lib\" + $selectedSdkVer + "\ucrt\x64")
    $sdkLibUm = Join-Path $sdkRoot ("Lib\" + $selectedSdkVer + "\um\x64")

    $env:PATH = "$msvcBin;$sdkBin;$env:PATH"
    $env:INCLUDE = "$msvcInc;$sdkIncUcrt;$sdkIncShared;$sdkIncUm;$sdkIncWinrt"
    $env:LIB = "$msvcLib;$sdkLibUcrt;$sdkLibUm"
    $env:VCINSTALLDIR = ($selectedVcRoot.TrimEnd('\') + '\')
    $env:VCToolsInstallDir = ($selectedMsvcDir.TrimEnd('\') + '\')
    $env:CL = '/Fo"' + $resolvedClObj + '/"'
}

function Invoke-VercelEnvAdd {
    param(
        [Parameter(Mandatory = $true)]
        [string]$VarName,
        [Parameter(Mandatory = $true)]
        [string]$VarValue,
        [Parameter(Mandatory = $true)]
        [string]$TargetEnv
    )
    if ($VarName -notmatch '^[A-Z][A-Z0-9_]*$') {
        throw ("非法的环境变量名（仅允许大写字母、数字与下划线）: " + $VarName)
    }
    if ($TargetEnv -notmatch '^(production|preview|development)$') {
        throw ("非法的 Vercel 目标环境名: " + $TargetEnv)
    }

    Write-Info ("写入 Vercel 环境变量: " + $VarName + " -> " + $TargetEnv)

    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    $bytes = $utf8NoBom.GetBytes($VarValue)
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = 'cmd.exe'
    $psi.Arguments = ("/d /c vercel env add {0} {1}" -f $VarName, $TargetEnv)
    $psi.UseShellExecute = $false
    $psi.RedirectStandardInput = $true
    $psi.WorkingDirectory = (Get-Location).Path

    $proc = $null
    try {
        $proc = [System.Diagnostics.Process]::Start($psi)
        if ($null -eq $proc) {
            throw ("无法启动 vercel env add 进程写入环境变量 " + $VarName)
        }
        $proc.StandardInput.BaseStream.Write($bytes, 0, $bytes.Length)
        $proc.StandardInput.BaseStream.Flush()
        $proc.StandardInput.Close()
        $proc.WaitForExit()
        $exitCode = $proc.ExitCode
    } finally {
        [Array]::Clear($bytes, 0, $bytes.Length)
        if ($null -ne $proc) {
            $proc.Dispose()
        }
    }

    if ($exitCode -ne 0) {
        throw ("写入环境变量 {0} 失败 (退出码 {1})；若该变量已存在，可先执行 vercel env rm {0} {2} 或在 Vercel Dashboard 中更新。" -f $VarName, $exitCode, $TargetEnv)
    }
    Write-Ok ("已写入环境变量: " + $VarName + " (" + $TargetEnv + ")，已按 UTF-8 无换行精准写入")
}

function Show-GeneratedSecrets {
    param(
        [string]$SessionSecret,
        [string]$InstallCode,
        [string]$TargetEnv
    )
    Write-Host ""
    Write-Host "=== 密码学安全随机密钥（仅内存生成，未写入任何仓库文件） ===" -ForegroundColor Cyan
    Write-Host ("OWNCORE_SESSION_SECRET=" + $SessionSecret) -ForegroundColor White
    Write-Host ("OWNCORE_INSTALL_CODE=" + $InstallCode) -ForegroundColor White
    Write-Host ""
    Write-Info "参数规格验证："
    Write-Host ("  - OWNCORE_SESSION_SECRET: 32 字节随机数 -> Base64url ({0} 字符，256-bit 熵，满足 >= 32 字节要求)" -f $SessionSecret.Length) -ForegroundColor Gray
    Write-Host ("  - OWNCORE_INSTALL_CODE:   18 字节随机数 -> Base64url ({0} 字符，144-bit 熵，一次性初始化使用)" -f $InstallCode.Length) -ForegroundColor Gray
    Write-Host ""
    Write-Info "写入 Vercel 环境变量指引："
    Write-Host "  方式 1（推荐，Vercel Dashboard）: Project Settings -> Environment Variables 粘贴上述两项键值。" -ForegroundColor Gray
    Write-Host ("  方式 2（Vercel CLI）: 依次执行 vercel env add OWNCORE_SESSION_SECRET " + $TargetEnv + " 与 vercel env add OWNCORE_INSTALL_CODE " + $TargetEnv) -ForegroundColor Gray
    Write-Host "  方式 3（一键助手）:   执行 .\scripts\deploy-vercel.ps1 -GenerateSecrets -InitEnv -Prod" -ForegroundColor Gray
    Write-WarnLine "安全提示: 严禁将上述明文密钥提交至 Git 仓库；首次访问 /install 完成管理员初始化后，请立即从 Vercel 删除 OWNCORE_INSTALL_CODE 并重新部署。"
}

# ==============================================================================
# 主执行流程
# ==============================================================================

$repoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$targetVercelEnv = 'preview'
if ($Prod) {
    $targetVercelEnv = 'production'
}

Push-Location -LiteralPath $repoRoot
try {
    Write-Host "==============================================================================" -ForegroundColor Cyan
    Write-Host "  OwnCore.RDP Vercel Serverless 部署与密钥初始化助手（Windows PowerShell 5.1）" -ForegroundColor Cyan
    if ($DryRun) {
        Write-Host "  运行模式: DRY-RUN（零修改、仅核对检查表与执行计划）" -ForegroundColor Magenta
    } elseif ($GenerateSecrets -and (-not $InitEnv) -and (-not $Prod)) {
        Write-Host "  运行模式: 安全密钥生成（纯内存，零磁盘写入）" -ForegroundColor Green
    } else {
        Write-Host ("  目标环境: " + $targetVercelEnv) -ForegroundColor Green
    }
    Write-Host "==============================================================================" -ForegroundColor Cyan

    # 1. 若请求生成随机密钥，先在内存中安全生成
    $generatedSessionSecret = $null
    $generatedInstallCode = $null
    if ($GenerateSecrets) {
        # 32 字节 -> 43 字符 Base64url (256-bit)
        $generatedSessionSecret = New-CryptoBase64UrlToken -ByteLength 32
        # 18 字节 -> 精确 24 字符 Base64url (144-bit)
        $generatedInstallCode = New-CryptoBase64UrlToken -ByteLength 18
        Show-GeneratedSecrets -SessionSecret $generatedSessionSecret -InstallCode $generatedInstallCode -TargetEnv $targetVercelEnv

        # 单独调用 -GenerateSecrets 时直接完成返回，不要求已安装 vercel CLI
        if ((-not $InitEnv) -and (-not $Prod) -and (-not $DryRun)) {
            Write-Host ""
            Write-Ok "密钥生成完成（零落盘）。"
            return
        }
    }

    # 2. 检查仓库 Monorepo 结构（server-vercel 依赖 ../crates/owncore-server-core）
    Write-Host ""
    Write-Host "=== [1/4] 检查 Monorepo 服务端入口与 Vercel 项目关联 ===" -ForegroundColor White

    $requiredFiles = @(
        'Cargo.toml',
        'Cargo.lock',
        'server-vercel\Cargo.toml',
        'server-vercel\api\index.rs',
        'server-vercel\vercel.json'
    )
    foreach ($rel in $requiredFiles) {
        $fullPath = Join-Path $repoRoot $rel
        if (-not (Test-Path -LiteralPath $fullPath)) {
            throw ("缺少部署必需文件: " + $rel)
        }
    }
    Write-Ok "已确认 Monorepo 服务端入口文件完整（server-vercel/Cargo.toml、api/index.rs、vercel.json）。"

    $rootVercelProject = Join-Path $repoRoot '.vercel\project.json'
    $subVercelProject = Join-Path $repoRoot 'server-vercel\.vercel\project.json'

    if (Test-Path -LiteralPath $rootVercelProject) {
        Write-Ok "检测到仓库根目录 .vercel\project.json（已关联 Vercel 项目）。"
    } elseif (Test-Path -LiteralPath $subVercelProject) {
        Write-WarnLine "检测到 server-vercel\.vercel\project.json，但仓库根目录缺少 .vercel\project.json。"
        Write-Info "因 server-vercel 依赖上层 ../crates/owncore-server-core 与根 Cargo.toml，请在仓库根目录执行 vercel link，并在 Vercel 项目设置中将 Root Directory 设为 server-vercel 且开启 Include files outside the root directory。"
    } else {
        Write-WarnLine "尚未在仓库根目录检测到 .vercel\project.json（首次部署需先执行 vercel link 关联项目）。"
    }

    Write-Info "Monorepo 关键配置要求（Vercel Dashboard -> Project Settings -> General）："
    Write-Host "  1. Root Directory 设置为: server-vercel" -ForegroundColor Gray
    Write-Host "  2. 开启选项: Include files outside the root directory in the Build Step" -ForegroundColor Gray
    Write-Host "  3. CLI 部署请始终从仓库根目录执行 vercel / vercel --prod（上传完整 Workspace 依赖）。" -ForegroundColor Gray

    # 3. 检查 Vercel CLI 与服务端预编译
    Write-Host ""
    Write-Host "=== [2/4] 校验 Vercel CLI 与 Rust 服务端编译 ===" -ForegroundColor White

    $hasVercelCli = Test-CommandExists -Name 'vercel'
    if ($hasVercelCli) {
        Write-Ok "已检测到 vercel CLI。"
    } else {
        if ($DryRun) {
            Write-WarnLine "当前环境未检测到 vercel CLI；正式部署前请先执行: npm install -g vercel"
        } else {
            throw "未检测到 vercel CLI，请先安装: npm install -g vercel；安装后执行 vercel login 登录。"
        }
    }

    if ($SkipCheck) {
        Write-WarnLine "已传入 -SkipCheck，跳过 cargo check -p owncore-server-vercel 编译预检。"
    } elseif ($DryRun) {
        Write-DryPlan "正式执行前将运行: cargo check -p owncore-server-vercel（确认 Serverless 入口零编译错误）"
    } else {
        if (-not (Test-CommandExists -Name 'cargo')) {
            throw "未检测到 cargo，请先安装 Rust 工具链或使用 -SkipCheck 跳过本地编译检查。"
        }
        Initialize-MsvcEnvironmentIfNeeded -RepoRoot $repoRoot -IsDryRun $false
        Write-Info "运行服务端编译预检: cargo check -p owncore-server-vercel"
        & cargo check -p owncore-server-vercel
        if ($LASTEXITCODE -ne 0) {
            throw ("cargo check -p owncore-server-vercel 失败 (退出码 {0})，已阻止部署。" -f $LASTEXITCODE)
        }
        Write-Ok "owncore-server-vercel 本地编译预检通过。"
    }

    # 4. 环境变量检查与 -InitEnv 写入
    Write-Host ""
    Write-Host "=== [3/4] 核对 Vercel 运行环境变量 ===" -ForegroundColor White

    $envSpecs = @(
        [PSCustomObject]@{ Name = 'TURSO_DATABASE_URL';    Secret = $false; Required = $true;  DefaultVal = ''; Hint = 'Turso 远程数据库地址，例如 libsql://owncore-rdp-org.turso.io' },
        [PSCustomObject]@{ Name = 'TURSO_AUTH_TOKEN';      Secret = $true;  Required = $true;  DefaultVal = ''; Hint = 'Turso 读写认证 JWT Token' },
        [PSCustomObject]@{ Name = 'OWNCORE_ORIGIN';        Secret = $false; Required = $true;  DefaultVal = ''; Hint = '对外访问规范源（末尾无 /），例如 https://your-app.vercel.app' },
        [PSCustomObject]@{ Name = 'OWNCORE_RP_ID';         Secret = $false; Required = $true;  DefaultVal = ''; Hint = 'WebAuthn RP ID（与域名主机名一致），例如 your-app.vercel.app' },
        [PSCustomObject]@{ Name = 'OWNCORE_SESSION_SECRET';Secret = $true;  Required = $true;  DefaultVal = $generatedSessionSecret; Hint = '至少 32 字节高熵密钥（可用 -GenerateSecrets 生成）' },
        [PSCustomObject]@{ Name = 'OWNCORE_INSTALL_CODE';  Secret = $true;  Required = $true;  DefaultVal = $generatedInstallCode;   Hint = '首次 /install 一次性安装码（初始化后请删除）' },
        [PSCustomObject]@{ Name = 'OWNCORE_COOKIE_SECURE'; Secret = $false; Required = $false; DefaultVal = 'true';        Hint = 'HTTPS 生产环境必须为 true' },
        [PSCustomObject]@{ Name = 'OWNCORE_TRUST_PROXY';   Secret = $false; Required = $false; DefaultVal = 'true';        Hint = 'Vercel 边缘代理下建议设为 true' },
        [PSCustomObject]@{ Name = 'OWNCORE_RP_NAME';       Secret = $false; Required = $false; DefaultVal = 'OwnCore.RDP'; Hint = 'WebAuthn / TOTP 展示名称' }
    )

    foreach ($spec in $envSpecs) {
        $currentVal = [Environment]::GetEnvironmentVariable($spec.Name)
        $statusText = '[未设置]'
        $color = 'Yellow'
        if (-not [string]::IsNullOrWhiteSpace($currentVal)) {
            if ($spec.Secret) {
                $statusText = '[当前环境已设置 (已脱敏)]'
            } else {
                $statusText = ('[当前环境已设置: ' + $currentVal + ']')
            }
            $color = 'Green'
        } elseif (-not [string]::IsNullOrWhiteSpace($spec.DefaultVal)) {
            if ($spec.Secret) {
                $statusText = '[已由本次 -GenerateSecrets 在内存生成 (已脱敏)]'
            } else {
                $statusText = ('[推荐默认值: ' + $spec.DefaultVal + ']')
            }
            $color = 'Cyan'
        }
        Write-Host ("  - {0,-24} {1}  ({2})" -f $spec.Name, $statusText, $spec.Hint) -ForegroundColor $color
    }

    if ($InitEnv) {
        if ($DryRun) {
            Write-Host ""
            Write-DryPlan ("-InitEnv 正式执行时将交互式核对上述环境变量，并按需通过标准输入调用: vercel env add <VAR_NAME> " + $targetVercelEnv)
        } else {
            Write-Host ""
            Write-Info ("开始为 Vercel [" + $targetVercelEnv + "] 环境配置环境变量（留空直接跳过，敏感项采用隐式输入且绝不落盘）：")
            $capturedOrigin = [Environment]::GetEnvironmentVariable('OWNCORE_ORIGIN')

            foreach ($spec in $envSpecs) {
                $candidateVal = [Environment]::GetEnvironmentVariable($spec.Name)
                if ([string]::IsNullOrWhiteSpace($candidateVal) -and (-not [string]::IsNullOrWhiteSpace($spec.DefaultVal))) {
                    $candidateVal = $spec.DefaultVal
                }
                if ($spec.Name -eq 'OWNCORE_RP_ID' -and [string]::IsNullOrWhiteSpace($candidateVal) -and (-not [string]::IsNullOrWhiteSpace($capturedOrigin))) {
                    try {
                        $parsedUri = [System.Uri]$capturedOrigin
                        if (-not [string]::IsNullOrWhiteSpace($parsedUri.Host)) {
                            $candidateVal = $parsedUri.Host
                        }
                    } catch {
                        $candidateVal = ''
                    }
                }

                $valueToPush = ''
                if (-not [string]::IsNullOrWhiteSpace($candidateVal)) {
                    $displayLabel = $candidateVal
                    if ($spec.Secret) {
                        $displayLabel = '<已准备，长度 ' + $candidateVal.Length + ' 字符，脱敏显示>'
                    }
                    $confirm = Read-Host ("是否将 " + $spec.Name + " (" + $displayLabel + ") 写入 Vercel [" + $targetVercelEnv + "]? (y/N)")
                    if ($confirm -match '^(y|yes)$') {
                        $valueToPush = $candidateVal
                    }
                } else {
                    if ($spec.Secret) {
                        $sec = Read-Host ("请输入 " + $spec.Name + "（" + $spec.Hint + "，留空跳过）") -AsSecureString
                        if ($null -ne $sec -and $sec.Length -gt 0) {
                            $valueToPush = ConvertFrom-SecureStringToPlain -SecureValue $sec
                        }
                    } else {
                        $plain = Read-Host ("请输入 " + $spec.Name + "（" + $spec.Hint + "，留空跳过）")
                        if (-not [string]::IsNullOrWhiteSpace($plain)) {
                            $valueToPush = $plain.Trim()
                        }
                    }
                }

                if (-not [string]::IsNullOrWhiteSpace($valueToPush)) {
                    if ($spec.Name -eq 'OWNCORE_ORIGIN') {
                        $valueToPush = $valueToPush.TrimEnd('/')
                        $capturedOrigin = $valueToPush
                    }
                    Invoke-VercelEnvAdd -VarName $spec.Name -VarValue $valueToPush -TargetEnv $targetVercelEnv
                }
            }

            Write-Ok ("环境变量初始化流程完成（目标环境: " + $targetVercelEnv + "）。")
            $deployNow = Read-Host ("是否立即从仓库根目录执行 Vercel [" + $targetVercelEnv + "] 部署？(y/N)")
            if ($deployNow -notmatch '^(y|yes)$') {
                Write-Info "已跳过立即部署；准备就绪后可执行："
                if ($Prod) {
                    Write-Host "  .\scripts\deploy-vercel.ps1 -Prod" -ForegroundColor Yellow
                } else {
                    Write-Host "  .\scripts\deploy-vercel.ps1" -ForegroundColor Yellow
                }
                return
            }
        }
    }

    # 5. 执行 Vercel 部署（或输出 Dry-Run 完整部署检查表与命令）
    Write-Host ""
    Write-Host "=== [4/4] 执行 Vercel Serverless 部署 ===" -ForegroundColor White

    $deployArgs = @()
    $deployDisplay = 'vercel'
    if ($Prod) {
        $deployArgs = @('--prod')
        $deployDisplay = 'vercel --prod'
    }

    if ($DryRun) {
        Write-DryPlan ("将从仓库根目录 (" + $repoRoot + ") 执行: " + $deployDisplay)
        Write-Host ""
        Write-Info "上线前完整部署核对清单："
        Write-Host "  1. 已在 Turso 创建远程数据库并获取 TURSO_DATABASE_URL 与 TURSO_AUTH_TOKEN。" -ForegroundColor Gray
        Write-Host "  2. Vercel Project Settings -> General -> Root Directory = server-vercel，并开启 Include files outside the root directory。" -ForegroundColor Gray
        Write-Host "  3. 已配置 OWNCORE_ORIGIN、OWNCORE_RP_ID、OWNCORE_SESSION_SECRET、OWNCORE_INSTALL_CODE、OWNCORE_COOKIE_SECURE=true、OWNCORE_TRUST_PROXY=true。" -ForegroundColor Gray
        Write-Host "  4. 部署完成后访问 https://<your-domain>/healthz 确认返回 HTTP 200 与 {""status"":""ok"",""protocol_version"":1}。" -ForegroundColor Gray
        Write-Host "  5. 访问 https://<your-domain>/install 完成首位管理员初始化并绑定 Passkey / TOTP，随后立即删除 OWNCORE_INSTALL_CODE 并重新部署。" -ForegroundColor Gray
        Write-Host "  6. 后续通过 GitHub 推送自动部署：直接执行 .\scripts\release.ps1 即可默认递增版本、打标签并自动推送，同步触发 Vercel 生产构建与 GitHub Release。" -ForegroundColor Gray
        Write-Host ""
        Write-Ok "DRY-RUN 检查完成，未对本地仓库或远程 Vercel 项目产生任何修改。"
        return
    }

    Write-Info ("从仓库根目录执行部署命令: " + $deployDisplay)
    & vercel @deployArgs
    if ($LASTEXITCODE -ne 0) {
        throw ("Vercel 部署失败 (退出码 {0})；请确认已执行 vercel login / vercel link 且 Root Directory 为 server-vercel。" -f $LASTEXITCODE)
    }

    Write-Host ""
    Write-Ok ("Vercel [" + $targetVercelEnv + "] 部署已完成。")
    Write-Info "部署后必做验收："
    Write-Host "  1. 访问 https://<your-domain>/healthz 验证服务返回 HTTP 200 与 protocol_version=1。" -ForegroundColor Gray
    Write-Host "  2. 首次部署请打开 https://<your-domain>/install 完成管理员初始化，完成后立即在 Vercel 删除 OWNCORE_INSTALL_CODE 并重新部署。" -ForegroundColor Gray
} finally {
    Pop-Location
}
