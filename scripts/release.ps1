#Requires -Version 5.1
<#
.SYNOPSIS
    OwnCore.RDP 极速发布脚本：一键递增版本号、同步 Cargo.lock、规范中文提交打标签并自动推送触发云端 Release。

.DESCRIPTION
    严格兼容 Windows PowerShell 5.1，默认定位为轻量化发版触发器（不重复执行本地全量门禁与本地 Release 编译，
    将全工作区 fmt / clippy / test / 互操作校验与 Windows/Linux 多平台瘦身构建交由 GitHub Actions 云端统一完成）：
      1. 检查基础发布工具（git / cargo；仅在显式启用 -Verify 或 -LocalBuild 时才探测 rustc / node / MSVC / SDK）；
      2. 校验 Git 工作区状态、当前分支、远端仓库与目标标签 vX.Y.Z；
      3. 自动递增根 Cargo.toml 中 [workspace.package] 版本号，并通过 cargo metadata --offline 快速同步 Cargo.lock（零编译）；
      4. 使用 UTF-8 无 BOM 临时文件完成中文规范提交与附注标签，并自动清理临时文件；
      5. 默认自动推送分支与标签到远端，触发 GitHub Actions Release 构建发布与 Vercel 生产部署（传入 -NoPush 可仅留本地）。

    如确需在本地额外执行门禁校验或本地构建归档至 dist/，可按需显式传入 -Verify、-LocalBuild 或 -BuildServer。

.EXAMPLE
    .\scripts\release.ps1 -DryRun

.EXAMPLE
    .\scripts\release.ps1

.EXAMPLE
    .\scripts\release.ps1 -Bump minor -Message "新增多机群控优化与桌面端体验改进"

.EXAMPLE
    .\scripts\release.ps1 -Bump minor -NoPush

.EXAMPLE
    .\scripts\release.ps1 -Version 1.0.0 -Remote https://github.com/owner/OwnCore.RDP.git

.EXAMPLE
    .\scripts\release.ps1 -Bump patch -Verify -LocalBuild -BuildServer
#>
[CmdletBinding()]
param(
    [ValidateSet('patch', 'minor', 'major', 'none')]
    [string]$Bump = 'patch',

    [string]$Version = '',

    [string]$Message = '',

    [string]$Remote = '',

    [switch]$ForceRemote,

    [string]$Branch = '',

    [switch]$Verify,

    [switch]$LocalBuild,

    [switch]$BuildServer,

    [switch]$Push,

    [switch]$NoPush,

    [switch]$SkipTests,

    [switch]$SkipBuild,

    [switch]$AllowDirty,

    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# ==============================================================================
# 基础输出与文件工具函数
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

function Write-StepHeader {
    param(
        [int]$Index,
        [int]$Total,
        [string]$Title
    )
    Write-Host ""
    Write-Host ("=== [步骤 {0}/{1}] {2} ===" -f $Index, $Total, $Title) -ForegroundColor White
}

function Write-Utf8NoBomLf {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,
        [Parameter(Mandatory = $true)]
        [string]$Content
    )
    $normalized = $Content.Replace("`r`n", "`n").Replace("`r", "`n")
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $normalized, $utf8NoBom)
}

function Invoke-NativeChecked {
    param(
        [Parameter(Mandatory = $true)]
        [string]$FilePath,
        [string[]]$Arguments = @(),
        [string]$Description = ''
    )
    $argDisplay = ''
    if ($Arguments.Count -gt 0) {
        $argDisplay = ' ' + ($Arguments -join ' ')
    }
    if ($Description) {
        Write-Info ($Description + ": " + $FilePath + $argDisplay)
    } else {
        Write-Info ("执行命令: " + $FilePath + $argDisplay)
    }

    $resolvedCmd = Get-Command -Name $FilePath -ErrorAction Stop | Select-Object -First 1
    $prevAction = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $global:LASTEXITCODE = 0
        & $resolvedCmd @Arguments
        $exitCode = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevAction
    }
    if ($exitCode -ne 0) {
        throw ("命令执行失败 (退出码 {0}): {1}{2}" -f $exitCode, $FilePath, $argDisplay)
    }
}

function Invoke-GitCapture {
    param(
        [string[]]$Arguments
    )
    $prevAction = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = & git @Arguments 2>$null
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevAction
    }
    return [PSCustomObject]@{
        ExitCode = $code
        Lines    = @($output)
        Text     = (($output | Out-String).Trim())
    }
}

function Test-CommandExists {
    param([string]$Name)
    $cmd = Get-Command -Name $Name -ErrorAction SilentlyContinue
    return ($null -ne $cmd)
}

function Get-SortedVersionDirs {
    param([string]$BaseDir)
    if (-not (Test-Path -LiteralPath $BaseDir)) {
        return @()
    }
    $dirs = Get-ChildItem -LiteralPath $BaseDir -Directory -ErrorAction SilentlyContinue
    if ($null -eq $dirs) {
        return @()
    }
    $parsed = @()
    foreach ($d in $dirs) {
        if ($null -eq $d) {
            continue
        }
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

function Initialize-MsvcAndSdkEnvironment {
    param(
        [string]$RepoRoot,
        [bool]$IsDryRun
    )

    $hasLink = Test-CommandExists -Name 'link.exe'
    $hasRc = Test-CommandExists -Name 'rc.exe'
    $hasInclude = -not [string]::IsNullOrWhiteSpace($env:INCLUDE)
    $hasLib = -not [string]::IsNullOrWhiteSpace($env:LIB)

    if ($hasLink -and $hasRc -and $hasInclude -and $hasLib) {
        Write-Ok "已检测到可用的 MSVC 与 Windows SDK 环境（link.exe 与 rc.exe 均已在 PATH 中）。"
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
        $toolsBase = Join-Path $vcRoot 'Tools\MSVC'
        $candidates = Get-SortedVersionDirs -BaseDir $toolsBase
        foreach ($cand in $candidates) {
            $linkCandidate = Join-Path $cand.FullName 'bin\Hostx64\x64\link.exe'
            if (Test-Path -LiteralPath $linkCandidate) {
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
    $sdkBinBase = Join-Path $sdkRoot 'bin'
    $sdkCandidates = Get-SortedVersionDirs -BaseDir $sdkBinBase
    foreach ($cand in $sdkCandidates) {
        $rcCandidate = Join-Path $cand.FullName 'x64\rc.exe'
        $ucrtInclude = Join-Path $sdkRoot ("Include\" + $cand.Name + "\ucrt")
        $umLib = Join-Path $sdkRoot ("Lib\" + $cand.Name + "\um\x64")
        if ((Test-Path -LiteralPath $rcCandidate) -and (Test-Path -LiteralPath $ucrtInclude) -and (Test-Path -LiteralPath $umLib)) {
            $selectedSdkVer = $cand.Name
            break
        }
    }

    if ($null -eq $selectedMsvcDir -or $null -eq $selectedSdkVer) {
        if ($IsDryRun) {
            Write-WarnLine "未自动定位到完整的 VS 2022 BuildTools 或 Windows 10/11 SDK；若当前终端非 VS Developer Prompt，正式编译前请安装 C++ 生成工具与 Windows SDK。"
            return
        }
        if (-not $hasLink) {
            throw "未找到 MSVC link.exe，请安装 Visual Studio 2022 BuildTools（含 C++ 桌面开发工具与 Windows SDK）。"
        }
        if (-not $hasRc) {
            Write-WarnLine "未自动定位到 Windows SDK rc.exe，桌面端资源嵌入（build.rs）将尝试自行探测。"
        }
        return
    }

    if ($IsDryRun) {
        Write-DryPlan ("已自动探测到 MSVC 工具链: " + $selectedMsvcDir)
        Write-DryPlan ("已自动探测到 Windows SDK: " + $selectedSdkVer + "（正式执行时将注入 PATH / INCLUDE / LIB / CL 环境变量）")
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

    Write-Ok ("已自动注入 MSVC (" + (Split-Path -Leaf $selectedMsvcDir) + ") 与 Windows SDK (" + $selectedSdkVer + ") 编译环境。")
}

# ==============================================================================
# Cargo.toml 版本读取与精准更新函数
# ==============================================================================

function Get-WorkspaceVersionFromCargoToml {
    param([string]$CargoTomlPath)
    if (-not (Test-Path -LiteralPath $CargoTomlPath)) {
        throw ("未找到根 Cargo.toml: " + $CargoTomlPath)
    }
    $lines = [System.IO.File]::ReadAllLines($CargoTomlPath, [System.Text.Encoding]::UTF8)
    $inWorkspacePkg = $false
    foreach ($line in $lines) {
        $trimmed = $line.Trim()
        if ($trimmed -match '^\[(.+)\]$') {
            $sectionName = $Matches[1].Trim()
            $inWorkspacePkg = ($sectionName -eq 'workspace.package')
            continue
        }
        if ($inWorkspacePkg -and $trimmed -match '^version\s*=\s*"([^"]+)"') {
            return $Matches[1]
        }
    }
    throw "未在根 Cargo.toml 的 [workspace.package] 段中找到 version 字段。"
}

function Resolve-TargetVersion {
    param(
        [string]$CurrentVersion,
        [string]$BumpMode,
        [string]$ExplicitVersion
    )
    $semverRegex = '^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$'
    if ($CurrentVersion -notmatch $semverRegex) {
        throw ("当前 Cargo.toml 版本号格式无效（要求 X.Y.Z）: " + $CurrentVersion)
    }

    if (-not [string]::IsNullOrWhiteSpace($ExplicitVersion)) {
        $trimmedExplicit = $ExplicitVersion.Trim()
        if ($trimmedExplicit -notmatch $semverRegex) {
            throw ("参数 -Version 格式无效（必须为严格语义化版本 X.Y.Z，例如 0.2.0）: " + $trimmedExplicit)
        }
        return $trimmedExplicit
    }

    $parts = $CurrentVersion.Split('.')
    $major = [int]$parts[0]
    $minor = [int]$parts[1]
    $patch = [int]$parts[2]

    switch ($BumpMode) {
        'patch' { return ("{0}.{1}.{2}" -f $major, $minor, ($patch + 1)) }
        'minor' { return ("{0}.{1}.0" -f $major, ($minor + 1)) }
        'major' { return ("{0}.0.0" -f ($major + 1)) }
        'none'  { return $CurrentVersion }
        default { throw ("不支持的 -Bump 参数值: " + $BumpMode) }
    }
}

function Update-WorkspaceVersionInCargoToml {
    param(
        [string]$CargoTomlPath,
        [string]$NewVersion
    )
    $rawContent = [System.IO.File]::ReadAllText($CargoTomlPath, [System.Text.Encoding]::UTF8)
    $normalized = $rawContent.Replace("`r`n", "`n").Replace("`r", "`n")
    $hasTrailingNewline = $normalized.EndsWith("`n")
    $lines = $normalized.Split("`n")
    if ($hasTrailingNewline -and $lines.Length -gt 0 -and $lines[$lines.Length - 1] -eq '') {
        $lines = $lines[0..($lines.Length - 2)]
    }

    $inWorkspacePkg = $false
    $replacedCount = 0
    for ($i = 0; $i -lt $lines.Length; $i++) {
        $trimmed = $lines[$i].Trim()
        if ($trimmed -match '^\[(.+)\]$') {
            $sectionName = $Matches[1].Trim()
            $inWorkspacePkg = ($sectionName -eq 'workspace.package')
            continue
        }
        if ($inWorkspacePkg -and $lines[$i] -match '^(\s*version\s*=\s*")([^"]+)(".*)$') {
            $lines[$i] = $Matches[1] + $NewVersion + $Matches[3]
            $replacedCount++
        }
    }

    if ($replacedCount -ne 1) {
        throw ("更新 Cargo.toml [workspace.package] 版本号失败（预期匹配 1 处，实际匹配 {0} 处）。" -f $replacedCount)
    }

    $updated = ($lines -join "`n")
    if ($hasTrailingNewline) {
        $updated = $updated + "`n"
    }
    Write-Utf8NoBomLf -Path $CargoTomlPath -Content $updated
}

function Get-WorkspaceMemberCount {
    param([string]$CargoTomlPath)
    $lines = [System.IO.File]::ReadAllLines($CargoTomlPath, [System.Text.Encoding]::UTF8)
    $inMembers = $false
    $count = 0
    foreach ($line in $lines) {
        $trimmed = $line.Trim()
        if ($trimmed -match '^members\s*=\s*\[') {
            $inMembers = $true
            continue
        }
        if ($inMembers) {
            if ($trimmed.StartsWith(']')) {
                break
            }
            if ($trimmed -match '^"[^"]+"') {
                $count++
            }
        }
    }
    return $count
}

# ==============================================================================
# 主执行流程
# ==============================================================================

$repoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$cargoTomlPath = Join-Path $repoRoot 'Cargo.toml'
$cargoLockPath = Join-Path $repoRoot 'Cargo.lock'

if ($Push -and $NoPush) {
    throw "参数 -Push 与 -NoPush 互斥，请仅指定其中一个（默认已开启自动推送）。"
}

$shouldPush = -not [bool]$NoPush
$runLocalVerify = [bool]$Verify -and (-not [bool]$SkipTests)
$runLocalBuild = ([bool]$LocalBuild -or [bool]$BuildServer) -and (-not [bool]$SkipBuild)
$totalSteps = 5
if ($runLocalVerify) { $totalSteps++ }
if ($runLocalBuild) { $totalSteps++ }
$stepIndex = 0

$versionFilesMutated = $false
$versionFilesStaged = $false
$versionCommitted = $false
$origCargoTomlBytes = $null
$hadCargoLock = $false
$origCargoLockBytes = $null

Push-Location -LiteralPath $repoRoot
try {
    Write-Host "==============================================================================" -ForegroundColor Cyan
    Write-Host "  OwnCore.RDP 自动版本递进与发布流水线（Windows PowerShell 5.1）" -ForegroundColor Cyan
    if ($DryRun) {
        Write-Host "  运行模式: DRY-RUN（零磁盘修改、零编译、零提交、零推送）" -ForegroundColor Magenta
    } else {
        Write-Host "  运行模式: 正式发布执行" -ForegroundColor Green
    }
    $pushPolicyText = if ($shouldPush) {
        "自动推送分支与标签触发云端 Release"
    } else {
        "已指定 -NoPush（仅本地提交与打标签，不推送远端）"
    }
    if (-not $runLocalVerify -and -not $runLocalBuild) {
        Write-Host ("  发布策略: 极速云端发布（默认跳过本地门禁与本地编译；" + $pushPolicyText + "）") -ForegroundColor Gray
    } else {
        $enabledStages = @()
        if ($runLocalVerify) { $enabledStages += "本地门禁(-Verify)" }
        if ($runLocalBuild) { $enabledStages += "本地编译(-LocalBuild)" }
        Write-Host ("  发布策略: 附加本地阶段 -> " + ($enabledStages -join " + ") + "；" + $pushPolicyText) -ForegroundColor Yellow
    }
    Write-Host "==============================================================================" -ForegroundColor Cyan

    # --------------------------------------------------------------------------
    # 步骤 1: 基础工具探测（仅在显式启用本地验证/本地构建时才探测编译工具链）
    # --------------------------------------------------------------------------
    $stepIndex++
    $step1Title = if ($runLocalVerify -or $runLocalBuild) {
        "基础工具与 MSVC / Windows SDK 编译环境探测"
    } else {
        "基础发布工具探测（极速模式，不触发本地编译）"
    }
    Write-StepHeader -Index $stepIndex -Total $totalSteps -Title $step1Title

    $requiredTools = @('git', 'cargo')
    if ($runLocalVerify -or $runLocalBuild) {
        $requiredTools += 'rustc'
    }
    foreach ($tool in $requiredTools) {
        if (-not (Test-CommandExists -Name $tool)) {
            throw ("缺少必要命令行工具: " + $tool + "，请先安装并确保已加入 PATH。")
        }
    }

    $cargoVer = (& cargo --version)
    Write-Ok ("发布基础工具就绪: " + $cargoVer)

    if ($runLocalVerify -or $runLocalBuild) {
        $rustcVer = (& rustc --version)
        Write-Ok ("本地编译工具就绪: " + $rustcVer)
    }

    if ($runLocalVerify) {
        if (Test-CommandExists -Name 'node') {
            $nodeVer = (& node --version)
            Write-Ok ("已检测到 Node.js: " + $nodeVer + "（用于 WebCrypto 双向互操作测试）")
        } else {
            if ($DryRun) {
                Write-WarnLine "未检测到 node；正式执行 -Verify 时将因无法运行 WebCrypto 互操作测试而中断。"
            } else {
                throw "未检测到 node，无法执行 scripts/test-webcrypto-interop.mjs；请安装 Node.js 或移除 -Verify。"
            }
        }
    }

    if ($runLocalVerify -or $runLocalBuild) {
        Initialize-MsvcAndSdkEnvironment -RepoRoot $repoRoot -IsDryRun ([bool]$DryRun)
    } else {
        Write-Info "当前为极速发布模式，已跳过 MSVC/SDK 探测、本地门禁验证与本地 Release 编译。"
    }

    # --------------------------------------------------------------------------
    # 步骤 2: 解析版本、校验 Git 工作区/分支/远端/标签
    # --------------------------------------------------------------------------
    $stepIndex++
    Write-StepHeader -Index $stepIndex -Total $totalSteps -Title "版本号计算与 Git 仓库状态校验"

    $currentVersion = Get-WorkspaceVersionFromCargoToml -CargoTomlPath $cargoTomlPath
    $targetVersion = Resolve-TargetVersion -CurrentVersion $currentVersion -BumpMode $Bump -ExplicitVersion $Version
    $targetTag = "v" + $targetVersion
    $versionChanged = ($targetVersion -ne $currentVersion)
    $memberCount = Get-WorkspaceMemberCount -CargoTomlPath $cargoTomlPath

    Write-Info ("当前工作区版本: v" + $currentVersion)
    if ($versionChanged) {
        Write-Ok ("目标发布版本:   " + $targetTag + "（由 v" + $currentVersion + " 递进，同步 " + $memberCount + " 个工作区包）")
    } else {
        Write-Info ("目标发布版本:   " + $targetTag + "（保持当前版本不变）")
    }

    # 分支校验
    $branchRes = Invoke-GitCapture -Arguments @('rev-parse', '--abbrev-ref', 'HEAD')
    if ($branchRes.ExitCode -ne 0 -or [string]::IsNullOrWhiteSpace($branchRes.Text) -or $branchRes.Text -eq 'HEAD') {
        throw "当前处于分离头指针（detached HEAD）状态，请先切换到目标分支（例如 main）后再运行发布脚本。"
    }
    $currentBranch = $branchRes.Text
    $targetBranch = $currentBranch
    if (-not [string]::IsNullOrWhiteSpace($Branch)) {
        $targetBranch = $Branch.Trim()
        if ($targetBranch -ne $currentBranch) {
            throw ("当前所在分支为 '{0}'，与 -Branch 指定的 '{1}' 不一致；请先执行 git checkout {1}。" -f $currentBranch, $targetBranch)
        }
    }
    Write-Ok ("发布目标分支:   " + $targetBranch)

    # 工作区干净校验
    $statusRes = Invoke-GitCapture -Arguments @('status', '--porcelain')
    if ($statusRes.ExitCode -ne 0) {
        throw "无法获取 git status，请确认当前目录位于有效的 Git 仓库中。"
    }
    $dirtyItems = @($statusRes.Lines | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    if ($dirtyItems.Count -gt 0) {
        if ($AllowDirty) {
            Write-WarnLine ("当前工作区存在 {0} 项未提交变更，已按 -AllowDirty 放行（提交时仅暂存 Cargo.toml 与 Cargo.lock）。" -f $dirtyItems.Count)
        } elseif ($DryRun) {
            Write-WarnLine ("当前工作区存在 {0} 项未提交变更；正式执行前请先清理工作区或显式传入 -AllowDirty。" -f $dirtyItems.Count)
        } else {
            Write-Host "当前未提交变更如下：" -ForegroundColor Yellow
            foreach ($item in $dirtyItems) {
                Write-Host ("  " + $item) -ForegroundColor Yellow
            }
            throw "工作区存在未提交变更，为避免误发已中止；请先提交/清理，或显式传入 -AllowDirty。"
        }
    } else {
        Write-Ok "Git 工作区干净，无未提交变更。"
    }

    # 目标标签防重复校验
    $tagCheck = Invoke-GitCapture -Arguments @('rev-parse', '--verify', '--quiet', ("refs/tags/" + $targetTag))
    if ($tagCheck.ExitCode -eq 0) {
        if ($DryRun) {
            Write-WarnLine ("本地标签 " + $targetTag + " 已存在；正式执行将被拦截，请使用 -Bump patch/minor/major 或指定新的 -Version。")
        } else {
            throw ("本地标签 " + $targetTag + " 已存在，禁止覆盖历史发布标签；请指定新的版本号。")
        }
    } else {
        Write-Ok ("目标标签 " + $targetTag + " 尚未存在，可用于本次发布。")
    }

    # 远端 origin 检查与配置
    $originRes = Invoke-GitCapture -Arguments @('remote', 'get-url', 'origin')
    $hasOrigin = ($originRes.ExitCode -eq 0 -and -not [string]::IsNullOrWhiteSpace($originRes.Text))
    $effectiveRemoteUrl = ''
    if ($hasOrigin) {
        $effectiveRemoteUrl = $originRes.Text
    }

    if (-not [string]::IsNullOrWhiteSpace($Remote)) {
        $desiredRemote = $Remote.Trim()
        if (-not $hasOrigin) {
            if ($DryRun) {
                Write-DryPlan ("将新增远端: git remote add origin " + $desiredRemote)
            } else {
                Invoke-NativeChecked -FilePath 'git' -Arguments @('remote', 'add', 'origin', $desiredRemote) -Description "配置 Git 远端 origin"
            }
            $effectiveRemoteUrl = $desiredRemote
            $hasOrigin = $true
        } elseif ($effectiveRemoteUrl -ne $desiredRemote) {
            if ($ForceRemote) {
                if ($DryRun) {
                    Write-DryPlan ("将按 -ForceRemote 更新远端: git remote set-url origin " + $desiredRemote + "（原地址: " + $effectiveRemoteUrl + "）")
                } else {
                    Invoke-NativeChecked -FilePath 'git' -Arguments @('remote', 'set-url', 'origin', $desiredRemote) -Description "更新 Git 远端 origin"
                }
                $effectiveRemoteUrl = $desiredRemote
            } else {
                throw ("远端 origin 已指向 '{0}'，与 -Remote '{1}' 不一致；如确需替换请追加 -ForceRemote。" -f $effectiveRemoteUrl, $desiredRemote)
            }
        } else {
            Write-Ok ("远端 origin 已匹配: " + $effectiveRemoteUrl)
        }
    } elseif ($hasOrigin) {
        Write-Ok ("当前远端 origin: " + $effectiveRemoteUrl)
    } else {
        if ($shouldPush) {
            if ($DryRun) {
                Write-WarnLine "未配置远端 origin 且未传入 -Remote；默认自动推送模式在正式执行时将中止（如需仅本地打标签可附加 -NoPush）。"
            } else {
                throw "默认自动推送需要配置 Git 远端 origin；请传入 -Remote <仓库地址>、先执行 git remote add origin <地址>，或附加 -NoPush 仅留在本地。"
            }
        } else {
            Write-WarnLine "尚未配置远端 origin（已传入 -NoPush，本地递进与打标签不受影响；后续推送前需配置 origin）。"
        }
    }

    # --------------------------------------------------------------------------
    # 步骤 3: 更新 Cargo.toml 版本并快速同步 Cargo.lock（零编译）
    # --------------------------------------------------------------------------
    $stepIndex++
    Write-StepHeader -Index $stepIndex -Total $totalSteps -Title "更新 Cargo.toml 工作区版本并快速同步 Cargo.lock"

    if ($versionChanged) {
        if ($DryRun) {
            Write-DryPlan ("将更新文件: Cargo.toml ([workspace.package] version: """ + $currentVersion + """ -> """ + $targetVersion + """)，保持 UTF-8 无 BOM 与 LF 行尾")
            Write-DryPlan ("将运行: cargo metadata --format-version 1 --offline（零编译快速同步 Cargo.lock 中全部 " + $memberCount + " 个工作区包版本）")
        } else {
            $origCargoTomlBytes = [System.IO.File]::ReadAllBytes($cargoTomlPath)
            $hadCargoLock = Test-Path -LiteralPath $cargoLockPath
            if ($hadCargoLock) {
                $origCargoLockBytes = [System.IO.File]::ReadAllBytes($cargoLockPath)
            }
            $versionFilesMutated = $true

            Update-WorkspaceVersionInCargoToml -CargoTomlPath $cargoTomlPath -NewVersion $targetVersion
            $verifiedVer = Get-WorkspaceVersionFromCargoToml -CargoTomlPath $cargoTomlPath
            if ($verifiedVer -ne $targetVersion) {
                throw ("Cargo.toml 写入后版本校验不一致: 期望 {0}，实际 {1}" -f $targetVersion, $verifiedVer)
            }
            Write-Ok ("已更新根 Cargo.toml 版本为 " + $targetVersion)

            Write-Info "运行 cargo metadata --offline 快速同步 Cargo.lock（不触发本地编译）..."
            $prevAction = $ErrorActionPreference
            $ErrorActionPreference = 'Continue'
            try {
                $global:LASTEXITCODE = 0
                $metaOutput = & cargo metadata --format-version 1 --offline
                $metaExitCode = $LASTEXITCODE
                if ($metaExitCode -ne 0) {
                    Write-WarnLine "离线同步 Cargo.lock 未成功，回退为在线 cargo metadata 重新同步..."
                    $global:LASTEXITCODE = 0
                    $metaOutput = & cargo metadata --format-version 1
                    $metaExitCode = $LASTEXITCODE
                }
            } finally {
                $ErrorActionPreference = $prevAction
            }
            if ($metaExitCode -ne 0) {
                throw ("cargo metadata 执行失败 (退出码 {0})" -f $metaExitCode)
            }
            $null = $metaOutput

            if (Test-Path -LiteralPath $cargoLockPath) {
                $lockText = [System.IO.File]::ReadAllText($cargoLockPath, [System.Text.Encoding]::UTF8)
                $owncoreMatches = [regex]::Matches($lockText, 'name = "owncore-[^"]+"\r?\nversion = "([^"]+)"')
                if ($owncoreMatches.Count -lt $memberCount) {
                    throw ("Cargo.lock 中识别到的工作区包数量异常（预期至少 {0} 个，实际 {1} 个）。" -f $memberCount, $owncoreMatches.Count)
                }
                $mismatched = @()
                foreach ($m in $owncoreMatches) {
                    if ($m.Groups[1].Value -ne $targetVersion) {
                        $mismatched += $m.Value
                    }
                }
                if ($mismatched.Count -gt 0) {
                    throw ("Cargo.lock 中仍有工作区包版本未同步至 {0}。" -f $targetVersion)
                }
                Write-Ok ("Cargo.lock 已同步完成（校验 {0} 个内部包均已对齐至 {1}）。" -f $owncoreMatches.Count, $targetVersion)
            } else {
                throw ("未找到预期生成的 Cargo.lock: " + $cargoLockPath)
            }
        }
    } else {
        if ($DryRun) {
            Write-DryPlan "版本号未变化（-Bump none 或与当前版本一致），跳过 Cargo.toml 改写。"
        } else {
            Write-Info "版本号未变化，跳过 Cargo.toml 改写。"
        }
    }

    # --------------------------------------------------------------------------
    # 可选阶段: 本地质量门禁与自动化测试（默认关闭，需显式传入 -Verify 开启）
    # --------------------------------------------------------------------------
    if ($runLocalVerify) {
        $stepIndex++
        Write-StepHeader -Index $stepIndex -Total $totalSteps -Title "本地质量门禁与自动化测试（-Verify）"

        if ($DryRun) {
            Write-DryPlan "将依次执行以下本地门禁命令："
            Write-DryPlan "  1. cargo fmt --all -- --check"
            Write-DryPlan "  2. cargo clippy --workspace --all-targets -- -D warnings"
            Write-DryPlan "  3. cargo test --workspace"
            Write-DryPlan "  4. node scripts/test-webcrypto-interop.mjs"
        } else {
            Invoke-NativeChecked -FilePath 'cargo' -Arguments @('fmt', '--all', '--', '--check') -Description "代码格式检查"
            Invoke-NativeChecked -FilePath 'cargo' -Arguments @('clippy', '--workspace', '--all-targets', '--', '-D', 'warnings') -Description "Clippy 零告警审计"
            Invoke-NativeChecked -FilePath 'cargo' -Arguments @('test', '--workspace') -Description "全工作区单元与集成测试"
            Invoke-NativeChecked -FilePath 'node' -Arguments @('scripts/test-webcrypto-interop.mjs') -Description "Rust 与 WebCrypto 双向互操作测试"
            Write-Ok "全部本地质量门禁与互操作测试通过。"
        }
    }

    # --------------------------------------------------------------------------
    # 可选阶段: 本地 Release 瘦身编译与归档（默认关闭，需显式传入 -LocalBuild / -BuildServer 开启）
    # --------------------------------------------------------------------------
    if ($runLocalBuild) {
        $stepIndex++
        Write-StepHeader -Index $stepIndex -Total $totalSteps -Title "本地极致瘦身 Release 编译与产物归档（-LocalBuild）"

        $distDir = Join-Path $repoRoot 'dist'
        $desktopArchiveName = "OwnCore.RDP-" + $targetTag + "-windows-x64.exe"
        $serverArchiveName = "owncore-server-" + $targetTag + "-windows-x64.exe"
        $checksumsPath = Join-Path $distDir 'SHA256SUMS.txt'

        if ($DryRun) {
            Write-DryPlan "将执行: cargo build -p owncore-desktop --release"
            Write-DryPlan ("将归档桌面端至: dist\" + $desktopArchiveName + "（对照 <= 12 MiB 目标基线与 18 MiB 硬红线）")
            if ($BuildServer) {
                Write-DryPlan "将执行: cargo build -p owncore-server-cli --release"
                Write-DryPlan ("将归档服务端至: dist\" + $serverArchiveName)
            }
            Write-DryPlan "将生成校验文件: dist\SHA256SUMS.txt（标准 GNU sha256sum 格式）"
        } else {
            Invoke-NativeChecked -FilePath 'cargo' -Arguments @('build', '-p', 'owncore-desktop', '--release') -Description "构建瘦身版桌面客户端 Release"

            $desktopBuilt = Join-Path $repoRoot 'target\release\owncore-desktop.exe'
            if (-not (Test-Path -LiteralPath $desktopBuilt)) {
                throw ("未找到桌面端编译产物: " + $desktopBuilt)
            }

            if (-not (Test-Path -LiteralPath $distDir)) {
                New-Item -ItemType Directory -Force -Path $distDir | Out-Null
            }

            $desktopDest = Join-Path $distDir $desktopArchiveName
            Copy-Item -LiteralPath $desktopBuilt -Destination $desktopDest -Force

            $desktopItem = Get-Item -LiteralPath $desktopDest
            $desktopMiB = [Math]::Round($desktopItem.Length / 1MB, 3)
            Write-Info ("桌面端 Release 体积: {0:N0} 字节 ({1:F3} MiB)" -f $desktopItem.Length, $desktopMiB)
            if ($desktopMiB -le 12.0) {
                Write-Ok ("桌面端体积符合轻量化目标基线 (<= 12.000 MiB)。")
            } elseif ($desktopMiB -le 18.0) {
                Write-WarnLine ("桌面端体积 ({0:F3} MiB) 超出 12.000 MiB 目标基线，请运行 cargo bloat / cargo tree 检查依赖增量。" -f $desktopMiB)
            } else {
                Write-WarnLine ("桌面端体积 ({0:F3} MiB) 已超过 18.000 MiB 硬警戒红线，请立即排查依赖膨胀。" -f $desktopMiB)
            }

            $archivedFiles = @($desktopDest)

            if ($BuildServer) {
                Invoke-NativeChecked -FilePath 'cargo' -Arguments @('build', '-p', 'owncore-server-cli', '--release') -Description "构建自托管服务端 Release"
                $serverBuilt = Join-Path $repoRoot 'target\release\owncore-server.exe'
                if (-not (Test-Path -LiteralPath $serverBuilt)) {
                    throw ("未找到服务端编译产物: " + $serverBuilt)
                }
                $serverDest = Join-Path $distDir $serverArchiveName
                Copy-Item -LiteralPath $serverBuilt -Destination $serverDest -Force
                $serverItem = Get-Item -LiteralPath $serverDest
                $serverMiB = [Math]::Round($serverItem.Length / 1MB, 3)
                Write-Ok ("服务端 Release 体积: {0:N0} 字节 ({1:F3} MiB) -> dist\{2}" -f $serverItem.Length, $serverMiB, $serverArchiveName)
                $archivedFiles += $serverDest
            }

            $sumLines = @()
            foreach ($filePath in $archivedFiles) {
                $hashHex = (Get-FileHash -LiteralPath $filePath -Algorithm SHA256).Hash.ToLowerInvariant()
                $fileName = Split-Path -Leaf $filePath
                $sumLines += ($hashHex + "  " + $fileName)
            }
            Write-Utf8NoBomLf -Path $checksumsPath -Content (($sumLines -join "`n") + "`n")
            Write-Ok ("已生成校验和文件: dist\SHA256SUMS.txt")
            foreach ($line in $sumLines) {
                Write-Host ("  " + $line) -ForegroundColor Gray
            }
        }
    }

    # --------------------------------------------------------------------------
    # 提交与打标签: 规范中文提交与附注标签（UTF-8 无 BOM 临时文件 + 自动清理）
    # --------------------------------------------------------------------------
    $stepIndex++
    Write-StepHeader -Index $stepIndex -Total $totalSteps -Title "中文规范提交与创建附注标签"

    $commitTitle = "构建(发布): 发布 " + $targetTag
    $commitBodyLines = @($commitTitle)
    if (-not [string]::IsNullOrWhiteSpace($Message)) {
        $commitBodyLines += ""
        $commitBodyLines += $Message.Trim()
    }
    $commitContent = ($commitBodyLines -join "`n") + "`n"

    $tagBodyLines = @("OwnCore.RDP " + $targetTag)
    if (-not [string]::IsNullOrWhiteSpace($Message)) {
        $tagBodyLines += ""
        $tagBodyLines += $Message.Trim()
    } else {
        $tagBodyLines += ""
        $tagBodyLines += ("版本发布: " + $targetTag)
    }
    $tagContent = ($tagBodyLines -join "`n") + "`n"

    if ($DryRun) {
        if ($versionChanged) {
            Write-DryPlan "将暂存并限定提交版本文件: git add -- Cargo.toml Cargo.lock; git commit --only -F <UTF-8无BOM临时文件> -- Cargo.toml Cargo.lock（绝不误提交 dist/ 或其他预先暂存文件）"
            Write-DryPlan ("将创建中文提交: " + $commitTitle)
            if (-not [string]::IsNullOrWhiteSpace($Message)) {
                Write-DryPlan ("  补充说明正文: " + $Message.Trim())
            }
        } else {
            Write-DryPlan "版本号未变更，跳过 git commit，仅创建附注标签。"
        }
        Write-DryPlan ("将创建附注标签: git tag -a " + $targetTag + " -F <UTF-8无BOM临时文件>（创建后立即删除临时文件）")
    } else {
        $tempId = [System.Guid]::NewGuid().ToString('N')
        $commitMsgFile = Join-Path ([System.IO.Path]::GetTempPath()) ("owncore_commit_" + $tempId + ".txt")
        $tagMsgFile = Join-Path ([System.IO.Path]::GetTempPath()) ("owncore_tag_" + $tempId + ".txt")

        try {
            if ($versionChanged) {
                Invoke-NativeChecked -FilePath 'git' -Arguments @('add', '--', 'Cargo.toml', 'Cargo.lock') -Description "仅暂存版本变更文件"
                $versionFilesStaged = $true
                $stagedCheck = Invoke-GitCapture -Arguments @('diff', '--cached', '--quiet', '--', 'Cargo.toml', 'Cargo.lock')
                if ($stagedCheck.ExitCode -eq 1) {
                    Write-Utf8NoBomLf -Path $commitMsgFile -Content $commitContent
                    Invoke-NativeChecked -FilePath 'git' -Arguments @('commit', '--only', '-F', $commitMsgFile, '--', 'Cargo.toml', 'Cargo.lock') -Description "仅提交版本变更文件"
                    $versionCommitted = $true
                    $logRes = Invoke-GitCapture -Arguments @('log', '-n', '1', '--oneline')
                    Write-Ok ("已完成本地中文提交: " + $logRes.Text)
                } else {
                    Write-Info "Cargo.toml 与 Cargo.lock 无已暂存改动，跳过 git commit。"
                }
            } else {
                Write-Info "版本号未变化，跳过 git commit，直接创建附注标签。"
            }

            Write-Utf8NoBomLf -Path $tagMsgFile -Content $tagContent
            Invoke-NativeChecked -FilePath 'git' -Arguments @('tag', '-a', $targetTag, '-F', $tagMsgFile) -Description ("创建附注标签 " + $targetTag)
            Write-Ok ("已创建附注标签: " + $targetTag)
        } finally {
            if (Test-Path -LiteralPath $commitMsgFile) {
                Remove-Item -LiteralPath $commitMsgFile -Force -ErrorAction SilentlyContinue
            }
            if (Test-Path -LiteralPath $tagMsgFile) {
                Remove-Item -LiteralPath $tagMsgFile -Force -ErrorAction SilentlyContinue
            }
        }
    }

    # --------------------------------------------------------------------------
    # 远端推送与 CI / Vercel 后续指引
    # --------------------------------------------------------------------------
    $stepIndex++
    Write-StepHeader -Index $stepIndex -Total $totalSteps -Title "远端推送与自动化发布指引"

    $pushCommandLine = ("git push -u origin {0}; git push origin {1}" -f $targetBranch, $targetTag)

    if ($shouldPush) {
        if ($DryRun) {
            Write-DryPlan ("将自动推送分支: git push -u origin " + $targetBranch)
            Write-DryPlan ("将自动推送标签: git push origin " + $targetTag)
            Write-DryPlan "推送后将自动触发 GitHub Actions Release 云端构建与（已关联仓库时的）Vercel 生产部署。"
        } else {
            Invoke-NativeChecked -FilePath 'git' -Arguments @('push', '-u', 'origin', $targetBranch) -Description ("推送分支 " + $targetBranch)
            Invoke-NativeChecked -FilePath 'git' -Arguments @('push', 'origin', $targetTag) -Description ("推送发布标签 " + $targetTag)
            Write-Host ""
            Write-Ok ("发布 " + $targetTag + " 已成功推送至远端: " + $effectiveRemoteUrl)
            Write-Info "后续云端自动流程："
            Write-Host "  1. GitHub Actions（.github/workflows/release.yml）将自动构建 Windows 桌面端/服务端与 Linux 服务端并发布 GitHub Release。" -ForegroundColor Gray
            Write-Host "  2. 若已在 Vercel 关联本仓库（Root Directory = server-vercel），本次分支推送将自动触发 Vercel Serverless 生产部署。" -ForegroundColor Gray
            Write-Host "  3. 如需手动执行 Vercel CLI 部署或初始化密钥，可运行: .\scripts\deploy-vercel.ps1 -Prod" -ForegroundColor Gray
        }
    } else {
        if ($DryRun) {
            Write-DryPlan "已传入 -NoPush；正式执行完成后将停留在本地提交与标签状态。"
        } else {
            Write-Ok ("本地发布 " + $targetTag + " 已准备就绪（按 -NoPush 跳过推送至远端）。")
        }
        Write-Host ""
        Write-Info "复制以下单行命令即可推送至远端并触发 GitHub Release 与 Vercel 自动部署："
        Write-Host ("  " + $pushCommandLine) -ForegroundColor Yellow
        Write-Info "下次直接运行脚本即可默认自动推送并触发云端 Release："
        Write-Host ("  .\scripts\release.ps1 -Bump " + $Bump) -ForegroundColor Gray
    }

    Write-Host ""
    if ($DryRun) {
        Write-Ok "DRY-RUN 预演完成，未对磁盘文件、Git 提交或远端仓库产生任何修改。"
    } else {
        Write-Ok ("OwnCore.RDP " + $targetTag + " 发布流程全部完成。")
    }
} catch {
    $releaseError = $_
    if ($versionFilesMutated -and -not $versionCommitted) {
        try {
            if ($null -ne $origCargoTomlBytes) {
                [System.IO.File]::WriteAllBytes($cargoTomlPath, $origCargoTomlBytes)
            }
            if ($hadCargoLock -and $null -ne $origCargoLockBytes) {
                [System.IO.File]::WriteAllBytes($cargoLockPath, $origCargoLockBytes)
            } elseif (-not $hadCargoLock -and (Test-Path -LiteralPath $cargoLockPath)) {
                Remove-Item -LiteralPath $cargoLockPath -Force -ErrorAction SilentlyContinue
            }
            if ($versionFilesStaged) {
                $null = Invoke-GitCapture -Arguments @('reset', '--', 'Cargo.toml', 'Cargo.lock')
            }
            Write-WarnLine "发布流程中止，已自动回滚本次未提交的 Cargo.toml 与 Cargo.lock 版本改动。"
        } catch {
            Write-WarnLine ("自动回滚 Cargo.toml / Cargo.lock 失败，请手动检查工作区: " + $_.Exception.Message)
        }
    }
    throw $releaseError
} finally {
    Pop-Location
}
