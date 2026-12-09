# Apache-2.0 Licensed — Velpane PowerShell Integration Hook (`velpane hooks install`)
#
# Emits hardened `OSC 7501` terminal status beacons (`<= 4096` bytes, C0/C1/0x9C/Bidi-sanitized,
# base-command-only without leaking secret arguments) and registers external Windows Terminal /
# VS Code sessions with the local user-ACL-restricted Velpane Named Pipe (`\\.\pipe\velpane-agent`)
# or `0600` Unix socket using a protected 256-bit bearer token file (zero CLI argv leakage).

Set-StrictMode -Version Latest

if (Get-Variable -Name '__VelpaneHookPs1Loaded' -Scope Global -ErrorAction SilentlyContinue) {
    return
}
$Global:__VelpaneHookPs1Loaded = $true

if (-not $env:VELPANE_SESSION_ID) {
    $env:VELPANE_SESSION_ID = "vp-pwsh-$PID-$(Get-Random)"
}

function Get-VelpaneTerminalName {
    if ($env:TERM_PROGRAM -eq 'vscode' -or $env:VSCODE_PID) {
        return 'VS Code'
    }
    if ($env:WT_SESSION) {
        return 'Windows Terminal'
    }
    if ($env:GHOSTTY_RESOURCES_DIR -or $env:TERM_PROGRAM -eq 'ghostty') {
        return 'Ghostty'
    }
    return 'Terminal'
}

function ConvertTo-VelpanePercentEncodedKv {
    param([Parameter(Mandatory = $true)][string]$Value)
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($Value)
    $sb = [System.Text.StringBuilder]::new($bytes.Length)
    foreach ($b in $bytes) {
        $ch = [char]$b
        if ($b -lt 0x80 -and ([char]::IsLetterOrDigit($ch) -or '._:/-'.IndexOf($ch) -ge 0)) {
            [void]$sb.Append($ch)
        } else {
            [void]$sb.AppendFormat('%{0:X2}', $b)
        }
    }
    return $sb.ToString()
}

function Limit-VelpaneUtf8Bytes {
    param(
        [AllowEmptyString()][string]$Text,
        [int]$MaxUtf8Bytes
    )
    if ([string]::IsNullOrEmpty($Text) -or $MaxUtf8Bytes -le 0) {
        return ''
    }
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($Text)
    if ($bytes.Length -le $MaxUtf8Bytes) {
        return $Text
    }
    $count = $MaxUtf8Bytes
    while ($count -gt 0 -and (($bytes[$count] -band 0xC0) -eq 0x80)) {
        $count--
    }
    if ($count -le 0) {
        return ''
    }
    return [System.Text.Encoding]::UTF8.GetString($bytes, 0, $count)
}

function Remove-VelpaneControlAndBidi {
    param([string]$Text, [int]$MaxUtf8Bytes)
    if ([string]::IsNullOrEmpty($Text)) {
        return ''
    }
    $clean = [regex]::Replace($Text, '\x1b\[[0-?]*[ -/]*[@-~]', '')
    $clean = [regex]::Replace($clean, '\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?', '')
    $clean = [regex]::Replace($clean, '[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069\u200e\u200f\u061c]', '')
    return Limit-VelpaneUtf8Bytes -Text $clean -MaxUtf8Bytes $MaxUtf8Bytes
}

function Send-VelpaneOsc7501Beacon {
    param(
        [ValidateSet('idle', 'working', 'needs_input', 'ready_for_review', 'error')]
        [string]$State = 'idle',
        [string]$Summary = '',
        [Nullable[int]]$ExitCode = $null,
        [string]$Tool = '',
        [string]$PreviewUrl = ''
    )

    $agentRaw = if ($env:VELPANE_AGENT_NAME) { $env:VELPANE_AGENT_NAME.ToLowerInvariant() } else { 'shell' }
    $agent = ([regex]::Replace($agentRaw, '[^a-z0-9._-]', ''))
    if ($agent.Length -gt 32) { $agent = $agent.Substring(0, 32) }
    if (-not $agent) { $agent = 'shell' }

    $sid = [regex]::Replace($env:VELPANE_SESSION_ID, '[^A-Za-z0-9._:-]', '')
    if ($sid.Length -gt 64) { $sid = $sid.Substring(0, 64) }
    if (-not $sid) { $sid = 'vp-pwsh' }

    $parts = [System.Collections.Generic.List[string]]::new()
    $parts.Add('v=1')
    $parts.Add("state=$State")
    $parts.Add("agent=$agent")
    $parts.Add("sid=$sid")

    if ($Tool) {
        $t = Remove-VelpaneControlAndBidi -Text $Tool -MaxUtf8Bytes 64
        if ($t) { $parts.Add('tool=' + (ConvertTo-VelpanePercentEncodedKv -Value $t)) }
    }
    if ($null -ne $ExitCode -and $ExitCode -ge -32768 -and $ExitCode -le 32767) {
        $parts.Add("code=$ExitCode")
    }

    $candidatePreview = if ($PreviewUrl) { $PreviewUrl } elseif ($env:VELPANE_PREVIEW_URL) { $env:VELPANE_PREVIEW_URL } else { '' }
    if (-not $candidatePreview -and $env:VELPANE_PREVIEW_PORT -match '^[0-9]{1,5}$') {
        $pNum = [int]$env:VELPANE_PREVIEW_PORT
        if ($pNum -ge 1 -and $pNum -le 65535) {
            $candidatePreview = "http://localhost:$pNum"
        }
    }
    if ($candidatePreview -match '^http://(?:localhost|127\.0\.0\.1):([0-9]{1,5})(?:/[^\s]*)?$') {
        $pPort = [int]$Matches[1]
        if ($pPort -ge 1 -and $pPort -le 65535) {
            $pClean = Remove-VelpaneControlAndBidi -Text $candidatePreview -MaxUtf8Bytes 256
            $parts.Add('preview=' + (ConvertTo-VelpanePercentEncodedKv -Value $pClean))
        }
    }

    if ($Summary) {
        $sClean = Remove-VelpaneControlAndBidi -Text $Summary -MaxUtf8Bytes 256
        if ($sClean) { $parts.Add('summary=' + (ConvertTo-VelpanePercentEncodedKv -Value $sClean)) }
    }

    $cwdClean = Remove-VelpaneControlAndBidi -Text $PWD.Path -MaxUtf8Bytes 512
    if ($cwdClean) {
        $parts.Add('cwd=' + (ConvertTo-VelpanePercentEncodedKv -Value $cwdClean))
    }

    $payload = Limit-VelpaneUtf8Bytes -Text ([string]::Join(';', $parts)) -MaxUtf8Bytes 4096

    $esc = [char]0x1B
    $bel = [char]0x07
    [Console]::Write("${esc}]7501;${payload}${bel}")
}

function Test-VelpaneSecureTokenAcl {
    param([Parameter(Mandatory = $true)][string]$LiteralPath)
    if (-not ([System.Environment]::OSVersion.Platform -eq [System.PlatformID]::Win32NT)) {
        return $true
    }
    try {
        $acl = Get-Acl -LiteralPath $LiteralPath -ErrorAction Stop
    } catch {
        return $false
    }
    $forbiddenSids = @('S-1-1-0', 'S-1-5-32-545', 'S-1-5-11', 'S-1-5-32-546', 'S-1-5-7')
    $forbiddenNames = @(
        'Everyone',
        'BUILTIN\Users',
        'Users',
        'NT AUTHORITY\Authenticated Users',
        'Authenticated Users',
        'BUILTIN\Guests',
        'NT AUTHORITY\ANONYMOUS LOGON'
    )
    foreach ($ace in $acl.Access) {
        if ($ace.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) {
            continue
        }
        $identityName = [string]$ace.IdentityReference.Value
        foreach ($badName in $forbiddenNames) {
            if ([string]::Equals($identityName, $badName, [System.StringComparison]::OrdinalIgnoreCase)) {
                return $false
            }
        }
        try {
            $sid = $ace.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value
            if ($forbiddenSids -contains $sid) {
                return $false
            }
        } catch {
            return $false
        }
    }
    return $true
}

function Register-VelpaneExternalSession {
    $tokenPath = if ($env:VELPANE_AGENT_TOKEN_FILE) {
        $env:VELPANE_AGENT_TOKEN_FILE
    } else {
        Join-Path $HOME '.velpane\agent.token'
    }
    if (-not (Test-Path -LiteralPath $tokenPath -PathType Leaf)) {
        return
    }
    $item = Get-Item -LiteralPath $tokenPath -Force
    if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
        return
    }
    $parentDir = $item.Directory
    if ($null -eq $parentDir -or -not $parentDir.Exists) {
        return
    }
    $cursorDir = $parentDir
    while ($null -ne $cursorDir) {
        if ($cursorDir.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
            return
        }
        $cursorDir = $cursorDir.Parent
    }
    if (-not (Test-VelpaneSecureTokenAcl -LiteralPath $parentDir.FullName)) {
        return
    }
    if (-not (Test-VelpaneSecureTokenAcl -LiteralPath $item.FullName)) {
        return
    }
    # Read 256-bit token directly in-process (never passed on process argv).
    $token = ([System.IO.File]::ReadAllText($item.FullName, [System.Text.Encoding]::UTF8)).Trim()
    if (-not ($token -cmatch '^[\x21-\x7E]{32,512}$')) {
        return
    }

    $termName = Get-VelpaneTerminalName
    $msg = @{
        jsonrpc = '2.0'
        method  = 'session.attach'
        params  = @{
            session_id   = $env:VELPANE_SESSION_ID
            terminal     = $termName
            label        = "Attached · $termName"
            pid          = $PID
            cwd          = $PWD.Path
            bearer_token = $token
        }
    } | ConvertTo-Json -Compress

    $pipeName = if ($env:VELPANE_AGENT_PIPE) { $env:VELPANE_AGENT_PIPE } else { 'velpane-agent' }
    $pipe = [System.IO.Pipes.NamedPipeClientStream]::new('.', $pipeName, [System.IO.Pipes.PipeDirection]::Out)
    try {
        $pipe.Connect(250)
        $writer = [System.IO.StreamWriter]::new($pipe, [System.Text.UTF8Encoding]::new($false))
        $writer.WriteLine($msg)
        $writer.Flush()
    } catch {
        # Host daemon not running; ignore silently during interactive shell startup.
    } finally {
        $pipe.Dispose()
    }
}

$Global:__VelpanePrevPrompt = $function:prompt
function Global:prompt {
    $ok = $?
    $code = if ($ok) { 0 } elseif ($LASTEXITCODE) { [int]$LASTEXITCODE } else { 1 }
    $st = if ($code -eq 0) { 'idle' } else { 'error' }
    Send-VelpaneOsc7501Beacon -State $st -ExitCode $code
    if ($Global:__VelpanePrevPrompt) {
        & $Global:__VelpanePrevPrompt
    } else {
        "PS $($executionContext.SessionState.Path.CurrentLocation)> "
    }
}

Register-VelpaneExternalSession
