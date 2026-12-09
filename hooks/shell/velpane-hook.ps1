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

function Remove-VelpaneControlAndBidi {
    param([string]$Text, [int]$MaxUtf8Bytes)
    if ([string]::IsNullOrEmpty($Text)) {
        return ''
    }
    $clean = [regex]::Replace($Text, '\x1b\[[0-?]*[ -/]*[@-~]', '')
    $clean = [regex]::Replace($clean, '\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?', '')
    $clean = [regex]::Replace($clean, '[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069\u200e\u200f\u061c]', '')
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($clean)
    if ($bytes.Length -le $MaxUtf8Bytes) {
        return $clean
    }
    return [System.Text.Encoding]::UTF8.GetString($bytes, 0, $MaxUtf8Bytes)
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

    $payload = [string]::Join(';', $parts)
    $payloadBytes = [System.Text.Encoding]::UTF8.GetBytes($payload)
    if ($payloadBytes.Length -gt 4096) {
        $payload = [System.Text.Encoding]::UTF8.GetString($payloadBytes, 0, 4096)
    }

    $esc = [char]0x1B
    $bel = [char]0x07
    [Console]::Write("${esc}]7501;${payload}${bel}")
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
    # Read 256-bit token directly in-process (never passed on process argv).
    $token = ([System.IO.File]::ReadAllText($tokenPath, [System.Text.Encoding]::UTF8)).Trim()
    if ($token.Length -lt 32) {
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
