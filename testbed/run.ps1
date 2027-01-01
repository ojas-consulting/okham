<#
.SYNOPSIS
    Run the okham test gate in the Debian stable testbed from Windows.
.DESCRIPTION
    Uses Docker (Docker Desktop) when available; otherwise a WSL distro named
    by -Distro (default "Debian"). In WSL, run testbed/setup-debian.sh once
    inside the distro first.
.EXAMPLE
    .\testbed\run.ps1
.EXAMPLE
    .\testbed\run.ps1 -Shell

    Open a Debian shell with okham installed in it (needs Docker). The container
    stays: the same command brings you back to it. Start over with
    "docker rm -f okham-box".
.EXAMPLE
    .\testbed\run.ps1 -Wsl -Distro Debian
#>
[CmdletBinding()]
param(
    [switch]$Wsl,
    [string]$Distro = "Debian",
    [switch]$System,
    [switch]$Shell
)
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$Extra = @()
if ($System) { $Extra += "--system" }

$Docker = Get-Command docker -ErrorAction SilentlyContinue
if ($Shell -and ($Wsl -or -not $Docker)) {
    Write-Error "-Shell needs Docker. With WSL, open the distro itself: wsl -d $Distro"
    exit 1
}
if (-not $Wsl -and $Docker) {
    docker version --format "Docker {{.Server.Version}}"
    if ($LASTEXITCODE -ne 0) {
        Write-Host "Docker is installed but not running. Start Docker Desktop, wait until it says it is running, and try again."
        exit 1
    }
    $Image = "okham-testbed:debian-stable"
    docker build -t $Image -f (Join-Path $Root "testbed\Dockerfile") (Join-Path $Root "testbed")
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    docker volume create okham-testbed-target | Out-Null
    docker volume create okham-testbed-cargo | Out-Null
    if ($Shell) {
        $Box = "okham-box"
        # A container that stays. systemd needs SYS_ADMIN for its control groups. This is
        # not --privileged: the container still has no access to devices.
        $Options = @(
            "-d", "--name", $Box, "--hostname", "okham", "--user", "root",
            "--cap-add", "SYS_ADMIN", "--security-opt", "apparmor=unconfined",
            "--cgroupns", "private", "--tmpfs", "/run", "--tmpfs", "/run/lock",
            "--stop-signal", "SIGRTMIN+3", "-v", "${Root}:/work:ro",
            "-v", "okham-testbed-cargo:/home/tester/.cargo",
            "-v", "okham-testbed-target:/target", "--entrypoint", "sh", $Image, "-c"
        )
        if (docker ps -aq --filter "name=^$Box`$") {
            docker start $Box | Out-Null
        } else {
            docker run @Options "mount -o remount,rw /sys/fs/cgroup; exec /sbin/init" | Out-Null
        }
        Start-Sleep -Seconds 3
        if (-not (docker ps -q --filter "name=^$Box`$")) {
            Write-Host "systemd does not start in this container, continuing without it."
            docker rm $Box | Out-Null
            docker run @Options "exec sleep infinity" | Out-Null
        }
        docker exec -it $Box sh /work/testbed/explore.sh
        $Code = $LASTEXITCODE
        docker stop -t 5 $Box | Out-Null
        exit $Code
    }
    # Download the crates in Cargo.lock first; the gate itself runs without network.
    docker run --rm --entrypoint cargo -v "${Root}:/work:ro" -v "okham-testbed-cargo:/home/tester/.cargo" $Image fetch --locked
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    docker run --rm --network none -e CARGO_NET_OFFLINE=true -v "${Root}:/work:ro" -v "okham-testbed-cargo:/home/tester/.cargo" -v "okham-testbed-target:/target" $Image @Extra
    exit $LASTEXITCODE
}

if (-not (Get-Command wsl -ErrorAction SilentlyContinue)) {
    Write-Error "Neither Docker nor WSL is available. Install one, or run testbed/ci.sh on a Debian stable machine."
    exit 1
}
# Translate C:\src\okham -> /mnt/c/src/okham for the distro.
$WslRoot = (wsl -d $Distro -- wslpath -a ($Root -replace '\\', '/')).Trim()
if ($LASTEXITCODE -ne 0 -or -not $WslRoot) {
    Write-Error "WSL distro '$Distro' not found. Install it (wsl --install -d Debian) and run testbed/setup-debian.sh inside it."
    exit 1
}
wsl -d $Distro -- sh "$WslRoot/testbed/ci.sh" @Extra
exit $LASTEXITCODE
