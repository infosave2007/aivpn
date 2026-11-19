# Установка привилегированных компонентов split по приложениям.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][ValidateSet('Install','Uninstall')][string]$Action,
    [string]$SourceDirectory = $PSScriptRoot,
    [string]$BundleManifest,
    [Guid]$InterfaceGuid = [Guid]::Empty,
    [string]$DnsUpstream = '1.1.1.1:53'
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$serviceName = 'AivpnAppRouting'
$driverName = 'AivpnAppRoutingDriver'
$root = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'AIVPNRouting'
$stateParent = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'AIVPN'
$stateRoot = Join-Path $stateParent 'AppRouting'
$metadataPath = Join-Path $root 'installation.json'
$systemSid = 'S-1-5-18'
$adminSid = 'S-1-5-32-544'
$names = @('aivpn-routing-service.exe','aivpn-packet-worker.exe',
           'aivpn-app-control.exe','aivpn-app-routing.sys')
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not [Environment]::Is64BitProcess -or
    -not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Нужен 64-разрядный процесс с правами администратора.'
}

# Полный путь исключает одноименную DLL из рабочего каталога установщика.
Add-Type -ReferencedAssemblies ([ComponentModel.Win32Exception].Assembly.Location) -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class AivpnSetupFile {
    [StructLayout(LayoutKind.Sequential)] struct Info {
        public uint Attributes; public System.Runtime.InteropServices.ComTypes.FILETIME Creation, Access, Write;
        public uint Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
    }
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern SafeFileHandle CreateFile(string name, uint access, uint share, IntPtr security,
        uint creation, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool GetFileInformationByHandle(SafeFileHandle file, out Info info);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern bool MoveFileEx(string source, string destination, uint flags);
    public static void Replace(string source, string destination) {
        if(!MoveFileEx(source,destination,9))
            throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
    }
    public static void Check(string name) {
        using(var file=CreateFile(name, 0x80, 7, IntPtr.Zero, 3, 0x02200000, IntPtr.Zero)) {
            Info info;
            if(file.IsInvalid || !GetFileInformationByHandle(file,out info))
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
            if((info.Attributes & 0x400)!=0 || ((info.Attributes & 0x10)==0 && info.Links!=1))
                throw new InvalidOperationException("Ссылка вместо собственного файла: "+name);
        }
    }
}
'@

function Check-Protected([string]$Path) {
    [AivpnSetupFile]::Check($Path)
    $acl = Get-Acl -LiteralPath $Path
    $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    if ($owner -notin @($systemSid,$adminSid)) { throw "Чужой владелец: $Path" }
    # WRITE_DATA, APPEND_DATA, WRITE_EA, WRITE_ATTRIBUTES, DELETE_CHILD,
    # DELETE, WRITE_DAC, WRITE_OWNER и общие права записи.
    $writeMask = [uint32]0x500D0156
    foreach ($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
        if ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) { continue }
        if ($rule.AccessControlType -eq [Security.AccessControl.AccessControlType]::Allow -and
            ([uint32]$rule.FileSystemRights -band $writeMask) -ne 0 -and
            $rule.IdentityReference.Value -notin @($systemSid,$adminSid)) {
            throw "Каталог или файл доступен для чужой записи: $Path"
        }
    }
}

function New-ProtectedDirectory([string]$Path,[bool]$Readable) {
    if (Test-Path -LiteralPath $Path) { Check-Protected $Path; return }
    $parent = Split-Path -Parent $Path
    [AivpnSetupFile]::Check($parent)
    $acl = New-Object Security.AccessControl.DirectorySecurity
    $acl.SetOwner((New-Object Security.Principal.SecurityIdentifier($adminSid)))
    $acl.SetAccessRuleProtection($true,$false)
    $inherit = [Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'
    foreach ($sid in @($systemSid,$adminSid)) {
        $rule = New-Object Security.AccessControl.FileSystemAccessRule(
            (New-Object Security.Principal.SecurityIdentifier($sid)), 'FullControl',
            $inherit, 'None', 'Allow')
        $acl.AddAccessRule($rule)
    }
    if ($Readable) {
        $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule(
            (New-Object Security.Principal.SecurityIdentifier('S-1-5-11')),
            'ReadAndExecute',$inherit,'None','Allow')))
    }
    [IO.Directory]::CreateDirectory($Path,$acl) | Out-Null
    Check-Protected $Path
}

function Hash([string]$Path) { (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() }
function Invoke-Sc([string[]]$Arguments) {
    & "$env:SystemRoot\System32\sc.exe" @Arguments | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Ошибка SCM ($LASTEXITCODE): $($Arguments[0])" }
}
function Save-Installation($Value) {
    $temporary = Join-Path $root ('metadata-' + [Guid]::NewGuid().ToString('N'))
    $bytes = [Text.Encoding]::UTF8.GetBytes(($Value | ConvertTo-Json -Depth 8 -Compress))
    $file = New-Object IO.FileStream($temporary,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try { $file.Write($bytes,0,$bytes.Length); $file.Flush($true) } finally { $file.Dispose() }
    [AivpnSetupFile]::Replace($temporary,$metadataPath)
}
function Read-Installation {
    if (-not (Test-Path -LiteralPath $metadataPath)) { return $null }
    Check-Protected $metadataPath
    $value = [IO.File]::ReadAllText($metadataPath) | ConvertFrom-Json
    if ($value.version -ne 1 -or $value.phase -notin @('Installing','Installed','Decommissioned','Purged','Reboot') -or
        (@($value.files.PSObject.Properties.Name | Sort-Object) -join '|') -ne (($names | Sort-Object) -join '|')) {
        throw 'Поврежден журнал установки.'
    }
    foreach ($name in $names) {
        if ($value.files.$name -notmatch '^[0-9a-f]{64}$') { throw 'Повреждена контрольная сумма установки.' }
        $path = Join-Path $root $name
        if (Test-Path -LiteralPath $path) {
            Check-Protected $path
            $allowed = @($value.files.$name)
            if ($value.phase -eq 'Installing' -and $value.PSObject.Properties.Name -contains 'previousFiles' -and $value.previousFiles) {
                $allowed += $value.previousFiles.$name
            }
            if ((Hash $path) -notin $allowed) { throw "Измененный файл сохранен: $name" }
        } elseif ($value.phase -notin @('Installing','Reboot')) { throw "Пропал файл установки: $name" }
    }
    return $value
}
function Check-Service($Value) {
    $service = Get-CimInstance Win32_Service -Filter "Name='$serviceName'"
    $commands = @($Value.command)
    if ($Value.phase -in @('Decommissioned','Purged','Reboot')) { $commands += Cleanup-Command }
    if ($service -and ($service.StartName -ne 'LocalSystem' -or $service.PathName -notin $commands)) {
        throw 'Регистрация службы не принадлежит этой установке.'
    }
    $driver = Get-CimInstance Win32_SystemDriver -Filter "Name='$driverName'"
    if ($driver) {
        $driverPath = $driver.PathName.Trim('"')
        if ($driverPath.StartsWith('\??\')) { $driverPath = $driverPath.Substring(4) }
        if ($driverPath -ne (Join-Path $root 'aivpn-app-routing.sys')) {
            throw 'Регистрация драйвера не принадлежит этой установке.'
        }
    }
}
function Stop-Routing {
    $service = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
    if ($service -and $service.Status -ne 'Stopped') {
        $service.Stop(); $service.WaitForStatus('Stopped',[TimeSpan]::FromSeconds(30))
    }
}
function Cleanup-Command {
    '"' + (Join-Path $root 'aivpn-routing-service.exe') +
        '" --cleanup --purge-state --state-directory "' + $stateRoot + '"'
}
function Run-Cleanup {
    $cleanup = Cleanup-Command
    $service = Get-CimInstance Win32_Service -Filter "Name='$serviceName'"
    $changed = Invoke-CimMethod -InputObject $service -MethodName Change -Arguments @{PathName=$cleanup;StartMode='Manual'}
    if ($changed.ReturnValue -ne 0) { throw 'Не удалось подготовить одноразовую службу очистки.' }
    # Короткая одноразовая служба может завершиться до возврата Start-Service.
    & "$env:SystemRoot\System32\sc.exe" start $serviceName | Out-Null
    $deadline = [DateTime]::UtcNow.AddSeconds(30)
    do {
        $status = Get-CimInstance Win32_Service -Filter "Name='$serviceName'"
        if ($status.State -eq 'Stopped') { break }
        Start-Sleep -Milliseconds 100
    } while ([DateTime]::UtcNow -lt $deadline)
    if ($status.State -ne 'Stopped' -or $status.ExitCode -ne 0 -or
        (Test-Path -LiteralPath $stateRoot)) { throw 'Очистка не завершена. Файлы сохранены для повторного удаления.' }
}

if ($Action -eq 'Uninstall' -and -not (Test-Path -LiteralPath $root)) {
    if ((Get-Service $serviceName -ErrorAction SilentlyContinue) -or
        (Get-CimInstance Win32_SystemDriver -Filter "Name='$driverName'")) {
        throw 'Незарегистрированная служба или драйвер сохранены.'
    }
    Write-Output 'Компоненты split уже удалены.'
    return
}
New-ProtectedDirectory $root $true
$lockPath = Join-Path $root 'installation.lock'
if (Test-Path -LiteralPath $lockPath) { Check-Protected $lockPath }
$lock = New-Object IO.FileStream($lockPath,[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
$stage = $null
$newDriver = $false
try {
    $installed = Read-Installation
    if ($installed) { Check-Service $installed }
    elseif ((Get-Service $serviceName -ErrorAction SilentlyContinue) -or
            (Get-CimInstance Win32_SystemDriver -Filter "Name='$driverName'")) {
        throw 'Незарегистрированная служба или драйвер сохранены.'
    }
    if ($Action -eq 'Install') {
        if ($installed -and $installed.phase -notin @('Installed','Installing')) { throw 'Сначала завершите прерванное удаление.' }
        $bundle = $BundleManifest | ConvertFrom-Json
        if ($bundle.version -ne 1 -or $bundle.altitude -notmatch '^[0-9]{1,6}(\.[0-9]{1,16})?$' -or
            (@($bundle.files.PSObject.Properties.Name | Sort-Object) -join '|') -ne (($names | Sort-Object) -join '|')) {
            throw 'Нужен полный комплект с подписанным драйвером и заданной высотой minifilter.'
        }
        $address = $null
        if ($DnsUpstream -notmatch '^([0-9.]+):([0-9]+)$' -or
            -not [Net.IPAddress]::TryParse($Matches[1],[ref]$address) -or
            [int]$Matches[2] -lt 1 -or [int]$Matches[2] -gt 65535) { throw 'Некорректный DNS upstream.' }
        $stage = Join-Path $root ('stage-' + [Guid]::NewGuid().ToString('N'))
        New-ProtectedDirectory $stage $false
        foreach ($name in $names) {
            if ($bundle.files.$name -notmatch '^[0-9a-f]{64}$') { throw 'Некорректный комплект.' }
            $destination = Join-Path $stage $name
            [IO.File]::Copy((Join-Path $SourceDirectory $name),$destination,$false)
            Check-Protected $destination
            if ((Hash $destination) -ne $bundle.files.$name) { throw "Поврежден файл комплекта: $name" }
            if (-not $installed -and (Test-Path -LiteralPath (Join-Path $root $name))) { throw 'Незарегистрированный файл сохранен.' }
        }
        $signature = Get-AuthenticodeSignature -LiteralPath (Join-Path $stage 'aivpn-app-routing.sys')
        if ($signature.Status -ne 'Valid') { throw 'Драйвер не имеет доверенной подписи. Настройки защиты Windows не меняются.' }
        if ($installed -and $installed.files.'aivpn-app-routing.sys' -ne $bundle.files.'aivpn-app-routing.sys') {
            throw 'Перед заменой версии драйвера завершите штатное удаление с перезагрузкой.'
        }
        if ($installed -and $installed.altitude -cne $bundle.altitude) { throw 'Высота установленного minifilter отличается от комплекта.' }
        if (-not $installed) {
            if ($InterfaceGuid -eq [Guid]::Empty) {
                $routes = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' |
                    Sort-Object @{Expression={$_.RouteMetric + $_.InterfaceMetric}},InterfaceIndex)
                if ($routes.Count -eq 0) { throw 'Нет сетевого адаптера с маршрутом по умолчанию.' }
                $InterfaceGuid = [Guid](Get-NetAdapter -InterfaceIndex $routes[0].InterfaceIndex).InterfaceGuid
            }
            New-ProtectedDirectory $stateParent $false
            if (Test-Path -LiteralPath $stateRoot) { throw 'Незарегистрированное состояние сохранено.' }
            $command = '"' + (Join-Path $root 'aivpn-routing-service.exe') +
                '" --state-directory "' + $stateRoot + '" --interface-guid ' + $InterfaceGuid.ToString('B') +
                ' --dns-upstream ' + $DnsUpstream + ' --provenance-volume ' + $env:SystemDrive + '\'
            $installed = [pscustomobject]@{version=1;phase='Installing';command=$command;
                altitude=$bundle.altitude;files=$bundle.files;previousFiles=$null}
        } else { Stop-Routing }
        # Журнал предшествует изменениям фиксированных файлов и регистрации SCM.
        if ($installed.phase -eq 'Installing') {
            foreach ($name in $names) {
                if ($installed.files.$name -ne $bundle.files.$name) { throw 'Продолжите установку тем же комплектом.' }
            }
        } else {
            $installed | Add-Member -NotePropertyName previousFiles -NotePropertyValue $installed.files -Force
        }
        $installed.files = $bundle.files
        $installed.phase = 'Installing'
        Save-Installation $installed
        foreach ($name in $names) {
            $destination = Join-Path $root $name
            if ($name -eq 'aivpn-app-routing.sys' -and (Test-Path -LiteralPath $destination)) { continue }
            $source = Join-Path $stage $name
            [AivpnSetupFile]::Replace($source,$destination)
            Check-Protected $destination
        }
        if (-not (Get-CimInstance Win32_SystemDriver -Filter "Name='$driverName'")) {
            $newDriver = $true
            Invoke-Sc -Arguments @('create',$driverName,'type=','filesys','start=','system','error=','normal',
                 'binPath=',('"' + (Join-Path $root 'aivpn-app-routing.sys') + '"'),'depend=','FltMgr','group=','FSFilter Activity Monitor')
        }
        $key = "HKLM:\SYSTEM\CurrentControlSet\Services\$driverName\Parameters\Instances"
        if (-not (Test-Path -LiteralPath "$key\Aivpn App Routing Instance")) {
            New-Item -Path "$key\Aivpn App Routing Instance" -Force | Out-Null
        }
        foreach ($property in @(
            @{Path=$key;Name='DefaultInstance';Value='Aivpn App Routing Instance';PropertyType='String'},
            @{Path="$key\Aivpn App Routing Instance";Name='Altitude';Value=$installed.altitude;PropertyType='String'},
            @{Path="$key\Aivpn App Routing Instance";Name='Flags';Value=0;PropertyType='DWord'})) {
            $old = (Get-Item -LiteralPath $property.Path).GetValue($property.Name,$null)
            if ($null -ne $old -and $old -cne $property.Value) { throw 'Изменена регистрация экземпляра драйвера.' }
            if ($null -eq $old) { New-ItemProperty @property | Out-Null }
        }
        if (-not (Get-Service $serviceName -ErrorAction SilentlyContinue)) {
            New-Service -Name $serviceName -DisplayName 'AIVPN App Routing' -BinaryPathName $installed.command `
                -StartupType Automatic -DependsOn @($driverName,'BFE','nsi') | Out-Null
        }
        Check-Service $installed
        Invoke-Sc -Arguments @('start',$serviceName)
        (Get-Service $serviceName).WaitForStatus('Running',[TimeSpan]::FromSeconds(30))
        $installed.phase = 'Installed'; $installed.previousFiles = $null; Save-Installation $installed
        if ($newDriver) {
            Write-Output 'Компоненты split установлены. Перезагрузите Windows для захвата новых сеансов приложений с начала загрузки.'
            exit 3010
        }
        Write-Output 'Компоненты split установлены. Политики и профили сохранены.'
    } else {
        if (-not $installed) { Write-Output 'Компоненты split уже удалены.'; return }
        if ($installed.phase -eq 'Installed') {
            & (Join-Path $root 'aivpn-app-control.exe') decommission --all-users | Out-Null
            if ($LASTEXITCODE -ne 0) { throw 'Не удалось остановить профили и восстановить DNS. Файлы сохранены.' }
            $installed.phase = 'Decommissioned'; Save-Installation $installed
        }
        if ($installed.phase -eq 'Decommissioned') {
            Stop-Routing
            Run-Cleanup
            $installed.phase = 'Purged'; Save-Installation $installed
        }
        if ($installed.phase -eq 'Purged') {
            if (Get-Service $serviceName -ErrorAction SilentlyContinue) { Invoke-Sc -Arguments @('delete',$serviceName) }
            if (Get-CimInstance Win32_SystemDriver -Filter "Name='$driverName'") {
                Invoke-Sc -Arguments @('config',$driverName,'start=','disabled')
                Invoke-Sc -Arguments @('delete',$driverName)
            }
            $installed.phase = 'Reboot'; Save-Installation $installed
        }
        if ($installed.phase -ne 'Reboot') { throw 'Сначала восстановите незавершенную установку.' }
        # Активированный драйвер намеренно сохраняет защиту до перезагрузки.
        $filters = & "$env:SystemRoot\System32\fltmc.exe" filters 2>&1
        if ($LASTEXITCODE -ne 0) { throw 'Не удалось проверить загруженные minifilter. Файлы сохранены.' }
        $loaded = @($filters | Where-Object { "$_" -match ('^\s*' + [Regex]::Escape($driverName) + '\s+') }).Count -ne 0
        if ($loaded) { Write-Output 'Удаление завершится после перезагрузки и повторного запуска удаления.'; exit 3010 }
        foreach ($name in $names) {
            $path = Join-Path $root $name
            if (Test-Path -LiteralPath $path) {
                Check-Protected $path
                if ((Hash $path) -ne $installed.files.$name) { throw "Измененный файл сохранен: $name" }
            }
        }
        foreach ($name in $names) { Remove-Item -LiteralPath (Join-Path $root $name) -ErrorAction SilentlyContinue }
        Remove-Item -LiteralPath $metadataPath
        Write-Output 'Компоненты split удалены. Остальные файлы сохранены.'
    }
} finally {
    if ($stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
    $lock.Dispose()
}
