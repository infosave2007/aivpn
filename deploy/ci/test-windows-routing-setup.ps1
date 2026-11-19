# Проверяет сценарий Windows PowerShell 5 без установки службы и драйвера.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$source = Join-Path $PSScriptRoot '..\install-app-routing.ps1'
$tokens = $null
$errors = $null
$tree = [Management.Automation.Language.Parser]::ParseFile(
    (Resolve-Path $source).Path,[ref]$tokens,[ref]$errors)
if ($errors.Count -ne 0) { throw ($errors | Out-String) }
$commands = @($tree.FindAll({
    param($node)
    $node -is [Management.Automation.Language.CommandAst] -and
        $node.GetCommandName() -eq 'Add-Type'
},$true))
if ($commands.Count -ne 1) { throw 'Не найдена единственная проверка файлов установки.' }

$scratch = Join-Path ([IO.Path]::GetTempPath()) ('aivpn-setup-' + [Guid]::NewGuid().ToString('N'))
$originalDirectory = [Environment]::CurrentDirectory
New-Item -ItemType Directory -Path $scratch | Out-Null
Push-Location -LiteralPath $scratch
try {
    # NSIS кладет свой 32-разрядный System.dll в рабочий каталог. Такая DLL
    # не должна подменять ссылку компилятора на системную .NET-сборку.
    $shadow = Join-Path $scratch 'System.dll'
    Copy-Item "$env:SystemRoot\SysWOW64\kernel32.dll" $shadow
    [Environment]::CurrentDirectory = $scratch
    & ([ScriptBlock]::Create($commands[0].Extent.Text))
    [AivpnSetupFile]::Check($shadow)
    $alias = Join-Path $scratch 'second.dll'
    New-Item -ItemType HardLink -Path $alias -Target $shadow | Out-Null
    $refused = $false
    try { [AivpnSetupFile]::Check($shadow) }
    catch {
        if ($_.Exception.GetBaseException() -isnot [InvalidOperationException]) { throw }
        $refused = $true
    }
    if (-not $refused) { throw 'Файл с несколькими жесткими ссылками принят установщиком.' }
    @{parser_errors=0;shadow_reference_ignored=$true;ordinary_file_accepted=$true;
      hard_link_refused=$true} | ConvertTo-Json -Compress
} finally {
    Pop-Location
    [Environment]::CurrentDirectory = $originalDirectory
    Remove-Item -LiteralPath $scratch -Recurse -Force
}
