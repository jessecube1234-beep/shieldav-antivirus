$projectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$desktop = [Environment]::GetFolderPath('Desktop')

$shell = New-Object -ComObject WScript.Shell
$shortcut = $shell.CreateShortcut((Join-Path $desktop 'AV Scanner.lnk'))
$shortcut.TargetPath = 'wscript.exe'
$shortcut.Arguments = ('"{0}"' -f (Join-Path $projectRoot 'launcher.vbs'))
$shortcut.WorkingDirectory = $projectRoot
$shortcut.IconLocation = (Join-Path $projectRoot 'icon.ico')
$shortcut.Save()

Write-Host "Shortcut created on desktop."
