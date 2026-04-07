Set fso = CreateObject("Scripting.FileSystemObject")
projectDir = fso.GetParentFolderName(WScript.ScriptFullName)
Set WshShell = CreateObject("WScript.Shell")
' 0 = hidden window, False = don't wait
WshShell.Run "cmd /c cd /d """ & projectDir & """ && npm install && npm run dev", 0, False
