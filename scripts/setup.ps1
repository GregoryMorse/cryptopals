param([Parameter(ValueFromRemainingArguments=$true)][string[]]$ScriptArgs)
& "$PSScriptRoot\setup.cmd" @ScriptArgs
exit $LASTEXITCODE
