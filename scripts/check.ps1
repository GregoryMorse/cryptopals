param([Parameter(ValueFromRemainingArguments=$true)][string[]]$ScriptArgs)
& "$PSScriptRoot\check.cmd" @ScriptArgs
exit $LASTEXITCODE
