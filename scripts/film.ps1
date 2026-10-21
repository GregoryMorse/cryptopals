param([Parameter(ValueFromRemainingArguments=$true)][string[]]$ScriptArgs)
& "$PSScriptRoot\film.cmd" @ScriptArgs
exit $LASTEXITCODE
