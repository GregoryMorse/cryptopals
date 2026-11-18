import Lean.Elab.Import

open Lean

/-! Read import headers without loading the inspected modules. -/

private def inspect (path : String) : IO Json := do
  let source ← IO.FS.readFile path
  let (header, _, messages) ← Parser.parseHeader (Parser.mkInputContext source path)
  if messages.hasErrors then
    let errors ← (messages.toList.mapM Message.toString : BaseIO (List String))
    throw <| IO.userError (String.intercalate "\n" errors)
  return Json.mkObj [
    ("isModule", toJson (Elab.HeaderSyntax.isModule header)),
    ("imports", toJson (Elab.HeaderSyntax.imports header)),
    ("explicitImportCount", toJson (Elab.HeaderSyntax.imports header false).size)]

def main (arguments : List String) : IO Unit := do
  let [request] := arguments
    | throw <| IO.userError "Expected a JSON file containing a list of Lean source paths."
  let raw ← IO.FS.readFile request
  let .ok (paths : Array String) := Json.parse raw >>= fromJson?
    | throw <| IO.userError "Invalid Lean source path request."
  let response ← paths.mapM inspect
  IO.println (toJson response).compress
