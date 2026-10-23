import MD4SourceStageTrace55
import MD4HostProgram55

set_option autoImplicit false

namespace Cryptopals.MD4SourceInterop55

abbrev Block := Vector (BitVec 32) 16

/-- Decimal comma-separated words keep this differential harness independent
    of any hex or byte-order parser in the two host implementations. -/
def parseBlock (input : String) : Option Block := do
  let fields := input.splitOn ","
  if fields.length != 16 then none else
    let words ← fields.mapM String.toNat?
    some (Vector.ofFn fun index : Fin 16 =>
      BitVec.ofNat 32 (words.getD index.val 0))

def renderBlock (block : Block) : String :=
  String.intercalate "," (block.toList.map fun word => toString word.toNat)

def renderStages (stages : Cryptopals.MD4SourceStageTrace55.Stages) : String :=
  String.intercalate "|" [
    "first_round:" ++ renderBlock stages.firstRound,
    "after_a5:" ++ renderBlock stages.afterA5,
    "before_c5:" ++ renderBlock stages.beforeC5,
    "c5_25:" ++ renderBlock stages.afterC5Bit25,
    "c5_26:" ++ renderBlock stages.afterC5Bit26,
    "c5_28:" ++ renderBlock stages.afterC5Bit28,
    "c5_29:" ++ renderBlock stages.afterC5Bit29,
    "c5_30:" ++ renderBlock stages.afterC5Bit30,
    "after_c5:" ++ renderBlock stages.afterC5,
    "b5_28:" ++ renderBlock stages.afterB5Bit28,
    "b5_29:" ++ renderBlock stages.afterB5Bit29,
    "after_b5:" ++ renderBlock stages.afterB5,
    "after_a6:" ++ renderBlock stages.afterA6,
    "after_d6:" ++ renderBlock stages.afterD6,
    "after_c6:" ++ renderBlock stages.afterC6]

def main (args : List String) : IO Unit := do
  let (mode, inputs) := match args with
    | "--stages" :: rest => ("stages", rest)
    | "--attempt" :: rest => ("attempt", rest)
    | "--host-attempt" :: rest => ("host-attempt", rest)
    | _ => ("prepared", args)
  if inputs.isEmpty then
    throw (IO.userError "Usage: lean --run MD4SourceInterop55.lean [--stages|--attempt|--host-attempt] w0,...,w15 [more blocks]")
  for input in inputs do
    match parseBlock input with
    | none => throw (IO.userError "Expected exactly 16 decimal MD4 words")
    | some initial =>
        if mode == "stages" then
          match Cryptopals.MD4SourceStageTrace55.run initial with
          | none => throw (IO.userError "Checked source pipeline exhausted")
          | some stages => IO.println (renderStages stages)
        else if mode == "attempt" then
          match (Cryptopals.MD4ExecutableSource55.sourceProgram initial).bind
              Cryptopals.MD4NaitoSearch55.checkedSelection with
          | none => IO.println "none"
          | some (_, candidate) => IO.println (renderBlock candidate)
        else if mode == "host-attempt" then
          match Cryptopals.MD4HostProgram55.rawAttempt initial with
          | none => IO.println "none"
          | some (_, candidate) => IO.println (renderBlock candidate)
        else
          match Cryptopals.MD4ExecutableSource55.sourceProgram initial with
          | none => throw (IO.userError "Checked source pipeline exhausted")
          | some prepared => IO.println (renderBlock prepared)

end Cryptopals.MD4SourceInterop55

def main (args : List String) : IO Unit :=
  Cryptopals.MD4SourceInterop55.main args
