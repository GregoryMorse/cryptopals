import MD4ExecutableSource55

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

def main (args : List String) : IO Unit := do
  if args.isEmpty then
    throw (IO.userError "Usage: lean --run MD4SourceInterop55.lean w0,...,w15 [more blocks]")
  for input in args do
    match parseBlock input with
    | none => throw (IO.userError "Expected exactly 16 decimal MD4 words")
    | some initial =>
        match Cryptopals.MD4ExecutableSource55.sourceProgram initial with
        | none => throw (IO.userError "Checked source pipeline exhausted")
        | some prepared => IO.println (renderBlock prepared)

end Cryptopals.MD4SourceInterop55

def main (args : List String) : IO Unit :=
  Cryptopals.MD4SourceInterop55.main args
